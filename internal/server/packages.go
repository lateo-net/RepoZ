package server

import (
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/repoz/repoz/internal/index"
	"github.com/repoz/repoz/internal/store"
)

// servePackageMeta répond aux clients npm, cargo et nuget.
// Un fichier réellement stocké (archive) n'est pas intercepté.
func (s *Server) servePackageMeta(w http.ResponseWriter, r *http.Request, rp *store.Repository, rel string) bool {
	switch rp.Type {
	case "npm":
		return s.serveNPM(w, r, rp, rel)
	case "cargo":
		return s.serveCargo(w, r, rp, rel)
	case "nuget":
		return s.serveNuGet(w, r, rp, rel)
	default:
		return false
	}
}

func (s *Server) serveNPM(w http.ResponseWriter, r *http.Request, rp *store.Repository, rel string) bool {
	rel = strings.Trim(rel, "/")
	if rel == "" || strings.HasSuffix(strings.ToLower(rel), ".tgz") {
		return false
	}
	arts, err := s.store.ListAllArtifacts(r.Context(), rp.ID)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return true
	}
	releases := index.NPMReleases(arts)[rel]
	if len(releases) == 0 {
		return false
	}
	base := publicBase(r, s)
	versions := map[string]any{}
	var vers []string
	for _, rels := range releases {
		sums, err := s.fileDigests(rp.Name, rels.Artifact.RelPath())
		if err != nil {
			http.Error(w, "erreur interne", http.StatusInternalServerError)
			return true
		}
		tarball := base + "/r/" + url.PathEscape(rp.Name) + "/" + escapeRel(rels.Artifact.RelPath())
		versions[rels.Version] = map[string]any{
			"name":    rels.Package,
			"version": rels.Version,
			"dist": map[string]string{
				"tarball":   tarball,
				"shasum":    sums.sha1,
				"integrity": "sha512-" + sums.sha512,
			},
		}
		vers = append(vers, rels.Version)
	}
	doc := map[string]any{
		"name":      rel,
		"dist-tags": map[string]string{"latest": index.LatestVersion(vers)},
		"versions":  versions,
	}
	writeRawJSON(w, http.StatusOK, doc)
	return true
}

func (s *Server) serveCargo(w http.ResponseWriter, r *http.Request, rp *store.Repository, rel string) bool {
	rel = strings.Trim(rel, "/")
	base := publicBase(r, s) + "/r/" + url.PathEscape(rp.Name)
	if rel == "config.json" {
		writeRawJSON(w, http.StatusOK, map[string]string{
			"dl":  base + "/dl",
			"api": base,
		})
		return true
	}
	if strings.HasPrefix(rel, "dl/") {
		parts := strings.Split(rel, "/")
		if len(parts) != 4 || parts[3] != "download" {
			return false
		}
		return s.serveCargoDownload(w, r, rp, parts[1], parts[2])
	}
	arts, err := s.store.ListAllArtifacts(r.Context(), rp.ID)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return true
	}
	var lines [][]byte
	for _, c := range index.CargoCrates(arts) {
		if index.CargoIndexPath(c.Name) != rel {
			continue
		}
		body, err := s.readArtifact(rp.Name, c.Artifact.RelPath())
		if err != nil {
			http.Error(w, "erreur interne", http.StatusInternalServerError)
			return true
		}
		line, err := index.CargoIndexLine(c, body)
		if err != nil {
			http.Error(w, "erreur interne", http.StatusInternalServerError)
			return true
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return false
	}
	sort.Slice(lines, func(i, j int) bool { return string(lines[i]) < string(lines[j]) })
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for i, line := range lines {
		if i > 0 {
			_, _ = w.Write([]byte("\n"))
		}
		_, _ = w.Write(line)
	}
	_, _ = w.Write([]byte("\n"))
	return true
}

func (s *Server) serveCargoDownload(w http.ResponseWriter, r *http.Request, rp *store.Repository, name, version string) bool {
	arts, err := s.store.ListAllArtifacts(r.Context(), rp.ID)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return true
	}
	for _, c := range index.CargoCrates(arts) {
		if c.Name == strings.ToLower(name) && c.Version == version {
			s.sendArtifact(w, r, rp, c.Artifact)
			return true
		}
	}
	http.NotFound(w, r)
	return true
}

func (s *Server) serveNuGet(w http.ResponseWriter, r *http.Request, rp *store.Repository, rel string) bool {
	rel = strings.Trim(rel, "/")
	base := publicBase(r, s) + "/r/" + url.PathEscape(rp.Name)
	if rel == "index.json" || rel == "v3/index.json" {
		writeRawJSON(w, http.StatusOK, map[string]any{
			"version": "3.0.0",
			"resources": []map[string]string{{
				"@id":   base + "/v3-flatcontainer/",
				"@type": "PackageBaseAddress/3.0.0",
			}},
		})
		return true
	}
	const prefix = "v3-flatcontainer/"
	if !strings.HasPrefix(rel, prefix) {
		return false
	}
	rest := strings.TrimPrefix(rel, prefix)
	pkgs, err := s.nugetPackages(r, rp)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return true
	}
	parts := strings.Split(rest, "/")
	if len(parts) == 2 && parts[1] == "index.json" {
		var vers []string
		for _, p := range pkgs {
			if strings.EqualFold(p.ID, parts[0]) {
				vers = append(vers, p.Version)
			}
		}
		if len(vers) == 0 {
			http.NotFound(w, r)
			return true
		}
		sort.Slice(vers, func(i, j int) bool { return index.CompareVersion(vers[i], vers[j]) < 0 })
		writeRawJSON(w, http.StatusOK, map[string]any{"versions": vers})
		return true
	}
	if len(parts) == 3 && strings.HasSuffix(strings.ToLower(parts[2]), ".nupkg") {
		for _, p := range pkgs {
			if strings.EqualFold(p.ID, parts[0]) && strings.EqualFold(p.Version, parts[1]) {
				s.sendArtifact(w, r, rp, p.Artifact)
				return true
			}
		}
		http.NotFound(w, r)
		return true
	}
	return false
}

func (s *Server) nugetPackages(r *http.Request, rp *store.Repository) ([]index.NuGetPackage, error) {
	arts, err := s.store.ListAllArtifacts(r.Context(), rp.ID)
	if err != nil {
		return nil, err
	}
	var out []index.NuGetPackage
	for _, a := range arts {
		if !strings.HasSuffix(strings.ToLower(a.Filename), ".nupkg") {
			continue
		}
		raw, err := s.readArtifact(rp.Name, a.RelPath())
		if err != nil {
			return nil, err
		}
		if pkg, ok := index.ReadNuGet(a, raw); ok {
			out = append(out, pkg)
		}
	}
	return out, nil
}

func (s *Server) sendArtifact(w http.ResponseWriter, r *http.Request, rp *store.Repository, art store.Artifact) {
	rc, err := s.files.Open(rp.Name, art.RelPath())
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	if art.SHA256 != "" {
		w.Header().Set("X-Checksum-SHA256", art.SHA256)
	}
	_, _ = io.Copy(w, rc)
}

type digests struct {
	sha1   string
	sha512 string
}

func (s *Server) fileDigests(repo, rel string) (digests, error) {
	rc, err := s.files.Open(repo, rel)
	if err != nil {
		return digests{}, err
	}
	defer rc.Close()
	h1 := sha1.New()
	h512 := sha512.New()
	if _, err := io.Copy(io.MultiWriter(h1, h512), rc); err != nil {
		return digests{}, err
	}
	return digests{
		sha1:   hex.EncodeToString(h1.Sum(nil)),
		sha512: base64.StdEncoding.EncodeToString(h512.Sum(nil)),
	}, nil
}

func (s *Server) readArtifact(repo, rel string) ([]byte, error) {
	rc, err := s.files.Open(repo, rel)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func publicBase(r *http.Request, s *Server) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if s.cfg.Auth.TrustHeaders {
		if p := r.Header.Get("X-Forwarded-Proto"); p == "http" || p == "https" {
			scheme = p
		}
		if h := r.Header.Get("X-Forwarded-Host"); h != "" {
			host = h
		}
	}
	return scheme + "://" + host
}

func escapeRel(rel string) string {
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func writeRawJSON(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
