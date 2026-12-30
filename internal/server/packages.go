package server

import (
	"context"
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
	"github.com/repoz/repoz/internal/peer"
	"github.com/repoz/repoz/internal/storage"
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
		if loc := s.peerPackageLocation(r, rp, rel); loc != "" {
			http.Redirect(w, r, loc, http.StatusFound)
			return true
		}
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
		entry := map[string]any{
			"name":    rels.Package,
			"version": rels.Version,
			"dist": map[string]string{
				"tarball":   tarball,
				"shasum":    sums.sha1,
				"integrity": "sha512-" + sums.sha512,
			},
		}
		if raw, err := s.readArtifact(rp.Name, rels.Artifact.RelPath()); err == nil {
			if meta, ok := index.ReadNPMPackage(raw); ok {
				for k, v := range meta {
					entry[k] = v
				}
			}
		}
		versions[rels.Version] = entry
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
		if loc := s.peerPackageLocation(r, rp, rel); loc != "" {
			http.Redirect(w, r, loc, http.StatusFound)
			return true
		}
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
	if s.pullCargo(r, rp, name, version) {
		arts, err = s.store.ListAllArtifacts(r.Context(), rp.ID)
		if err == nil {
			for _, c := range index.CargoCrates(arts) {
				if c.Name == strings.ToLower(name) && c.Version == version {
					s.sendArtifact(w, r, rp, c.Artifact)
					return true
				}
			}
		}
	}
	for _, item := range s.remoteCatalog(r.Context()) {
		if item.Item.Repo != rp.Name {
			continue
		}
		n, v, ok := index.CargoFile(item.Item.Path)
		if ok && n == strings.ToLower(name) && v == version {
			if s.proxyFromPeer(w, r, rp.Name, item.Item.Path) {
				return true
			}
		}
	}
	if loc := s.peerCargoLocation(r, rp, name, version); loc != "" {
		http.Redirect(w, r, loc, http.StatusFound)
		return true
	}
	http.NotFound(w, r)
	return true
}

func (s *Server) pullCargo(r *http.Request, rp *store.Repository, name, version string) bool {
	if !s.cfg.Replication.Enabled || !s.cfg.ReplicatesRepo(rp.Name) {
		return false
	}
	for _, item := range s.remoteCatalog(r.Context()) {
		if item.Item.Repo != rp.Name {
			continue
		}
		n, v, ok := index.CargoFile(item.Item.Path)
		if !ok || n != strings.ToLower(name) || v != version {
			continue
		}
		return s.pullMissing(r.Context(), rp.Name, item.Item.Path)
	}
	return false
}

func (s *Server) peerCargoLocation(r *http.Request, rp *store.Repository, name, version string) string {
	for _, item := range s.remoteCatalog(r.Context()) {
		if item.Item.Repo != rp.Name {
			continue
		}
		n, v, ok := index.CargoFile(item.Item.Path)
		if ok && n == strings.ToLower(name) && v == version {
			return peer.PublicURL(item.BaseURL, rp.Name, item.Item.Path)
		}
	}
	return ""
}

func (s *Server) serveNuGet(w http.ResponseWriter, r *http.Request, rp *store.Repository, rel string) bool {
	rel = strings.Trim(rel, "/")
	base := publicBase(r, s) + "/r/" + url.PathEscape(rp.Name)
	if rel == "index.json" || rel == "v3/index.json" {
		writeRawJSON(w, http.StatusOK, map[string]any{
			"version": "3.0.0",
			"resources": []map[string]string{
				{"@id": base + "/v3-flatcontainer/", "@type": "PackageBaseAddress/3.0.0"},
				{"@id": base + "/v3/registration/", "@type": "RegistrationsBaseUrl"},
				{"@id": base + "/v3/registration/", "@type": "RegistrationsBaseUrl/3.4.0"},
				{"@id": base + "/v3/registration/", "@type": "RegistrationsBaseUrl/3.6.0"},
				{"@id": base + "/query", "@type": "SearchQueryService"},
				{"@id": base + "/query", "@type": "SearchQueryService/3.0.0-beta"},
				{"@id": base + "/query", "@type": "SearchQueryService/3.0.0-rc"},
				{"@id": base + "/", "@type": "PackagePublish/2.0.0"},
			},
		})
		return true
	}
	if rel == "query" {
		return s.serveNuGetSearch(w, r, rp)
	}
	if strings.HasPrefix(rel, "v3/registration/") {
		return s.serveNuGetRegistration(w, r, rp, strings.TrimPrefix(rel, "v3/registration/"))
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
			if loc := s.peerPackageLocation(r, rp, rel); loc != "" {
				http.Redirect(w, r, loc, http.StatusFound)
				return true
			}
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
		if s.pullNuGet(w, r, rp, rel, parts[0], parts[1]) {
			return true
		}
		http.NotFound(w, r)
		return true
	}
	if len(parts) == 3 && strings.HasSuffix(strings.ToLower(parts[2]), ".nuspec") {
		for _, p := range pkgs {
			if strings.EqualFold(p.ID, parts[0]) && strings.EqualFold(p.Version, parts[1]) {
				raw, err := s.readArtifact(rp.Name, p.Artifact.RelPath())
				if err != nil {
					http.Error(w, "erreur interne", http.StatusInternalServerError)
					return true
				}
				nuspec, ok := index.NuGetNuspec(raw)
				if !ok {
					http.NotFound(w, r)
					return true
				}
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write(nuspec)
				return true
			}
		}
		http.NotFound(w, r)
		return true
	}
	return false
}

func (s *Server) serveNuGetSearch(w http.ResponseWriter, r *http.Request, rp *store.Repository) bool {
	pkgs, err := s.nugetPackages(r, rp)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return true
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	base := publicBase(r, s) + "/r/" + url.PathEscape(rp.Name)
	type versionHit struct {
		Version string `json:"version"`
		ID      string `json:"@id"`
	}
	type hit struct {
		ID       string       `json:"@id"`
		Name     string       `json:"id"`
		Version  string       `json:"version"`
		Versions []versionHit `json:"versions"`
	}
	grouped := map[string][]index.NuGetPackage{}
	order := []string{}
	for _, p := range pkgs {
		key := strings.ToLower(p.ID)
		if q != "" && !strings.Contains(key, q) {
			continue
		}
		if _, ok := grouped[key]; !ok {
			order = append(order, key)
		}
		grouped[key] = append(grouped[key], p)
	}
	sort.Strings(order)
	data := make([]hit, 0, len(order))
	for _, key := range order {
		list := grouped[key]
		sort.Slice(list, func(i, j int) bool { return index.CompareVersion(list[i].Version, list[j].Version) < 0 })
		latest := list[len(list)-1]
		reg := base + "/v3/registration/" + key + "/index.json"
		item := hit{ID: reg, Name: latest.ID, Version: latest.Version}
		for _, p := range list {
			item.Versions = append(item.Versions, versionHit{
				Version: p.Version,
				ID:      base + "/v3/registration/" + key + "/" + strings.ToLower(p.Version) + ".json",
			})
		}
		data = append(data, item)
	}
	writeRawJSON(w, http.StatusOK, map[string]any{"totalHits": len(data), "data": data})
	return true
}

// serveNuGetRegistration répond à l'index d'enregistrement et aux feuilles de version.
func (s *Server) serveNuGetRegistration(w http.ResponseWriter, r *http.Request, rp *store.Repository, rest string) bool {
	rest = strings.Trim(rest, "/")
	pkgs, err := s.nugetPackages(r, rp)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return true
	}
	base := publicBase(r, s) + "/r/" + url.PathEscape(rp.Name)
	if strings.HasSuffix(rest, "/index.json") {
		id := strings.TrimSuffix(rest, "/index.json")
		var list []index.NuGetPackage
		for _, p := range pkgs {
			if strings.EqualFold(p.ID, id) {
				list = append(list, p)
			}
		}
		if len(list) == 0 {
			http.NotFound(w, r)
			return true
		}
		sort.Slice(list, func(i, j int) bool { return index.CompareVersion(list[i].Version, list[j].Version) < 0 })
		items := make([]map[string]any, 0, len(list))
		for _, p := range list {
			items = append(items, nugetLeaf(base, p))
		}
		writeRawJSON(w, http.StatusOK, map[string]any{
			"count": 1,
			"items": []map[string]any{{
				"@id":   base + "/v3/registration/" + strings.ToLower(id) + "/index.json#page/" + strings.ToLower(list[0].Version) + "/" + strings.ToLower(list[len(list)-1].Version),
				"count": len(items),
				"lower": list[0].Version,
				"upper": list[len(list)-1].Version,
				"items": items,
			}},
		})
		return true
	}
	if strings.HasSuffix(strings.ToLower(rest), ".json") {
		leaf := strings.TrimSuffix(rest, ".json")
		slash := strings.LastIndex(leaf, "/")
		if slash <= 0 {
			http.NotFound(w, r)
			return true
		}
		id, version := leaf[:slash], leaf[slash+1:]
		for _, p := range pkgs {
			if strings.EqualFold(p.ID, id) && strings.EqualFold(p.Version, version) {
				writeRawJSON(w, http.StatusOK, nugetLeaf(base, p))
				return true
			}
		}
		http.NotFound(w, r)
		return true
	}
	return false
}

func nugetLeaf(base string, p index.NuGetPackage) map[string]any {
	id := strings.ToLower(p.ID)
	ver := strings.ToLower(p.Version)
	content := base + "/v3-flatcontainer/" + id + "/" + ver + "/" + id + "." + ver + ".nupkg"
	leaf := base + "/v3/registration/" + id + "/" + ver + ".json"
	return map[string]any{
		"@id":            leaf,
		"packageContent": content,
		"catalogEntry": map[string]any{
			"@id":     leaf,
			"id":      p.ID,
			"version": p.Version,
			"listed":  true,
		},
	}
}

func (s *Server) pullNuGet(w http.ResponseWriter, r *http.Request, rp *store.Repository, rel, id, version string) bool {
	pulled := false
	if s.cfg.Replication.Enabled && s.cfg.ReplicatesRepo(rp.Name) {
		for _, item := range s.remoteCatalog(r.Context()) {
			if item.Item.Repo != rp.Name || !strings.HasSuffix(strings.ToLower(item.Item.Path), ".nupkg") {
				continue
			}
			if s.pullMissing(r.Context(), rp.Name, item.Item.Path) {
				pulled = true
			}
		}
	}
	if pulled {
		pkgs, err := s.nugetPackages(r, rp)
		if err != nil {
			return false
		}
		for _, p := range pkgs {
			if strings.EqualFold(p.ID, id) && strings.EqualFold(p.Version, version) {
				s.sendArtifact(w, r, rp, p.Artifact)
				return true
			}
		}
	}
	for _, item := range s.remoteCatalog(r.Context()) {
		if item.Item.Repo != rp.Name || !strings.HasSuffix(strings.ToLower(item.Item.Path), ".nupkg") {
			continue
		}
		if s.proxyFromPeer(w, r, rp.Name, item.Item.Path) {
			return true
		}
	}
	for _, item := range s.remoteCatalog(r.Context()) {
		if item.Item.Repo == rp.Name {
			http.Redirect(w, r, strings.TrimRight(item.BaseURL, "/")+r.URL.EscapedPath(), http.StatusFound)
			return true
		}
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
	if rp, err := s.store.GetRepositoryByName(context.Background(), repo); err == nil {
		dir, filename, splitErr := storage.SplitPath(rel)
		if splitErr == nil {
			if art, err := s.store.GetArtifact(context.Background(), rp.ID, dir, filename); err == nil {
				d := parseDigests(art.Metadata)
				if d.SHA1 != "" && d.SHA512 != "" {
					return digests{sha1: d.SHA1, sha512: d.SHA512}, nil
				}
			}
		}
	}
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

func (s *Server) peerPackageLocation(r *http.Request, rp *store.Repository, rel string) string {
	var remote []store.Artifact
	base := ""
	for _, item := range s.remoteCatalog(r.Context()) {
		if item.Item.Repo != rp.Name {
			continue
		}
		dir, file, err := storage.SplitPath(item.Item.Path)
		if err != nil {
			continue
		}
		remote = append(remote, store.Artifact{Path: dir, Filename: file, SHA256: item.Item.SHA256, Size: item.Item.Size})
		if base == "" {
			base = item.BaseURL
		}
	}
	if base == "" {
		return ""
	}
	switch rp.Type {
	case "npm":
		if len(index.NPMReleases(remote)[rel]) == 0 {
			return ""
		}
	case "cargo":
		found := false
		for _, c := range index.CargoCrates(remote) {
			if index.CargoIndexPath(c.Name) == rel {
				found = true
				break
			}
		}
		if !found {
			return ""
		}
	case "nuget":
		found := false
		for _, a := range remote {
			if strings.Contains(rel, "/") && strings.Contains(strings.ToLower(a.Filename), strings.ToLower(strings.Split(rel, "/")[1])) {
				found = true
				break
			}
		}
		if !found && rel != "index.json" {
			return ""
		}
	}
	return strings.TrimRight(base, "/") + "/r/" + rp.Name + "/" + rel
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
