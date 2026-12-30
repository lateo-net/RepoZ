package index

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"strings"

	"github.com/repoz/repoz/internal/store"
)

// ReadNPMPackage lit package.json dans l'archive et renvoie les champs utiles au client.
func ReadNPMPackage(tgz []byte) (map[string]any, bool) {
	zr, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil, false
		}
		base := hdr.Name
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		if base != "package.json" {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return nil, false
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, false
		}
		out := map[string]any{}
		for _, key := range []string{"dependencies", "peerDependencies", "optionalDependencies", "bin", "engines", "os", "cpu", "description"} {
			if v, ok := doc[key]; ok {
				out[key] = v
			}
		}
		return out, true
	}
}

// NPMRelease décrit une version publiée dans un dépôt npm.
type NPMRelease struct {
	Package  string
	Version  string
	Artifact store.Artifact
}

// NPMReleases regroupe les archives .tgz par nom de paquet.
// Un chemin `@scope/nom/-/fichier.tgz` fixe le nom ; sinon le nom vient du fichier.
func NPMReleases(arts []store.Artifact) map[string][]NPMRelease {
	out := map[string][]NPMRelease{}
	for _, a := range arts {
		if !strings.HasSuffix(strings.ToLower(a.Filename), ".tgz") {
			continue
		}
		pkg, ver, ok := npmNameVersion(a)
		if !ok {
			continue
		}
		out[pkg] = append(out[pkg], NPMRelease{Package: pkg, Version: ver, Artifact: a})
	}
	return out
}

func npmNameVersion(a store.Artifact) (string, string, bool) {
	rel := a.RelPath()
	pkg := ""
	if i := strings.Index(rel, "/-/"); i > 0 {
		pkg = rel[:i]
	}
	name, ver, ok := splitNPMFile(a.Filename)
	if !ok {
		return "", "", false
	}
	if pkg == "" {
		pkg = name
	}
	return pkg, ver, true
}

func splitNPMFile(filename string) (string, string, bool) {
	stem := filename[:len(filename)-len(".tgz")]
	parts := strings.Split(stem, "-")
	for i := len(parts) - 1; i >= 1; i-- {
		if parts[i] != "" && parts[i][0] >= '0' && parts[i][0] <= '9' {
			name := strings.Join(parts[:i], "-")
			if name == "" {
				return "", "", false
			}
			return name, parts[i], true
		}
	}
	return "", "", false
}

// LatestVersion retourne la version la plus élevée selon la comparaison numérique.
func LatestVersion(versions []string) string {
	best := ""
	for _, v := range versions {
		if best == "" || CompareVersion(v, best) > 0 {
			best = v
		}
	}
	return best
}
