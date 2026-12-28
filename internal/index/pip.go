package index

import (
	"html"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/repoz/repoz/internal/store"
)

// Normalize applique la normalisation PEP 503 d'un nom de projet.
func Normalize(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(name) {
		if r == '-' || r == '_' || r == '.' {
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
			continue
		}
		b.WriteRune(r)
		prevDash = false
	}
	return strings.Trim(b.String(), "-")
}

// BuildPip construit l'index simple (PEP 503) à partir des artefacts du dépôt.
func BuildPip(arts []store.Artifact) map[string][]byte {
	type link struct {
		name string
		href string
	}
	projects := map[string][]link{}
	for _, a := range arts {
		rel := a.RelPath()
		if strings.HasPrefix(rel, "simple/") || isDebIndex(rel) {
			continue
		}
		proj, ok := projectName(a.Filename)
		if !ok {
			continue
		}
		norm := Normalize(proj)
		if norm == "" {
			continue
		}
		projects[norm] = append(projects[norm], link{
			name: a.Filename,
			href: relURL("simple/"+norm, rel) + "#sha256=" + a.SHA256,
		})
	}

	names := make([]string, 0, len(projects))
	for name := range projects {
		names = append(names, name)
	}
	sort.Strings(names)

	out := map[string][]byte{}
	var root strings.Builder
	root.WriteString("<!DOCTYPE html>\n<html><body>\n")
	for _, name := range names {
		root.WriteString(`<a href="` + html.EscapeString(name) + `/">` + html.EscapeString(name) + "</a><br>\n")
		files := projects[name]
		sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
		var page strings.Builder
		page.WriteString("<!DOCTYPE html>\n<html><body>\n")
		for _, f := range files {
			page.WriteString(`<a href="` + html.EscapeString(f.href) + `">` + html.EscapeString(f.name) + "</a><br>\n")
		}
		page.WriteString("</body></html>\n")
		out["simple/"+name+"/index.html"] = []byte(page.String())
	}
	root.WriteString("</body></html>\n")
	out["simple/index.html"] = []byte(root.String())
	return out
}

func projectName(filename string) (string, bool) {
	lower := strings.ToLower(filename)
	if strings.HasSuffix(lower, ".whl") {
		name, _, ok := parseWheel(filename)
		return name, ok
	}
	return projectFromSdist(filename)
}

func parseWheel(filename string) (name, version string, ok bool) {
	if !strings.HasSuffix(strings.ToLower(filename), ".whl") {
		return "", "", false
	}
	stem := filename[:len(filename)-4]
	parts := strings.Split(stem, "-")
	if len(parts) < 5 {
		return "", "", false
	}
	// Les trois derniers segments sont python, abi et platform.
	// Le build tag, optionnel, précède le tag python et commence par un chiffre.
	end := len(parts) - 3
	if end >= 2 && looksLikeVersion(parts[end-1]) && looksLikeVersion(parts[end-2]) {
		end--
	}
	if end < 2 || !looksLikeVersion(parts[end-1]) {
		return "", "", false
	}
	version = parts[end-1]
	name = strings.Join(parts[:end-1], "-")
	if name == "" {
		return "", "", false
	}
	return name, version, true
}

func projectFromSdist(filename string) (string, bool) {
	lower := strings.ToLower(filename)
	var stem string
	switch {
	case strings.HasSuffix(lower, ".tar.gz"):
		stem = filename[:len(filename)-len(".tar.gz")]
	case strings.HasSuffix(lower, ".tar.bz2"):
		stem = filename[:len(filename)-len(".tar.bz2")]
	case strings.HasSuffix(lower, ".zip"):
		stem = filename[:len(filename)-len(".zip")]
	default:
		return "", false
	}
	parts := strings.Split(stem, "-")
	for i := len(parts) - 1; i >= 1; i-- {
		if looksLikeVersion(parts[i]) {
			name := strings.Join(parts[:i], "-")
			if name == "" {
				return "", false
			}
			return name, true
		}
	}
	return "", false
}

func looksLikeVersion(s string) bool {
	return s != "" && s[0] >= '0' && s[0] <= '9'
}

// relURL calcule un lien relatif. path.Rel n'est pas disponible dans toutes les toolchains.
func relURL(fromDir, target string) string {
	base := strings.Split(strings.Trim(path.Clean("/"+fromDir), "/"), "/")
	dest := strings.Split(strings.Trim(path.Clean("/"+target), "/"), "/")
	if len(base) == 1 && base[0] == "" {
		base = nil
	}
	i := 0
	for i < len(base) && i < len(dest) && base[i] == dest[i] {
		i++
	}
	var out []string
	for range len(base) - i {
		out = append(out, "..")
	}
	for _, p := range dest[i:] {
		out = append(out, url.PathEscape(p))
	}
	if len(out) == 0 {
		return "."
	}
	return strings.Join(out, "/")
}
