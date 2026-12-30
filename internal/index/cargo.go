package index

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"path"
	"strings"

	"github.com/repoz/repoz/internal/store"
)

// CargoCrate est une version indexable d'un crate.
type CargoCrate struct {
	Name     string
	Version  string
	Artifact store.Artifact
}

// CargoIndexPath retourne le chemin sparse d'un nom de crate.
func CargoIndexPath(name string) string {
	name = strings.ToLower(name)
	switch len(name) {
	case 0:
		return ""
	case 1:
		return "1/" + name
	case 2:
		return "2/" + name
	case 3:
		return "3/" + name[:1] + "/" + name
	default:
		return name[:2] + "/" + name[2:4] + "/" + name
	}
}

// CargoFile lit le nom et la version d'un chemin de crate.
func CargoFile(rel string) (string, string, bool) {
	base := rel
	if i := strings.LastIndex(rel, "/"); i >= 0 {
		base = rel[i+1:]
	}
	if !strings.HasSuffix(strings.ToLower(base), ".crate") {
		return "", "", false
	}
	name, ver, ok := splitCargoFile(base)
	if !ok {
		return "", "", false
	}
	return strings.ToLower(name), ver, true
}

// CargoCrates liste les fichiers .crate dont le nom suit nom-version.crate.
func CargoCrates(arts []store.Artifact) []CargoCrate {
	var out []CargoCrate
	for _, a := range arts {
		if !strings.HasSuffix(strings.ToLower(a.Filename), ".crate") {
			continue
		}
		name, ver, ok := splitCargoFile(a.Filename)
		if !ok {
			continue
		}
		out = append(out, CargoCrate{Name: strings.ToLower(name), Version: ver, Artifact: a})
	}
	return out
}

func splitCargoFile(filename string) (string, string, bool) {
	stem := filename[:len(filename)-len(".crate")]
	i := strings.LastIndex(stem, "-")
	if i <= 0 || i == len(stem)-1 {
		return "", "", false
	}
	ver := stem[i+1:]
	if ver[0] < '0' || ver[0] > '9' {
		return "", "", false
	}
	return stem[:i], ver, true
}

// CargoIndexLine construit une ligne de l'index sparse.
func CargoIndexLine(c CargoCrate, crate []byte) ([]byte, error) {
	deps, features := parseCargoManifest(c.Name, c.Version, crate)
	if deps == nil {
		deps = []map[string]any{}
	}
	if features == nil {
		features = map[string][]string{}
	}
	line := map[string]any{
		"name":     c.Name,
		"vers":     c.Version,
		"deps":     deps,
		"cksum":    c.Artifact.SHA256,
		"features": features,
		"yanked":   false,
	}
	return json.Marshal(line)
}

func parseCargoManifest(name, version string, crate []byte) ([]map[string]any, map[string][]string) {
	if len(crate) == 0 {
		return nil, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(crate))
	if err != nil {
		return nil, nil
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	want := name + "-" + version + "/Cargo.toml"
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil, nil
		}
		if hdr.Name != want && path.Base(hdr.Name) != "Cargo.toml" {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return nil, nil
		}
		return parseCargoTOML(string(body))
	}
}

func parseCargoTOML(src string) ([]map[string]any, map[string][]string) {
	var deps []map[string]any
	features := map[string][]string{}
	section := ""
	depTable := ""
	tableKind := "normal"
	pending := map[string]any{}
	flushDep := func() {
		if depTable == "" {
			return
		}
		req, _ := pending["version"].(string)
		dep := cargoDep(depTable, req, pending)
		dep["kind"] = tableKind
		deps = append(deps, dep)
		depTable = ""
		pending = map[string]any{}
	}
	for _, raw := range strings.Split(src, "\n") {
		line := strings.TrimSpace(stripTOMLComment(raw))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flushDep()
			section = strings.Trim(line, "[]")
			switch {
			case strings.HasPrefix(section, "dependencies."):
				depTable = strings.TrimPrefix(section, "dependencies.")
				tableKind = "normal"
				section = "dependencies"
			case strings.HasPrefix(section, "dev-dependencies."):
				depTable = strings.TrimPrefix(section, "dev-dependencies.")
				tableKind = "dev"
				section = "dev-dependencies"
			case strings.HasPrefix(section, "build-dependencies."):
				depTable = strings.TrimPrefix(section, "build-dependencies.")
				tableKind = "build"
				section = "build-dependencies"
			case strings.Contains(section, ".dependencies."):
				_, name, _ := strings.Cut(section, ".dependencies.")
				depTable = name
				tableKind = "normal"
				section = "dependencies"
			case strings.HasSuffix(section, ".dependencies"):
				// [target.'cfg(...)'.dependencies] et [target.x86_64-unknown-linux-gnu.dependencies]
				section = "dependencies"
				tableKind = "normal"
			}
			continue
		}
		key, val, ok := splitTOMLAssign(line)
		if !ok {
			continue
		}
		switch section {
		case "dependencies", "dev-dependencies", "build-dependencies":
			kind := "normal"
			if section == "dev-dependencies" {
				kind = "dev"
			} else if section == "build-dependencies" {
				kind = "build"
			}
			if depTable != "" {
				pending[key] = tomlScalar(val)
				continue
			}
			dep := cargoDepFromValue(key, val)
			dep["kind"] = kind
			deps = append(deps, dep)
		case "features":
			features[key] = tomlStringList(val)
		}
	}
	flushDep()
	return deps, features
}

func cargoDepFromValue(name, val string) map[string]any {
	val = strings.TrimSpace(val)
	if strings.HasPrefix(val, "{") {
		inner := map[string]any{}
		body := strings.TrimSuffix(strings.TrimPrefix(val, "{"), "}")
		for _, part := range splitTOMLList(body) {
			k, v, ok := splitTOMLAssign(part)
			if ok {
				inner[k] = tomlScalar(v)
			}
		}
		req, _ := inner["version"].(string)
		if req == "" {
			if ws, _ := inner["workspace"].(bool); ws {
				req = "*"
			}
		}
		return cargoDep(name, req, inner)
	}
	return cargoDep(name, unquoteTOML(val), nil)
}

func cargoDep(name, req string, extra map[string]any) map[string]any {
	dep := map[string]any{
		"name":             name,
		"req":              req,
		"features":         []string{},
		"optional":         false,
		"default_features": true,
		"target":           nil,
		"kind":             "normal",
		"registry":         nil,
	}
	if extra == nil {
		return dep
	}
	if v, ok := extra["optional"].(bool); ok {
		dep["optional"] = v
	}
	if v, ok := extra["default-features"].(bool); ok {
		dep["default_features"] = v
	}
	if v, ok := extra["default_features"].(bool); ok {
		dep["default_features"] = v
	}
	if v, ok := extra["features"].([]string); ok {
		dep["features"] = v
	}
	if v, ok := extra["package"].(string); ok && v != "" {
		dep["package"] = v
	}
	return dep
}

func stripTOMLComment(line string) string {
	inStr := false
	for i := 0; i < len(line); i++ {
		if line[i] == '"' {
			inStr = !inStr
		}
		if line[i] == '#' && !inStr {
			return line[:i]
		}
	}
	return line
}

func splitTOMLAssign(line string) (string, string, bool) {
	i := strings.IndexByte(line, '=')
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
}

func unquoteTOML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func tomlScalar(s string) any {
	s = strings.TrimSpace(s)
	switch s {
	case "true":
		return true
	case "false":
		return false
	}
	if strings.HasPrefix(s, "[") {
		return tomlStringList(s)
	}
	return unquoteTOML(s)
}

func tomlStringList(s string) []string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	var out []string
	for _, part := range splitTOMLList(s) {
		part = unquoteTOML(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func splitTOMLList(s string) []string {
	var out []string
	var cur strings.Builder
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			inStr = !inStr
		}
		if c == ',' && !inStr {
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if strings.TrimSpace(cur.String()) != "" {
		out = append(out, strings.TrimSpace(cur.String()))
	}
	return out
}
