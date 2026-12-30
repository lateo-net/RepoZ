package vuln

import (
	"strings"

	"github.com/repoz/repoz/internal/index"
)

// Package identifie un artefact par écosystème, nom et version.
type Package struct {
	Ecosystem string
	Name      string
	Version   string
}

// Identify déduit le paquet d'un nom de fichier selon le type de dépôt.
func Identify(repoType, filename string) (Package, bool) {
	switch repoType {
	case "pip":
		name, ver, ok := pipVersion(filename)
		if !ok {
			return Package{}, false
		}
		return Package{Ecosystem: "pypi", Name: index.Normalize(name), Version: ver}, true
	case "deb":
		name, ver, ok := debVersion(filename)
		if !ok {
			return Package{}, false
		}
		return Package{Ecosystem: "debian", Name: name, Version: ver}, true
	case "rpm":
		name, ver, ok := rpmVersion(filename)
		if !ok {
			return Package{}, false
		}
		return Package{Ecosystem: "rpm", Name: strings.ToLower(name), Version: ver}, true
	case "npm":
		name, ver, ok := sdistVersion(filename)
		if !ok {
			return Package{}, false
		}
		return Package{Ecosystem: "npm", Name: strings.ToLower(name), Version: ver}, true
	case "conda":
		name, ver, ok := condaVersion(filename)
		if !ok {
			return Package{}, false
		}
		return Package{Ecosystem: "conda", Name: strings.ToLower(name), Version: ver}, true
	case "cargo":
		name, ver, ok := index.CargoFile(filename)
		if !ok {
			return Package{}, false
		}
		return Package{Ecosystem: "cargo", Name: name, Version: ver}, true
	case "nuget":
		name, ver, ok := nugetVersion(filename)
		if !ok {
			return Package{}, false
		}
		return Package{Ecosystem: "nuget", Name: strings.ToLower(name), Version: ver}, true
	default:
		return Package{}, false
	}
}

func pipVersion(filename string) (string, string, bool) {
	if strings.HasSuffix(strings.ToLower(filename), ".whl") {
		return parseWheel(filename)
	}
	return sdistVersion(filename)
}

func parseWheel(filename string) (name, version string, ok bool) {
	lower := strings.ToLower(filename)
	if !strings.HasSuffix(lower, ".whl") {
		return "", "", false
	}
	parts := strings.Split(filename[:len(filename)-4], "-")
	if len(parts) < 5 {
		return "", "", false
	}
	end := len(parts) - 3
	if end >= 2 && looksNumeric(parts[end-1]) && looksNumeric(parts[end-2]) {
		end--
	}
	if end < 2 || !looksNumeric(parts[end-1]) {
		return "", "", false
	}
	return strings.Join(parts[:end-1], "-"), parts[end-1], true
}

func sdistVersion(filename string) (string, string, bool) {
	lower := strings.ToLower(filename)
	var stem string
	switch {
	case strings.HasSuffix(lower, ".tar.gz"):
		stem = filename[:len(filename)-len(".tar.gz")]
	case strings.HasSuffix(lower, ".tgz"):
		stem = filename[:len(filename)-len(".tgz")]
	case strings.HasSuffix(lower, ".zip"):
		stem = filename[:len(filename)-len(".zip")]
	default:
		return "", "", false
	}
	parts := strings.Split(stem, "-")
	for i := len(parts) - 1; i >= 1; i-- {
		if looksNumeric(parts[i]) {
			name := strings.Join(parts[:i], "-")
			if name == "" {
				return "", "", false
			}
			return name, parts[i], true
		}
	}
	return "", "", false
}

func debVersion(filename string) (string, string, bool) {
	if !strings.HasSuffix(strings.ToLower(filename), ".deb") {
		return "", "", false
	}
	base := filename[:len(filename)-4]
	parts := strings.SplitN(base, "_", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func rpmVersion(filename string) (string, string, bool) {
	lower := strings.ToLower(filename)
	if !strings.HasSuffix(lower, ".rpm") {
		return "", "", false
	}
	base := filename[:len(filename)-4]
	if i := strings.LastIndex(base, "."); i > 0 && isArch(base[i+1:]) {
		base = base[:i]
	}
	rel := strings.LastIndex(base, "-")
	if rel <= 0 {
		return "", "", false
	}
	rest := base[:rel]
	ver := strings.LastIndex(rest, "-")
	if ver <= 0 || !looksNumeric(rest[ver+1:]) {
		return "", "", false
	}
	return rest[:ver], rest[ver+1:], true
}

func condaVersion(filename string) (string, string, bool) {
	lower := strings.ToLower(filename)
	stem := filename
	switch {
	case strings.HasSuffix(lower, ".tar.bz2"):
		stem = filename[:len(filename)-len(".tar.bz2")]
	case strings.HasSuffix(lower, ".conda"):
		stem = filename[:len(filename)-len(".conda")]
	default:
		return "", "", false
	}
	parts := strings.Split(stem, "-")
	if len(parts) < 3 || !looksNumeric(parts[len(parts)-2]) {
		return "", "", false
	}
	name := strings.Join(parts[:len(parts)-2], "-")
	if name == "" {
		return "", "", false
	}
	return name, parts[len(parts)-2], true
}

func nugetVersion(filename string) (string, string, bool) {
	if !strings.HasSuffix(strings.ToLower(filename), ".nupkg") {
		return "", "", false
	}
	stem := filename[:len(filename)-len(".nupkg")]
	parts := strings.Split(stem, ".")
	for i := 1; i < len(parts); i++ {
		if looksNumeric(parts[i]) {
			name := strings.Join(parts[:i], ".")
			ver := strings.Join(parts[i:], ".")
			if name == "" || ver == "" {
				return "", "", false
			}
			return name, ver, true
		}
	}
	return "", "", false
}

func looksNumeric(s string) bool {
	return s != "" && s[0] >= '0' && s[0] <= '9'
}

func isArch(s string) bool {
	switch strings.ToLower(s) {
	case "noarch", "src", "x86_64", "aarch64", "i686", "i386", "ppc64le", "s390x", "armv7hl":
		return true
	default:
		return false
	}
}

// NormEco ramène les noms d'écosystème des fichiers importés à une valeur stable.
func NormEco(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pypi", "pip", "python":
		return "pypi"
	case "debian", "deb":
		return "debian"
	case "npm", "node", "nodejs":
		return "npm"
	case "crates.io", "cargo", "crates":
		return "cargo"
	case "conda":
		return "conda"
	case "nuget":
		return "nuget"
	case "rpm", "redhat", "almalinux", "rocky", "fedora":
		return "rpm"
	case "go", "golang":
		return "go"
	case "maven":
		return "maven"
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

// NormPackage normalise le nom selon l'écosystème.
func NormPackage(eco, name string) string {
	name = strings.TrimSpace(name)
	if eco == "pypi" {
		return index.Normalize(name)
	}
	return strings.ToLower(name)
}
