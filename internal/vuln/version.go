package vuln

import "github.com/repoz/repoz/internal/index"

// Affected indique si la version est touchée par un intervalle ou une version exacte.
// La comparaison suit l'écosystème : PEP 440, Debian, RPM ou SemVer.
func Affected(eco, exact, introduced, fixed, version string) bool {
	if version == "" {
		return false
	}
	if exact != "" {
		return Compare(eco, version, exact) == 0
	}
	if introduced == "" && fixed == "" {
		return false
	}
	if introduced != "" && introduced != "0" && Compare(eco, version, introduced) < 0 {
		return false
	}
	if fixed != "" && Compare(eco, version, fixed) >= 0 {
		return false
	}
	return true
}

// Compare compare deux versions dans l'ordre de l'écosystème.
func Compare(eco, a, b string) int {
	switch eco {
	case "pypi":
		return index.ComparePEP440(a, b)
	case "debian":
		return index.CompareDebian(a, b)
	case "rpm":
		return index.CompareRPM(a, b)
	case "npm", "cargo", "nuget":
		return index.CompareVersion(a, b)
	case "conda":
		return index.ComparePEP440(a, b)
	default:
		return index.CompareVersion(a, b)
	}
}
