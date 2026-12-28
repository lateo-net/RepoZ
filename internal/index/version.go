package index

import (
	"strconv"
	"strings"
	"unicode"
)

// CompareVersion compare deux versions selon SemVer.
// Une préversion précède la version finale, et 1.9.0 précède 1.10.0.
func CompareVersion(a, b string) int {
	if c, ok := compareSemver(a, b); ok {
		return c
	}
	return compareNumeric(a, b)
}

// ComparePEP440 compare deux versions Python (PEP 440).
func ComparePEP440(a, b string) int {
	pa, oka := parsePEP440(a)
	pb, okb := parsePEP440(b)
	if !oka || !okb {
		return compareNumeric(a, b)
	}
	return pa.cmp(pb)
}

// CompareDebian compare deux versions Debian (epoch, amont, révision).
func CompareDebian(a, b string) int {
	ea, ua, ra := splitDebian(a)
	eb, ub, rb := splitDebian(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := debVerRevCmp(ua, ub); c != 0 {
		return c
	}
	return debVerRevCmp(ra, rb)
}

// CompareRPM compare deux versions RPM.
func CompareRPM(a, b string) int {
	ea, ra := splitRPMEpoch(a)
	eb, rb := splitRPMEpoch(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	return rpmVerCmp(ra, rb)
}

func compareSemver(a, b string) (int, bool) {
	pa, oka := parseSemver(a)
	pb, okb := parseSemver(b)
	if !oka || !okb {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if pa.core[i] != pb.core[i] {
			if pa.core[i] < pb.core[i] {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case len(pa.pre) == 0 && len(pb.pre) == 0:
		return 0, true
	case len(pa.pre) == 0:
		return 1, true
	case len(pb.pre) == 0:
		return -1, true
	}
	n := len(pa.pre)
	if len(pb.pre) < n {
		n = len(pb.pre)
	}
	for i := 0; i < n; i++ {
		if c := cmpSemverIdent(pa.pre[i], pb.pre[i]); c != 0 {
			return c, true
		}
	}
	if len(pa.pre) < len(pb.pre) {
		return -1, true
	}
	if len(pa.pre) > len(pb.pre) {
		return 1, true
	}
	return 0, true
}

type semver struct {
	core [3]int
	pre  []string
}

func parseSemver(s string) (semver, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return semver{}, false
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var pre []string
	if i := strings.IndexByte(s, '-'); i >= 0 {
		pre = strings.Split(s[i+1:], ".")
		s = s[:i]
		if len(pre) == 1 && pre[0] == "" {
			return semver{}, false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return semver{}, false
	}
	var out semver
	out.pre = pre
	for i, p := range parts {
		if p == "" || !allDigits(p) {
			return semver{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return semver{}, false
		}
		out.core[i] = n
	}
	return out, true
}

func cmpSemverIdent(a, b string) int {
	an, aerr := strconv.Atoi(a)
	bn, berr := strconv.Atoi(b)
	aNum := aerr == nil && allDigits(a)
	bNum := berr == nil && allDigits(b)
	switch {
	case aNum && bNum:
		if an < bn {
			return -1
		}
		if an > bn {
			return 1
		}
		return 0
	case aNum:
		return -1
	case bNum:
		return 1
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

type pep440 struct {
	epoch   int
	release []int
	pre     *pepPre
	post    *int
	dev     *int
	local   []string
}

type pepPre struct {
	kind int // 0 alpha, 1 beta, 2 rc
	num  int
}

func (p pep440) cmp(o pep440) int {
	if p.epoch != o.epoch {
		return cmpInt(p.epoch, o.epoch)
	}
	if c := cmpRelease(p.release, o.release); c != 0 {
		return c
	}
	if c := cmpPEPSuffix(p, o); c != 0 {
		return c
	}
	return cmpLocal(p.local, o.local)
}

func cmpPEPSuffix(a, b pep440) int {
	ap, bp := pepPreKey(a), pepPreKey(b)
	if ap.rank != bp.rank {
		return cmpInt(ap.rank, bp.rank)
	}
	if ap.kind != bp.kind {
		return cmpInt(ap.kind, bp.kind)
	}
	if ap.num != bp.num {
		return cmpInt(ap.num, bp.num)
	}
	apost, bpost := pepPostKey(a.post), pepPostKey(b.post)
	if apost != bpost {
		return cmpInt(apost, bpost)
	}
	return cmpInt(pepDevKey(a.dev), pepDevKey(b.dev))
}

type pepPreRank struct {
	rank int
	kind int
	num  int
}

func pepPreKey(p pep440) pepPreRank {
	if p.pre == nil && p.post == nil && p.dev != nil {
		return pepPreRank{rank: -1}
	}
	if p.pre == nil {
		return pepPreRank{rank: 1}
	}
	return pepPreRank{rank: 0, kind: p.pre.kind, num: p.pre.num}
}

func pepPostKey(post *int) int {
	if post == nil {
		return -1
	}
	return *post
}

func pepDevKey(dev *int) int {
	if dev == nil {
		return int(^uint(0) >> 1)
	}
	return *dev
}

func cmpRelease(a, b []int) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av != bv {
			return cmpInt(av, bv)
		}
	}
	return 0
}

func cmpLocal(a, b []string) int {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	if len(a) == 0 {
		return -1
	}
	if len(b) == 0 {
		return 1
	}
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if c := cmpSemverIdent(a[i], b[i]); c != 0 {
			// PEP 440 : un segment numérique est supérieur à un segment textuel.
			an, aok := localNum(a[i])
			bn, bok := localNum(b[i])
			switch {
			case aok && bok:
				if an != bn {
					return cmpInt(an, bn)
				}
			case aok:
				return 1
			case bok:
				return -1
			case a[i] < b[i]:
				return -1
			case a[i] > b[i]:
				return 1
			}
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

func localNum(s string) (int, bool) {
	if !allDigits(s) {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

func parsePEP440(s string) (pep440, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return pep440{}, false
	}
	var out pep440
	if i := strings.IndexByte(s, '!'); i >= 0 {
		if !allDigits(s[:i]) {
			return pep440{}, false
		}
		n, err := strconv.Atoi(s[:i])
		if err != nil {
			return pep440{}, false
		}
		out.epoch = n
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		local := s[i+1:]
		s = s[:i]
		if local == "" {
			return pep440{}, false
		}
		out.local = splitLocal(local)
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		n, err := strconv.Atoi(s[i:j])
		if err != nil {
			return pep440{}, false
		}
		out.release = append(out.release, n)
		i = j
		if i < len(s) && s[i] == '.' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			i++
			continue
		}
		break
	}
	if len(out.release) == 0 {
		return pep440{}, false
	}
	rest := s[i:]
	rest = strings.TrimLeft(rest, ".-_")
	for rest != "" {
		kind, num, next, ok := readPEPSuffix(rest)
		if !ok {
			return pep440{}, false
		}
		switch kind {
		case "pre":
			if out.pre != nil {
				return pep440{}, false
			}
			out.pre = num.pre
		case "post":
			if out.post != nil {
				return pep440{}, false
			}
			v := num.n
			out.post = &v
		case "dev":
			if out.dev != nil {
				return pep440{}, false
			}
			v := num.n
			out.dev = &v
		}
		rest = strings.TrimLeft(next, ".-_")
	}
	return out, true
}

type pepNum struct {
	n   int
	pre *pepPre
}

func readPEPSuffix(s string) (string, pepNum, string, bool) {
	type label struct {
		name string
		kind string
		pre  int
	}
	labels := []label{
		{"alpha", "pre", 0}, {"beta", "pre", 1}, {"preview", "pre", 2},
		{"pre", "pre", 2}, {"rc", "pre", 2}, {"a", "pre", 0}, {"b", "pre", 1}, {"c", "pre", 2},
		{"post", "post", 0}, {"rev", "post", 0}, {"r", "post", 0},
		{"dev", "dev", 0},
	}
	for _, lab := range labels {
		if !strings.HasPrefix(s, lab.name) {
			continue
		}
		rest := s[len(lab.name):]
		rest = strings.TrimLeft(rest, ".-_")
		n := 0
		j := 0
		for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
			j++
		}
		if j > 0 {
			v, err := strconv.Atoi(rest[:j])
			if err != nil {
				return "", pepNum{}, "", false
			}
			n = v
			rest = rest[j:]
		}
		if lab.kind == "pre" {
			return "pre", pepNum{pre: &pepPre{kind: lab.pre, num: n}}, rest, true
		}
		return lab.kind, pepNum{n: n}, rest, true
	}
	// Forme implicite de post-version : 1.0-1.
	if s != "" && s[0] >= '0' && s[0] <= '9' {
		j := 0
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		n, err := strconv.Atoi(s[:j])
		if err != nil {
			return "", pepNum{}, "", false
		}
		return "post", pepNum{n: n}, s[j:], true
	}
	return "", pepNum{}, "", false
}

func splitLocal(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	return fields
}

func splitDebian(s string) (epoch int, upstream, revision string) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, ':'); i > 0 && allDigits(s[:i]) {
		epoch, _ = strconv.Atoi(s[:i])
		s = s[i+1:]
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		return epoch, s[:i], s[i+1:]
	}
	return epoch, s, ""
}

func debVerRevCmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := 0, 0
			if i < len(a) {
				ac = debOrder(a[i])
			}
			if j < len(b) {
				bc = debOrder(b[j])
			}
			if ac != bc {
				return cmpInt(ac, bc)
			}
			if i < len(a) {
				i++
			}
			if j < len(b) {
				j++
			}
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		first := 0
		for i < len(a) && isDigit(a[i]) && j < len(b) && isDigit(b[j]) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if first != 0 {
			return cmpInt(first, 0)
		}
	}
	return 0
}

func debOrder(c byte) int {
	if isDigit(c) {
		return 0
	}
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
		return int(c)
	}
	if c == '~' {
		return -1
	}
	if c == 0 {
		return 0
	}
	return int(c) + 256
}

func splitRPMEpoch(s string) (int, string) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, ':'); i > 0 && allDigits(s[:i]) {
		n, _ := strconv.Atoi(s[:i])
		return n, s[i+1:]
	}
	return 0, s
}

func rpmVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !rpmKeep(a[i]) {
			i++
		}
		for j < len(b) && !rpmKeep(b[j]) {
			j++
		}
		if (i < len(a) && a[i] == '~') || (j < len(b) && b[j] == '~') {
			if i >= len(a) || a[i] != '~' {
				return 1
			}
			if j >= len(b) || b[j] != '~' {
				return -1
			}
			i++
			j++
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		startI, startJ := i, j
		numeric := isDigit(a[i])
		if numeric {
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
		} else {
			for i < len(a) && isAlpha(a[i]) {
				i++
			}
			for j < len(b) && isAlpha(b[j]) {
				j++
			}
		}
		segA, segB := a[startI:i], b[startJ:j]
		if segB == "" {
			if numeric {
				return 1
			}
			return -1
		}
		if numeric {
			segA = strings.TrimLeft(segA, "0")
			segB = strings.TrimLeft(segB, "0")
			if len(segA) != len(segB) {
				return cmpInt(len(segA), len(segB))
			}
		}
		if segA != segB {
			if segA < segB {
				return -1
			}
			return 1
		}
	}
	if i >= len(a) && j >= len(b) {
		return 0
	}
	if i >= len(a) {
		if j < len(b) && b[j] == '~' {
			return 1
		}
		return -1
	}
	if i < len(a) && a[i] == '~' {
		return -1
	}
	return 1
}

func rpmKeep(c byte) bool {
	return isDigit(c) || isAlpha(c) || c == '~'
}

func compareNumeric(a, b string) int {
	if a == b {
		return 0
	}
	at, bt := versionTokens(a), versionTokens(b)
	n := len(at)
	if len(bt) > n {
		n = len(bt)
	}
	for i := 0; i < n; i++ {
		var x, y string
		if i < len(at) {
			x = at[i]
		}
		if i < len(bt) {
			y = bt[i]
		}
		if x == y {
			continue
		}
		if x == "" {
			if v, err := strconv.Atoi(y); err == nil {
				if v == 0 {
					continue
				}
				return -1
			}
			return 1
		}
		if y == "" {
			if v, err := strconv.Atoi(x); err == nil {
				if v == 0 {
					continue
				}
				return 1
			}
			return -1
		}
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		if xerr == nil && yerr == nil {
			if xn < yn {
				return -1
			}
			if xn > yn {
				return 1
			}
			continue
		}
		if xerr == nil {
			return -1
		}
		if yerr == nil {
			return 1
		}
		if x < y {
			return -1
		}
		return 1
	}
	return 0
}

func versionTokens(s string) []string {
	if i := strings.IndexByte(s, ':'); i > 0 && i <= 3 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var out []string
	var cur strings.Builder
	mode := byte(0)
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
		mode = 0
	}
	for _, r := range s {
		if r == '.' || r == '-' || r == '_' || r == '~' {
			flush()
			continue
		}
		next := byte('s')
		if unicode.IsDigit(r) {
			next = 'd'
		}
		if mode != 0 && next != mode {
			flush()
		}
		mode = next
		cur.WriteRune(r)
	}
	flush()
	return out
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlpha(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}
