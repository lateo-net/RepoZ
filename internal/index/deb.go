package index

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/repoz/repoz/internal/store"
)

var debFilename = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]*)_([^_]+)_([a-zA-Z0-9]+)\.deb$`)

// BuildDeb construit Packages, Packages.gz et un fichier Release minimal.
func BuildDeb(arts []store.Artifact, now time.Time) map[string][]byte {
	type row struct {
		text string
		name string
	}
	var rows []row
	archs := map[string]struct{}{}
	for _, a := range arts {
		if isDebIndex(a.RelPath()) || strings.HasPrefix(a.RelPath(), "simple/") {
			continue
		}
		m := debFilename.FindStringSubmatch(a.Filename)
		if m == nil {
			continue
		}
		archs[m[3]] = struct{}{}
		text := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nFilename: %s\nSize: %d\nSHA256: %s\n",
			m[1], m[2], m[3], a.RelPath(), a.Size, a.SHA256)
		rows = append(rows, row{text: text, name: a.RelPath()})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].name < rows[j].name })
	var packages strings.Builder
	for i, row := range rows {
		if i > 0 {
			packages.WriteByte('\n')
		}
		packages.WriteString(row.text)
	}
	raw := []byte(packages.String())
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	gzBytes := gz.Bytes()

	archList := make([]string, 0, len(archs))
	for a := range archs {
		archList = append(archList, a)
	}
	sort.Strings(archList)
	if len(archList) == 0 {
		archList = []string{"amd64"}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sum := sha256.Sum256(raw)
	sumgz := sha256.Sum256(gzBytes)
	release := fmt.Sprintf(`Origin: RepoZ
Label: RepoZ
Suite: local
Codename: local
Architectures: %s
Components: main
Date: %s
SHA256:
 %s %d Packages
 %s %d Packages.gz
`, strings.Join(archList, " "), now.UTC().Format(time.RFC1123),
		hex.EncodeToString(sum[:]), len(raw),
		hex.EncodeToString(sumgz[:]), len(gzBytes))

	return map[string][]byte{
		"Packages":    raw,
		"Packages.gz": gzBytes,
		"Release":     []byte(release),
	}
}

func isDebIndex(rel string) bool {
	switch rel {
	case "Packages", "Packages.gz", "Release", "Release.gpg", "InRelease":
		return true
	default:
		return false
	}
}
