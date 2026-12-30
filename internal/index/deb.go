package index

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/repoz/repoz/internal/store"
)

var debFilename = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]*)_([^_]+)_([a-zA-Z0-9]+)\.deb$`)

// BuildDeb construit Packages, Packages.gz et un fichier Release minimal.
// open, s'il est fourni, lit le .deb pour reprendre Depends et Description.
func BuildDeb(arts []store.Artifact, now time.Time, open Opener) map[string][]byte {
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
		if open != nil {
			if rc, err := open(a.RelPath()); err == nil {
				rawDeb, _ := io.ReadAll(io.LimitReader(rc, 64<<20))
				_ = rc.Close()
				if ctrl := debControl(rawDeb); len(ctrl) > 0 {
					for _, key := range []string{"Depends", "Pre-Depends", "Conflicts", "Provides", "Description", "Installed-Size"} {
						if ctrl[key] != "" {
							text += key + ": " + ctrl[key] + "\n"
						}
					}
				}
			}
		}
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

	out := map[string][]byte{
		"Packages":    raw,
		"Packages.gz": gzBytes,
		"Release":     []byte(release),
	}
	// apt attend aussi dists/<suite>/<composant>/binary-<arch>/Packages.
	var distRelease strings.Builder
	distRelease.WriteString("Origin: RepoZ\nLabel: RepoZ\nSuite: local\nCodename: local\n")
	distRelease.WriteString("Architectures: " + strings.Join(archList, " ") + "\n")
	distRelease.WriteString("Components: main\n")
	distRelease.WriteString("Date: " + now.UTC().Format(time.RFC1123) + "\n")
	distRelease.WriteString("SHA256:\n")
	for _, arch := range archList {
		var archPkg strings.Builder
		first := true
		for _, row := range rows {
			if !strings.Contains(row.text, "Architecture: "+arch+"\n") && !strings.Contains(row.text, "Architecture: all\n") {
				continue
			}
			if !first {
				archPkg.WriteByte('\n')
			}
			first = false
			archPkg.WriteString(row.text)
		}
		archRaw := []byte(archPkg.String())
		var archGz bytes.Buffer
		zw := gzip.NewWriter(&archGz)
		_, _ = zw.Write(archRaw)
		_ = zw.Close()
		archGzBytes := archGz.Bytes()
		base := "dists/local/main/binary-" + arch + "/"
		out[base+"Packages"] = archRaw
		out[base+"Packages.gz"] = archGzBytes
		archSum := sha256.Sum256(archRaw)
		archSumGz := sha256.Sum256(archGzBytes)
		fmt.Fprintf(&distRelease, " %s %d main/binary-%s/Packages\n", hex.EncodeToString(archSum[:]), len(archRaw), arch)
		fmt.Fprintf(&distRelease, " %s %d main/binary-%s/Packages.gz\n", hex.EncodeToString(archSumGz[:]), len(archGzBytes), arch)
	}
	out["dists/local/Release"] = []byte(distRelease.String())
	return out
}

// debControl lit les champs du fichier control d'un .deb dont le membre est en gzip.
func debControl(raw []byte) map[string]string {
	if len(raw) < 8 || string(raw[:8]) != "!<arch>\n" {
		return nil
	}
	off := 8
	for off+60 <= len(raw) {
		hdr := raw[off : off+60]
		name := strings.TrimSpace(string(hdr[0:16]))
		size, err := strconv.Atoi(strings.TrimSpace(string(hdr[48:58])))
		if err != nil || size < 0 || off+60+size > len(raw) {
			return nil
		}
		body := raw[off+60 : off+60+size]
		off += 60 + size
		if off%2 == 1 {
			off++
		}
		if !strings.HasPrefix(name, "control.tar") {
			continue
		}
		var tr *tar.Reader
		switch {
		case strings.HasSuffix(name, ".gz") || name == "control.tar.gz":
			zr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				return nil
			}
			defer zr.Close()
			tr = tar.NewReader(zr)
		case name == "control.tar" || strings.HasSuffix(name, "control.tar"):
			tr = tar.NewReader(bytes.NewReader(body))
		default:
			return nil
		}
		for {
			th, err := tr.Next()
			if err != nil {
				return nil
			}
			base := th.Name
			if i := strings.LastIndex(base, "/"); i >= 0 {
				base = base[i+1:]
			}
			if base != "control" {
				continue
			}
			text, err := io.ReadAll(io.LimitReader(tr, 1<<20))
			if err != nil {
				return nil
			}
			return parseDebControl(string(text))
		}
	}
	return nil
}

func parseDebControl(text string) map[string]string {
	out := map[string]string{}
	var key, val string
	flush := func() {
		if key != "" {
			out[key] = strings.TrimSpace(val)
		}
		key, val = "", ""
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			val += " " + strings.TrimSpace(line)
			continue
		}
		flush()
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, val = k, strings.TrimSpace(v)
	}
	flush()
	return out
}

func isDebIndex(rel string) bool {
	switch rel {
	case "Packages", "Packages.gz", "Release", "Release.gpg", "InRelease", "repoz-archive-key.asc":
		return true
	default:
		return strings.HasPrefix(rel, "dists/")
	}
}
