package index

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/repoz/repoz/internal/store"
)

// Opener ouvre un artefact du dépôt en cours d'indexation.
type Opener func(rel string) (io.ReadCloser, error)

type condaPkg struct {
	Build       string   `json:"build"`
	BuildNumber int      `json:"build_number"`
	Depends     []string `json:"depends"`
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Subdir      string   `json:"subdir"`
	Size        int64    `json:"size"`
	SHA256      string   `json:"sha256"`
	MD5         string   `json:"md5,omitempty"`
}

// BuildConda écrit un repodata.json par sous-répertoire (noarch, linux-64, …).
// Un paquet à la racine est rangé dans noarch.
func BuildConda(arts []store.Artifact, open Opener) (map[string][]byte, error) {
	type bucket struct {
		tar   map[string]condaPkg
		conda map[string]condaPkg
	}
	subs := map[string]*bucket{}
	for _, a := range arts {
		rel := a.RelPath()
		if IsGenerated("conda", rel) {
			continue
		}
		lower := strings.ToLower(a.Filename)
		isConda := strings.HasSuffix(lower, ".conda")
		isTar := strings.HasSuffix(lower, ".tar.bz2")
		if !isConda && !isTar {
			continue
		}
		subdir := path.Dir(rel)
		if subdir == "." || subdir == "" {
			subdir = "noarch"
		}
		pkg := condaFromName(a.Filename, subdir)
		pkg.Size = a.Size
		pkg.SHA256 = a.SHA256
		if open != nil {
			if rc, err := open(rel); err == nil {
				raw, _ := io.ReadAll(rc)
				_ = rc.Close()
				sum := md5.Sum(raw)
				pkg.MD5 = hex.EncodeToString(sum[:])
				if meta, ok := readCondaMeta(a.Filename, raw); ok {
					if meta.Name != "" {
						pkg.Name = meta.Name
					}
					if meta.Version != "" {
						pkg.Version = meta.Version
					}
					if meta.Build != "" {
						pkg.Build = meta.Build
					}
					pkg.BuildNumber = meta.BuildNumber
					if meta.Depends != nil {
						pkg.Depends = meta.Depends
					}
					if meta.Subdir != "" {
						pkg.Subdir = meta.Subdir
					}
				}
			}
		}
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		if pkg.Depends == nil {
			pkg.Depends = []string{}
		}
		b := subs[subdir]
		if b == nil {
			b = &bucket{tar: map[string]condaPkg{}, conda: map[string]condaPkg{}}
			subs[subdir] = b
		}
		if isConda {
			b.conda[a.Filename] = pkg
		} else {
			b.tar[a.Filename] = pkg
		}
	}
	if len(subs) == 0 {
		subs["noarch"] = &bucket{tar: map[string]condaPkg{}, conda: map[string]condaPkg{}}
	}
	out := map[string][]byte{}
	names := make([]string, 0, len(subs))
	for name := range subs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, sub := range names {
		b := subs[sub]
		doc := map[string]any{
			"info":             map[string]string{"subdir": sub},
			"packages":         b.tar,
			"packages.conda":   b.conda,
			"removed":          []string{},
			"repodata_version": 1,
		}
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		out[sub+"/repodata.json"] = append(raw, '\n')
	}
	return out, nil
}

func condaFromName(filename, subdir string) condaPkg {
	stem := filename
	lower := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(lower, ".tar.bz2"):
		stem = filename[:len(filename)-len(".tar.bz2")]
	case strings.HasSuffix(lower, ".conda"):
		stem = filename[:len(filename)-len(".conda")]
	}
	parts := strings.Split(stem, "-")
	if len(parts) < 3 {
		return condaPkg{}
	}
	build := parts[len(parts)-1]
	version := parts[len(parts)-2]
	name := strings.Join(parts[:len(parts)-2], "-")
	if name == "" || version == "" || version[0] < '0' || version[0] > '9' {
		return condaPkg{}
	}
	return condaPkg{Name: name, Version: version, Build: build, Subdir: subdir, Depends: []string{}}
}

func readCondaMeta(filename string, raw []byte) (condaPkg, bool) {
	lower := strings.ToLower(filename)
	var payload []byte
	switch {
	case strings.HasSuffix(lower, ".tar.bz2"):
		payload = raw
	case strings.HasSuffix(lower, ".conda"):
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return condaPkg{}, false
		}
		for _, f := range zr.File {
			base := path.Base(f.Name)
			if !strings.HasPrefix(base, "info-") {
				continue
			}
			switch {
			case strings.HasSuffix(base, ".tar.zst"):
				rawMember, err := readZipFile(f)
				if err != nil {
					return condaPkg{}, false
				}
				payload, err = decodeZstd(rawMember)
				if err != nil {
					return condaPkg{}, false
				}
			case strings.HasSuffix(base, ".tar"):
				var err error
				payload, err = readZipFile(f)
				if err != nil {
					return condaPkg{}, false
				}
			default:
				continue
			}
			break
		}
		if payload == nil {
			return condaPkg{}, false
		}
	default:
		return condaPkg{}, false
	}
	var tr *tar.Reader
	if strings.HasSuffix(lower, ".tar.bz2") {
		tr = tar.NewReader(bzip2.NewReader(bytes.NewReader(payload)))
	} else {
		tr = tar.NewReader(bytes.NewReader(payload))
	}
	for {
		hdr, err := tr.Next()
		if err != nil {
			return condaPkg{}, false
		}
		if path.Base(hdr.Name) != "index.json" {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return condaPkg{}, false
		}
		var meta condaPkg
		if err := json.Unmarshal(body, &meta); err != nil {
			return condaPkg{}, false
		}
		return meta, meta.Name != ""
	}
}

func readZipFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, 8<<20))
}

// decodeZstd décompresse le membre info d'un paquet .conda.
func decodeZstd(raw []byte) ([]byte, error) {
	dec, err := zstd.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	return io.ReadAll(io.LimitReader(dec, 8<<20))
}
