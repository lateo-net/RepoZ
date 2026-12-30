package index

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"

	"github.com/repoz/repoz/internal/store"
)

// NuGetPackage est un .nupkg dont l'identifiant et la version ont été lus dans le nuspec.
type NuGetPackage struct {
	ID       string
	Version  string
	Artifact store.Artifact
}

// ReadNuGet lit l'identifiant et la version dans le fichier .nuspec de l'archive.
func ReadNuGet(a store.Artifact, raw []byte) (NuGetPackage, bool) {
	body, ok := NuGetNuspec(raw)
	if !ok {
		return NuGetPackage{}, false
	}
	id, ver, ok := parseNuspec(body)
	if !ok {
		return NuGetPackage{}, false
	}
	return NuGetPackage{ID: id, Version: ver, Artifact: a}, true
}

// NuGetNuspec retourne le contenu du fichier .nuspec d'un .nupkg.
func NuGetNuspec(raw []byte) ([]byte, bool) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, false
	}
	for _, f := range zr.File {
		if !strings.HasSuffix(strings.ToLower(f.Name), ".nuspec") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, false
		}
		body, err := io.ReadAll(io.LimitReader(rc, 1<<20))
		_ = rc.Close()
		if err != nil {
			return nil, false
		}
		return body, true
	}
	return nil, false
}

func parseNuspec(body []byte) (string, string, bool) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	var id, version string
	inMeta := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "metadata":
				inMeta = true
			case "id":
				if inMeta && id == "" {
					_ = dec.DecodeElement(&id, &t)
				}
			case "version":
				if inMeta && version == "" {
					_ = dec.DecodeElement(&version, &t)
				}
			}
		case xml.EndElement:
			if t.Name.Local == "metadata" {
				inMeta = false
			}
		}
	}
	id = strings.TrimSpace(id)
	version = strings.TrimSpace(version)
	return id, version, id != "" && version != ""
}
