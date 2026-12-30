package index

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/repoz/repoz/internal/store"
)

func TestBuildConda(t *testing.T) {
	blob := demoCondaBz2()
	files, err := BuildConda([]store.Artifact{{
		Filename: "demo-1.0-0.tar.bz2",
		Size:     int64(len(blob)),
		SHA256:   "abc",
	}}, func(rel string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(blob)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	page := string(files["noarch/repodata.json"])
	if !strings.Contains(page, `"demo"`) || !strings.Contains(page, `"python"`) {
		t.Fatal(page)
	}

	conda, err := os.ReadFile("testdata/demo-1.0-0.conda")
	if err != nil {
		t.Fatal(err)
	}
	files, err = BuildConda([]store.Artifact{{
		Filename: "demo-1.0-0.conda",
		Size:     int64(len(conda)),
		SHA256:   "def",
	}}, func(rel string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(conda)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	page = string(files["noarch/repodata.json"])
	if !strings.Contains(page, `"packages.conda"`) || !strings.Contains(page, `python \u003e=3`) {
		t.Fatal(page)
	}
	if !strings.Contains(string(files["channeldata.json"]), `"demo"`) {
		t.Fatal(string(files["channeldata.json"]))
	}
	if len(files["noarch/current_repodata.json"]) == 0 {
		t.Fatal("current_repodata.json manquant")
	}
}

func TestNPMAndCargoNames(t *testing.T) {
	rels := NPMReleases([]store.Artifact{{
		Path: "@scope/demo/-", Filename: "demo-1.2.0.tgz",
	}})
	got := rels["@scope/demo"]
	if len(got) != 1 || got[0].Version != "1.2.0" {
		t.Fatalf("%+v", rels)
	}
	if CargoIndexPath("demo") != "de/mo/demo" {
		t.Fatal(CargoIndexPath("demo"))
	}
	if LatestVersion([]string{"1.9.0", "1.10.0"}) != "1.10.0" {
		t.Fatal(LatestVersion([]string{"1.9.0", "1.10.0"}))
	}
	if LatestVersion([]string{"1.0.0-alpha", "1.0.0"}) != "1.0.0" {
		t.Fatal(LatestVersion([]string{"1.0.0-alpha", "1.0.0"}))
	}
}

func TestCargoManifest(t *testing.T) {
	manifest := []byte(`[dependencies]
serde = "1"
foo = { version = "0.2", optional = true }

[features]
default = ["foo"]
`)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	hdr := &tar.Header{Name: "demo-1.0.0/Cargo.toml", Mode: 0644, Size: int64(len(manifest))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(manifest); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	line, err := CargoIndexLine(CargoCrate{
		Name: "demo", Version: "1.0.0",
		Artifact: store.Artifact{SHA256: "abc"},
	}, buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	text := string(line)
	if !strings.Contains(text, `"serde"`) || !strings.Contains(text, `"cksum":"abc"`) || !strings.Contains(text, `"foo"`) {
		t.Fatal(text)
	}
}

func TestReadNuGet(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("Demo.Lib.nuspec")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`<package><metadata><id>Demo.Lib</id><version>1.2.3</version></metadata></package>`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	pkg, ok := ReadNuGet(store.Artifact{Filename: "Demo.Lib.1.2.3.nupkg"}, buf.Bytes())
	if !ok || pkg.ID != "Demo.Lib" || pkg.Version != "1.2.3" {
		t.Fatalf("%+v %v", pkg, ok)
	}
}

// demoCondaBz2 est un .tar.bz2 minimal : info/index.json pour le paquet demo.
// compress/bzip2 de la bibliothèque standard ne sait pas compresser.
func demoCondaBz2() []byte {
	return []byte{
		66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 103, 223, 165, 50, 0, 0, 142, 219, 136, 204, 128, 80, 5, 237, 144, 32, 10, 255, 119, 223, 106, 0, 1, 8, 8, 32, 0, 146, 17, 52, 77, 52, 158, 154, 76, 0, 0, 70, 12, 77, 2, 81, 6, 168, 122, 33, 166, 128, 245, 27, 80, 0, 26, 28, 101, 249, 84, 16, 47, 128, 128, 131, 251, 89, 128, 178, 81, 100, 4, 20, 21, 78, 186, 10, 87, 190, 163, 187, 237, 25, 111, 118, 215, 156, 244, 149, 220, 233, 252, 203, 177, 145, 38, 213, 91, 116, 68, 40, 244, 36, 208, 221, 50, 20, 104, 176, 142, 196, 237, 102, 161, 113, 177, 104, 11, 86, 5, 4, 110, 39, 75, 5, 230, 148, 253, 42, 16, 221, 218, 34, 214, 131, 236, 255, 57, 37, 57, 132, 171, 153, 178, 41, 255, 208, 64, 151, 140, 81, 138, 174, 254, 163, 227, 134, 160, 83, 142, 155, 60, 53, 228, 33, 0, 61, 23, 114, 69, 56, 80, 144, 103, 223, 165, 50,
	}
}
