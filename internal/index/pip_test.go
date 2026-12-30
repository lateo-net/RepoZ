package index

import (
	"strings"
	"testing"
	"time"

	"github.com/repoz/repoz/internal/store"
)

func TestParseWheel(t *testing.T) {
	name, ver, ok := parseWheel("demo-1.0.0-py3-none-any.whl")
	if !ok || name != "demo" || ver != "1.0.0" {
		t.Fatalf("%q %q %v", name, ver, ok)
	}
	name, ver, ok = parseWheel("my-pkg-1.2.0-1-py3-none-any.whl")
	if !ok || name != "my-pkg" || ver != "1.2.0" {
		t.Fatalf("build tag: %q %q %v", name, ver, ok)
	}
	if Normalize("My_Pkg.Name") != "my-pkg-name" {
		t.Fatal(Normalize("My_Pkg.Name"))
	}
}

func TestBuildPip(t *testing.T) {
	files := BuildPip([]store.Artifact{{
		Filename: "demo-1.0.0-py3-none-any.whl",
		SHA256:   "abc",
		Size:     4,
	}})
	root := string(files["simple/index.html"])
	if !strings.Contains(root, `href="demo/"`) {
		t.Fatal(root)
	}
	page := string(files["simple/demo/index.html"])
	if !strings.Contains(page, "demo-1.0.0-py3-none-any.whl#sha256=abc") {
		t.Fatal(page)
	}
}

func TestBuildDeb(t *testing.T) {
	files := BuildDeb([]store.Artifact{{
		Path: "pool", Filename: "foo_1.2-3_amd64.deb", Size: 10, SHA256: "ff",
	}}, time.Time{}, nil)
	text := string(files["Packages"])
	if !strings.Contains(text, "Package: foo") || !strings.Contains(text, "Filename: pool/foo_1.2-3_amd64.deb") {
		t.Fatal(text)
	}
	if len(files["Packages.gz"]) == 0 || len(files["Release"]) == 0 {
		t.Fatal("archive ou Release manquant")
	}
	if len(files["dists/local/Release"]) == 0 || len(files["dists/local/main/binary-amd64/Packages"]) == 0 {
		t.Fatal("arborescence dists manquante")
	}
}
