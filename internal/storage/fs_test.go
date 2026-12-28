package storage

import (
	"strings"
	"testing"
)

func TestCleanRelPath(t *testing.T) {
	ok, err := CleanRelPath("/a/b/c.txt")
	if err != nil || ok != "a/b/c.txt" {
		t.Fatalf("got %q %v", ok, err)
	}
	// a/../b est normalisé en b : le chemin reste dans le dépôt.
	ok, err = CleanRelPath("a/../b")
	if err != nil || ok != "b" {
		t.Fatalf("normalisation: %q %v", ok, err)
	}
	for _, bad := range []string{"", ".", "..", "../x", "a/../../etc/passwd", "/../x"} {
		if _, err := CleanRelPath(bad); err == nil {
			t.Fatalf("chemin accepté à tort: %q", bad)
		}
	}
}

func TestValidateRepoName(t *testing.T) {
	if err := ValidateRepoName("libs"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "..", ".hidden", "-x", "a/b", "has space"} {
		if err := ValidateRepoName(bad); err == nil {
			t.Fatalf("nom accepté à tort: %q", bad)
		}
	}
}

func TestPutOpenRejectsEscape(t *testing.T) {
	fs, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.EnsureRepo("libs"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fs.Put("libs", "../secret", strings.NewReader("nope")); err == nil {
		t.Fatal("path traversal accepté")
	}
}
