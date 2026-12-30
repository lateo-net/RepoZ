package index

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignDeb(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg absent")
	}
	home := t.TempDir()
	cmd := exec.Command("gpg", "--homedir", home, "--batch", "--passphrase", "", "--quick-generate-key", "RepoZ Test <repoz@localhost>", "rsa2048", "sign", "never")
	cmd.Env = append(os.Environ(), "GNUPGHOME="+home)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("génération de clé: %v %s", err, out)
	}
	files := map[string][]byte{
		"Release":             []byte("Origin: RepoZ\n"),
		"dists/local/Release": []byte("Suite: local\n"),
	}
	if err := SignDeb(files, home, "RepoZ Test <repoz@localhost>"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(files["InRelease"]), "BEGIN PGP SIGNED MESSAGE") {
		t.Fatalf("InRelease: %s", files["InRelease"])
	}
	if !strings.Contains(string(files["dists/local/InRelease"]), "BEGIN PGP SIGNED MESSAGE") {
		t.Fatal("dists/local/InRelease manquant")
	}
	if !strings.Contains(string(files["repoz-archive-key.asc"]), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatal("clé publique absente")
	}
	if _, err := os.Stat(filepath.Join(home, "pubring.kbx")); err != nil {
		if _, err2 := os.Stat(filepath.Join(home, "pubring.gpg")); err2 != nil {
			t.Fatal("trousseau absent")
		}
	}
}
