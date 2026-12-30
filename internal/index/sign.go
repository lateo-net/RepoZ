package index

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// SignDeb signe les fichiers Release d'un index Debian.
// Sans clé configurée, la fonction ne fait rien.
func SignDeb(files map[string][]byte, gpgHome, keyID string) error {
	if gpgHome == "" || keyID == "" || len(files) == 0 {
		return nil
	}
	if _, err := exec.LookPath("gpg"); err != nil {
		return fmt.Errorf("gpg introuvable")
	}
	for _, rel := range []string{"Release", "dists/local/Release"} {
		raw, ok := files[rel]
		if !ok {
			continue
		}
		inRelease, err := gpgSign(gpgHome, keyID, raw, true)
		if err != nil {
			return err
		}
		detached, err := gpgSign(gpgHome, keyID, raw, false)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		prefix := ""
		if dir != "." {
			prefix = dir + "/"
		}
		files[prefix+"InRelease"] = inRelease
		files[prefix+"Release.gpg"] = detached
	}
	pub, err := gpgExport(gpgHome, keyID)
	if err != nil {
		return err
	}
	files["repoz-archive-key.asc"] = pub
	return nil
}

func gpgSign(home, key string, payload []byte, clear bool) ([]byte, error) {
	args := []string{"--homedir", home, "--batch", "--yes", "--local-user", key, "--digest-algo", "SHA256"}
	if clear {
		args = append(args, "--clearsign")
	} else {
		args = append(args, "--detach-sign", "--armor")
	}
	cmd := exec.Command("gpg", args...)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("signature GPG: %s", msg)
	}
	return stdout.Bytes(), nil
}

func gpgExport(home, key string) ([]byte, error) {
	cmd := exec.Command("gpg", "--homedir", home, "--batch", "--armor", "--export", key)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("export de la clé GPG: %s", msg)
	}
	if stdout.Len() == 0 {
		return nil, fmt.Errorf("aucune clé publique pour %s", key)
	}
	return stdout.Bytes(), nil
}

// DebSigned indique si un index contient InRelease.
func DebSigned(files map[string][]byte) bool {
	_, ok := files["dists/local/InRelease"]
	return ok
}

// EnsureGPGHome crée le répertoire de clés s'il est configuré.
func EnsureGPGHome(home string) error {
	if home == "" {
		return nil
	}
	return os.MkdirAll(home, 0700)
}
