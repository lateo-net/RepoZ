package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/repoz/repoz/internal/store"
)

// EnsureSecret retourne le secret HMAC : valeur de configuration, fichier existant, ou nouveau fichier 0600.
func EnsureSecret(path, configured string) (string, error) {
	if configured != "" {
		return configured, nil
	}
	if b, err := os.ReadFile(path); err == nil {
		s := string(bytesTrim(b))
		if s != "" {
			return s, nil
		}
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(raw[:])
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(secret+"\n"), 0600); err != nil {
		return "", err
	}
	return secret, nil
}

func bytesTrim(b []byte) []byte {
	i := 0
	j := len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}

// EnsureBootstrapAdmin crée le premier compte local admin s'il n'existe aucun utilisateur.
// Si password est vide, un mot de passe aléatoire est généré et renvoyé.
func EnsureBootstrapAdmin(ctx context.Context, st store.Store, username, password string) (created bool, plain string, err error) {
	n, err := st.CountUsers(ctx)
	if err != nil {
		return false, "", err
	}
	if n > 0 {
		return false, "", nil
	}
	if username == "" {
		username = "admin"
	}
	plain = password
	if plain == "" {
		plain, err = RandomPassword()
		if err != nil {
			return false, "", err
		}
	}
	hash, err := HashPassword(plain)
	if err != nil {
		return false, "", err
	}
	u := &store.User{
		Username:     username,
		DisplayName:  "Administrateur",
		IsAdmin:      true,
		Source:       "local",
		PasswordHash: hash,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		return false, "", fmt.Errorf("création du compte bootstrap: %w", err)
	}
	return true, plain, nil
}
