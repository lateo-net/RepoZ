package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	CookieName = "repoz_session"
	bcryptCost = 12
)

// Identity décrit l'utilisateur authentifié pour une requête.
type Identity struct {
	UserID      int64    `json:"uid"`
	Username    string   `json:"u"`
	DisplayName string   `json:"d"`
	IsAdmin     bool     `json:"a"`
	Groups      []string `json:"g"`
	Source      string   `json:"s"`
	TokenRepoID *int64   `json:"tr,omitempty"`
	ViaToken    bool     `json:"vt,omitempty"`
	CSRF        string   `json:"csrf,omitempty"`
	ExpiresAt   int64    `json:"exp"`
}

// HashPassword calcule un hash bcrypt.
func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// CheckPassword compare un mot de passe en clair à un hash bcrypt.
func CheckPassword(hash, password string) bool {
	if hash == "" || password == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// HashToken retourne le SHA-256 hexadécimal d'un jeton opaque.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewToken génère un jeton opaque (32 octets, hex).
func NewToken() (plain, hash string, err error) {
	var b [32]byte
	if _, err = rand.Read(b[:]); err != nil {
		return "", "", err
	}
	plain = hex.EncodeToString(b[:])
	return plain, HashToken(plain), nil
}

// NewCSRF génère un jeton anti-CSRF.
func NewCSRF() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// RandomPassword génère un mot de passe bootstrap lisible.
func RandomPassword() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// SessionSigner signe et vérifie les cookies de session (HMAC-SHA256).
type SessionSigner struct {
	secret []byte
	ttl    time.Duration
}

// NewSessionSigner construit un signeur de sessions.
func NewSessionSigner(secret string, ttl time.Duration) (*SessionSigner, error) {
	if secret == "" {
		return nil, fmt.Errorf("secret de session vide")
	}
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &SessionSigner{secret: []byte(secret), ttl: ttl}, nil
}

// TTL retourne la durée de vie des sessions.
func (s *SessionSigner) TTL() time.Duration { return s.ttl }

// Sign encode et signe une identité.
func (s *SessionSigner) Sign(id Identity) (string, error) {
	if id.ExpiresAt == 0 {
		id.ExpiresAt = time.Now().Add(s.ttl).Unix()
	}
	payload, err := json.Marshal(id)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return enc + "." + sig, nil
}

// Verify contrôle la signature et l'expiration d'un cookie.
func (s *SessionSigner) Verify(cookie string) (*Identity, error) {
	enc, sig, ok := strings.Cut(cookie, ".")
	if !ok || enc == "" || sig == "" {
		return nil, fmt.Errorf("cookie de session mal formé")
	}
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte(enc))
	expected := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return nil, fmt.Errorf("signature invalide")
	}
	if subtle.ConstantTimeCompare(expected, got) != 1 {
		return nil, fmt.Errorf("signature invalide")
	}
	payload, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, fmt.Errorf("payload invalide")
	}
	var id Identity
	if err := json.Unmarshal(payload, &id); err != nil {
		return nil, err
	}
	if time.Now().Unix() > id.ExpiresAt {
		return nil, fmt.Errorf("session expirée")
	}
	return &id, nil
}

// ParseGroups découpe la liste de groupes fournie par le reverse proxy.
func ParseGroups(header string) []string {
	if header == "" {
		return nil
	}
	// Accepte "a,b", "a;b" ou "a|b" selon la config du proxy.
	fields := strings.FieldsFunc(header, func(r rune) bool {
		return r == ',' || r == ';' || r == '|'
	})
	out := make([]string, 0, len(fields))
	seen := map[string]struct{}{}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if _, ok := seen[f]; ok {
			continue
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	return out
}

// InGroups indique si l'un des groupes de l'utilisateur figure dans la liste.
func InGroups(userGroups, allowed []string) bool {
	if len(userGroups) == 0 || len(allowed) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(allowed))
	for _, g := range allowed {
		set[strings.ToLower(g)] = struct{}{}
	}
	for _, g := range userGroups {
		if _, ok := set[strings.ToLower(g)]; ok {
			return true
		}
	}
	return false
}
