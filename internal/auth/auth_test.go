package auth

import (
	"testing"
	"time"
)

func TestSessionRoundTrip(t *testing.T) {
	s, err := NewSessionSigner("secret-de-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{UserID: 7, Username: "ada", IsAdmin: true, CSRF: "abc", Groups: []string{"g1"}}
	cookie, err := s.Sign(id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Verify(cookie)
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != "ada" || !got.IsAdmin || got.CSRF != "abc" {
		t.Fatalf("identité inattendue: %+v", got)
	}
	if _, err := s.Verify(cookie + "x"); err == nil {
		t.Fatal("signature altérée acceptée")
	}
}

func TestPassword(t *testing.T) {
	hash, err := HashPassword("correct-horse")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(hash, "correct-horse") {
		t.Fatal("mot de passe valide refusé")
	}
	if CheckPassword(hash, "wrong") {
		t.Fatal("mot de passe invalide accepté")
	}
}

func TestParseGroups(t *testing.T) {
	got := ParseGroups("repoz-admins, Domain Users;extra|extra")
	if len(got) != 3 || got[0] != "repoz-admins" || got[2] != "extra" {
		t.Fatalf("%v", got)
	}
	if !InGroups(got, []string{"domain users"}) {
		t.Fatal("comparaison de groupes insensible à la casse attendue")
	}
}
