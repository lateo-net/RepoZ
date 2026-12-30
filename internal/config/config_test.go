package config

import (
	"strings"
	"testing"
)

func TestHandlesType(t *testing.T) {
	cfg := Default()
	cfg.Name = "repoz-pip"
	cfg.Specializations = map[string][]string{
		"pip": {"repoz-pip"},
		"rpm": {"repoz-rpm"},
		"raw": {"*"},
	}
	cfg.Peers = []Peer{{Name: "repoz-rpm", URL: "https://rpm.lan"}}
	if !cfg.HandlesType("pip") || !cfg.HandlesType("raw") || cfg.HandlesType("rpm") {
		t.Fatalf("pip=%v raw=%v rpm=%v", cfg.HandlesType("pip"), cfg.HandlesType("raw"), cfg.HandlesType("rpm"))
	}
	if !cfg.HandlesType("deb") {
		t.Fatal("un type sans spécialisation doit rester local")
	}
	peers := cfg.PeersFor("rpm")
	if len(peers) != 1 || peers[0].Name != "repoz-rpm" {
		t.Fatalf("%v", peers)
	}
	if !cfg.FallbackLocal() {
		t.Fatal("repli local par défaut")
	}
}

func TestRedactedCopyHidesSecrets(t *testing.T) {
	cfg := Default()
	cfg.SessionSecret = "session-secret"
	cfg.Bootstrap.Password = "bootstrap-secret"
	cfg.Internal.SharedSecret = "peer-secret"
	cfg.S3.AccessKey = "AKIA"
	cfg.S3.SecretKey = "s3-secret"
	cfg.DB.DSN = "postgres://repoz:db-secret@localhost/repoz"
	red := cfg.RedactedCopy()
	raw := red.SessionSecret + red.Bootstrap.Password + red.Internal.SharedSecret + red.S3.AccessKey + red.S3.SecretKey + red.DB.DSN
	for _, secret := range []string{"session-secret", "bootstrap-secret", "peer-secret", "AKIA", "s3-secret", "db-secret"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("secret encore présent: %s", secret)
		}
	}
	red.PrepareImport(cfg)
	if red.SessionSecret != "session-secret" || red.S3.SecretKey != "s3-secret" || red.S3.AccessKey != "AKIA" || !strings.Contains(red.DB.DSN, "db-secret") {
		t.Fatalf("secrets non restaurés: %+v", red)
	}
}

func TestMaintenanceInterval(t *testing.T) {
	cfg := Default()
	if !cfg.Antivirus.NotifyAdmin {
		t.Fatal("la notification admin est active par défaut")
	}
	d, err := cfg.MaintenanceInterval()
	if err != nil || d != 0 {
		t.Fatalf("maintenance par défaut: %v %v", d, err)
	}
	cfg.Maintenance.Interval = "30m"
	d, err = cfg.MaintenanceInterval()
	if err != nil || d.String() != "30m0s" {
		t.Fatalf("30m: %v %v", d, err)
	}
	cfg.Maintenance.Interval = "bientôt"
	if err := cfg.Validate(); err == nil {
		t.Fatal("un intervalle de maintenance invalide doit être refusé")
	}
}

func TestTypeForPath(t *testing.T) {
	if TypeForPath("pip", "demo.whl") != "pip" {
		t.Fatal("un dépôt typé garde son type")
	}
	if TypeForPath("raw", "pkg/demo.deb") != "deb" || TypeForPath("raw", "tool.rpm") != "rpm" {
		t.Fatal("un dépôt RAW suit l'extension")
	}
	if TypeForPath("raw", "notes.txt") != "raw" {
		t.Fatal("une extension inconnue reste RAW")
	}
}

func TestPeerURLMustBeHTTPS(t *testing.T) {
	cfg := Default()
	cfg.Peers = []Peer{{Name: "pair", URL: "http://pair.lan"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("une URL de pair en clair doit être refusée")
	}
	cfg.Peers[0].URL = "https://pair.lan"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}
