package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config contient la configuration principale de RepoZ.
type Config struct {
	Name          string `json:"name"`
	Listen        string `json:"listen"`
	DataDir       string `json:"data_dir"`
	LogLevel      string `json:"log_level"`
	SessionSecret string `json:"session_secret"`
	SessionTTL    string `json:"session_ttl"`

	DB struct {
		Driver string `json:"driver"` // "sqlite" ou "postgres"
		DSN    string `json:"dsn"`
	} `json:"db"`

	Auth struct {
		TrustHeaders  bool     `json:"trust_headers"`
		HeaderUser    string   `json:"header_user"`
		HeaderGroups  string   `json:"header_groups"`
		ADAdminGroups []string `json:"ad_admin_groups"`
		ADUserGroups  []string `json:"ad_user_groups"`
		AutoProvision bool     `json:"auto_provision"`
		// TrustedProxies liste les adresses ou CIDR autorisés à injecter les en-têtes SSO.
		// Vide : seule la boucle locale est acceptée.
		TrustedProxies []string `json:"trusted_proxies"`
	} `json:"auth"`

	Bootstrap struct {
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"bootstrap"`

	Antivirus struct {
		Enabled     bool   `json:"enabled"`
		ClamdSocket string `json:"clamd_socket"`
		Timeout     string `json:"timeout"`
		MaxSize     int64  `json:"max_size"`
		Required    bool   `json:"required"`
		// NotifyAdmin affiche les détections récentes sur la page d'administration.
		NotifyAdmin bool `json:"notify_admin"`
	} `json:"antivirus"`

	Scan struct {
		Interval string `json:"interval"`
	} `json:"scan"`

	// Maintenance planifie une vérification d'intégrité. "off" ou vide la coupe.
	Maintenance struct {
		Interval string `json:"interval"`
	} `json:"maintenance"`

	TLS struct {
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
	} `json:"tls"`

	Peers []Peer `json:"peers"`

	// SpecializationFallback vaut "local" (stocker ici si aucun pair compétent
	// ne répond) ou "reject" (refuser l'envoi).
	SpecializationFallback string `json:"specialization_fallback"`

	Specializations map[string][]string `json:"specializations"`

	Replication struct {
		Enabled  bool     `json:"enabled"`
		Interval string   `json:"interval"`
		Repos    []string `json:"repos"`
	} `json:"replication"`

	Internal struct {
		SharedSecret string `json:"shared_secret"`
		CAFile       string `json:"ca_file"`
	} `json:"internal"`

	// Trivy désigne le binaire optionnel. Le cache est déposé dans data_dir/trivy-cache.
	Trivy struct {
		Binary string `json:"binary"`
	} `json:"trivy"`

	// Signing signe les index Debian lorsque gpg_key et gpg_home sont renseignés.
	Signing struct {
		GPGHome string `json:"gpg_home"`
		GPGKey  string `json:"gpg_key"`
	} `json:"signing"`

	// S3 est la clé Signature v4 de l'API minimale. L'utilisateur associé porte les droits.
	S3 struct {
		AccessKey string `json:"access_key"`
		SecretKey string `json:"secret_key"`
		Region    string `json:"region"`
		User      string `json:"user"`
		// VirtualHost, s'il est renseigné, accepte bucket.<virtual_host> en plus du mode chemin.
		VirtualHost string `json:"virtual_host"`
	} `json:"s3"`
}

// Peer décrit une autre instance RepoZ.
type Peer struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Load charge la configuration depuis un fichier JSON puis applique les variables d'environnement.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	cfg := Default()
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("configuration JSON invalide: %w", err)
	}

	cfg.applyEnv()
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Default retourne une configuration minimale pour le développement.
func Default() *Config {
	cfg := &Config{}
	cfg.Listen = ":8080"
	cfg.DataDir = "./data"
	cfg.LogLevel = "info"
	cfg.SessionTTL = "12h"
	cfg.DB.Driver = "sqlite"
	cfg.DB.DSN = "file:./data/meta.db?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
	cfg.Auth.TrustHeaders = false
	cfg.Auth.HeaderUser = "X-Remote-User"
	cfg.Auth.HeaderGroups = "X-Remote-Groups"
	cfg.Auth.AutoProvision = true
	cfg.Bootstrap.Username = "admin"
	cfg.Antivirus.Enabled = true
	cfg.Antivirus.ClamdSocket = "/run/clamd.scan/clamd.sock"
	cfg.Antivirus.Timeout = "30s"
	cfg.Antivirus.MaxSize = 100 << 20 // 100 Mio
	cfg.Antivirus.Required = false
	cfg.Antivirus.NotifyAdmin = true
	cfg.Scan.Interval = "5m"
	cfg.Maintenance.Interval = "off"
	cfg.Specializations = map[string][]string{"raw": {"*"}}
	return cfg
}

// applyEnv surcharge certains champs depuis l'environnement (pratique en systemd / conteneur).
func (c *Config) applyEnv() {
	if v := os.Getenv("REPOZ_LISTEN"); v != "" {
		c.Listen = v
	}
	if v := os.Getenv("REPOZ_DATA_DIR"); v != "" {
		c.DataDir = v
	}
	if v := os.Getenv("REPOZ_DB_DRIVER"); v != "" {
		c.DB.Driver = v
	}
	if v := os.Getenv("REPOZ_DB_DSN"); v != "" {
		c.DB.DSN = v
	}
	if v := os.Getenv("REPOZ_SESSION_SECRET"); v != "" {
		c.SessionSecret = v
	}
	if v := os.Getenv("REPOZ_LOG_LEVEL"); v != "" {
		c.LogLevel = v
	}
	if v := os.Getenv("REPOZ_BOOTSTRAP_USER"); v != "" {
		c.Bootstrap.Username = v
	}
	if v := os.Getenv("REPOZ_BOOTSTRAP_PASSWORD"); v != "" {
		c.Bootstrap.Password = v
	}
	if v := os.Getenv("REPOZ_TRUST_HEADERS"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			c.Auth.TrustHeaders = b
		}
	}
	if v := os.Getenv("REPOZ_NAME"); v != "" {
		c.Name = v
	}
	if v := os.Getenv("REPOZ_SHARED_SECRET"); v != "" {
		c.Internal.SharedSecret = v
	}
	if v := os.Getenv("REPOZ_TRIVY_BIN"); v != "" {
		c.Trivy.Binary = v
	}
	if v := os.Getenv("REPOZ_S3_ACCESS_KEY"); v != "" {
		c.S3.AccessKey = v
	}
	if v := os.Getenv("REPOZ_S3_SECRET_KEY"); v != "" {
		c.S3.SecretKey = v
	}
	if v := os.Getenv("REPOZ_S3_REGION"); v != "" {
		c.S3.Region = v
	}
	if v := os.Getenv("REPOZ_S3_USER"); v != "" {
		c.S3.User = v
	}
}

// applyDefaults complète les champs vides après le chargement du fichier.
func (c *Config) applyDefaults() {
	d := Default()
	if c.Listen == "" {
		c.Listen = d.Listen
	}
	if c.DataDir == "" {
		c.DataDir = d.DataDir
	}
	if c.LogLevel == "" {
		c.LogLevel = d.LogLevel
	}
	if c.SessionTTL == "" {
		c.SessionTTL = d.SessionTTL
	}
	if c.DB.Driver == "" {
		c.DB.Driver = d.DB.Driver
	}
	if c.DB.DSN == "" {
		if c.DB.Driver == "sqlite" {
			c.DB.DSN = "file:" + strings.TrimRight(c.DataDir, "/") + "/meta.db?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
		}
	}
	if c.Auth.HeaderUser == "" {
		c.Auth.HeaderUser = d.Auth.HeaderUser
	}
	if c.Auth.HeaderGroups == "" {
		c.Auth.HeaderGroups = d.Auth.HeaderGroups
	}
	if c.Bootstrap.Username == "" {
		c.Bootstrap.Username = d.Bootstrap.Username
	}
	if c.Antivirus.ClamdSocket == "" {
		c.Antivirus.ClamdSocket = d.Antivirus.ClamdSocket
	}
	if c.Antivirus.Timeout == "" {
		c.Antivirus.Timeout = d.Antivirus.Timeout
	}
	if c.Antivirus.MaxSize == 0 {
		c.Antivirus.MaxSize = d.Antivirus.MaxSize
	}
	if c.Scan.Interval == "" {
		c.Scan.Interval = d.Scan.Interval
	}
	if c.Specializations == nil {
		c.Specializations = d.Specializations
	}
	if c.Name == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			c.Name = h
		} else {
			c.Name = "repoz"
		}
	}
	if c.SpecializationFallback == "" {
		c.SpecializationFallback = "local"
	}
	if c.Replication.Interval == "" {
		c.Replication.Interval = "15m"
	}
	if c.S3.Region == "" {
		c.S3.Region = "us-east-1"
	}
	if c.S3.User == "" {
		c.S3.User = c.Bootstrap.Username
	}
}

// Validate vérifie la cohérence minimale de la configuration.
func (c *Config) Validate() error {
	switch strings.ToLower(c.DB.Driver) {
	case "sqlite", "postgres":
	default:
		return fmt.Errorf("db.driver inconnu: %q (sqlite ou postgres)", c.DB.Driver)
	}
	if c.DB.DSN == "" {
		return fmt.Errorf("db.dsn est obligatoire")
	}
	if _, err := c.SessionDuration(); err != nil {
		return fmt.Errorf("session_ttl invalide: %w", err)
	}
	if _, err := c.AntivirusTimeout(); err != nil {
		return fmt.Errorf("antivirus.timeout invalide: %w", err)
	}
	if _, err := c.ScanInterval(); err != nil {
		return fmt.Errorf("scan.interval invalide: %w", err)
	}
	if _, err := c.ReplicationInterval(); err != nil {
		return fmt.Errorf("replication.interval invalide: %w", err)
	}
	if _, err := c.MaintenanceInterval(); err != nil {
		return fmt.Errorf("maintenance.interval invalide: %w", err)
	}
	switch c.SpecializationFallback {
	case "", "local", "reject":
	default:
		return fmt.Errorf("specialization_fallback invalide: %q (local ou reject)", c.SpecializationFallback)
	}
	if (c.S3.AccessKey == "") != (c.S3.SecretKey == "") {
		return fmt.Errorf("s3.access_key et s3.secret_key doivent être renseignés ensemble")
	}
	for _, p := range c.Peers {
		u, err := url.Parse(p.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("peers.url doit être une URL HTTPS: %s", p.URL)
		}
	}
	return nil
}

// ReplicationInterval retourne la période de réplication (0 si elle est coupée).
func (c *Config) ReplicationInterval() (time.Duration, error) {
	switch c.Replication.Interval {
	case "", "0", "off":
		if c.Replication.Interval == "0" || c.Replication.Interval == "off" {
			return 0, nil
		}
		return 15 * time.Minute, nil
	default:
		return time.ParseDuration(c.Replication.Interval)
	}
}

// TypeForPath retourne le type de spécialisation d'un fichier.
// Un dépôt typé garde son type. Un dépôt RAW suit l'extension quand elle est reconnue.
func TypeForPath(repoType, rel string) string {
	if repoType != "" && repoType != "raw" {
		return repoType
	}
	lower := strings.ToLower(rel)
	switch {
	case strings.HasSuffix(lower, ".rpm"):
		return "rpm"
	case strings.HasSuffix(lower, ".deb"):
		return "deb"
	case strings.HasSuffix(lower, ".whl"):
		return "pip"
	case strings.HasSuffix(lower, ".crate"):
		return "cargo"
	case strings.HasSuffix(lower, ".nupkg"):
		return "nuget"
	case strings.HasSuffix(lower, ".conda") || strings.HasSuffix(lower, ".tar.bz2"):
		return "conda"
	case strings.HasSuffix(lower, ".tgz"):
		return "npm"
	default:
		if repoType == "" {
			return "raw"
		}
		return repoType
	}
}

// HandlesType indique si cette instance doit stocker le type de dépôt.
// Une liste absente, vide ou contenant "*" signifie que l'instance est compétente.
func (c *Config) HandlesType(repoType string) bool {
	if c.Specializations == nil {
		return true
	}
	list, ok := c.Specializations[repoType]
	if !ok || len(list) == 0 {
		return true
	}
	for _, name := range list {
		if name == "*" || name == c.Name {
			return true
		}
	}
	return false
}

// PeersFor retourne les pairs déclarés compétents pour un type de dépôt.
func (c *Config) PeersFor(repoType string) []Peer {
	list := c.Specializations[repoType]
	if len(list) == 0 {
		return nil
	}
	allowAll := false
	allowed := map[string]struct{}{}
	for _, name := range list {
		if name == "*" {
			allowAll = true
			continue
		}
		allowed[name] = struct{}{}
	}
	var out []Peer
	for _, p := range c.Peers {
		if allowAll {
			out = append(out, p)
			continue
		}
		if _, ok := allowed[p.Name]; ok {
			out = append(out, p)
		}
	}
	return out
}

// ReplicatesRepo indique si la réplication doit inclure ce dépôt.
// Une liste vide signifie tous les dépôts.
func (c *Config) ReplicatesRepo(name string) bool {
	if len(c.Replication.Repos) == 0 {
		return true
	}
	for _, n := range c.Replication.Repos {
		if n == name {
			return true
		}
	}
	return false
}

// FallbackLocal indique si un échec de transfert vers un pair autorise le stockage local.
func (c *Config) FallbackLocal() bool {
	return c.SpecializationFallback == "" || c.SpecializationFallback == "local"
}

// SessionDuration retourne la durée de vie des sessions.
func (c *Config) SessionDuration() (time.Duration, error) {
	return time.ParseDuration(c.SessionTTL)
}

// AntivirusTimeout retourne le délai maximal d'une analyse ClamAV.
func (c *Config) AntivirusTimeout() (time.Duration, error) {
	return time.ParseDuration(c.Antivirus.Timeout)
}

// ScanInterval retourne l'intervalle de rescan du filesystem.
func (c *Config) ScanInterval() (time.Duration, error) {
	if c.Scan.Interval == "0" || c.Scan.Interval == "off" {
		return 0, nil
	}
	return time.ParseDuration(c.Scan.Interval)
}

// MaintenanceInterval retourne la période de la vérification d'intégrité planifiée.
func (c *Config) MaintenanceInterval() (time.Duration, error) {
	switch c.Maintenance.Interval {
	case "", "0", "off":
		return 0, nil
	default:
		return time.ParseDuration(c.Maintenance.Interval)
	}
}

// DataPath retourne le répertoire des artefacts (<data_dir>/data).
func (c *Config) DataPath() string {
	return strings.TrimRight(c.DataDir, "/") + "/data"
}

// TrivyCachePath retourne le répertoire du cache Trivy déposé par l'administrateur.
func (c *Config) TrivyCachePath() string {
	return strings.TrimRight(c.DataDir, "/") + "/trivy-cache"
}
