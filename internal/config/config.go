package config

import (
	"encoding/json"
	"os"
)

// Config contient la configuration principale de RepoZ.
type Config struct {
	Listen  string `json:"listen"`
	DataDir string `json:"data_dir"`

	DB struct {
		Driver string `json:"driver"` // "sqlite" ou "postgres"
		DSN    string `json:"dsn"`
	} `json:"db"`

	Auth struct {
		TrustHeaders   bool     `json:"trust_headers"`
		HeaderUser     string   `json:"header_user"`
		HeaderGroups   string   `json:"header_groups"`
		ADAdminGroups  []string `json:"ad_admin_groups"`
		ADUserGroups   []string `json:"ad_user_groups"`
		AutoProvision  bool     `json:"auto_provision"`
	} `json:"auth"`

	Peers []Peer `json:"peers"`

	Specializations map[string][]string `json:"specializations"`

	Replication struct {
		Enabled  bool   `json:"enabled"`
		Interval string `json:"interval"`
	} `json:"replication"`
}

// Peer décrit une autre instance RepoZ.
type Peer struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Load charge la configuration depuis un fichier JSON.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	// Valeurs par défaut si absentes
	if cfg.Listen == "" {
		cfg.Listen = ":8080"
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "/var/lib/repoz"
	}
	if cfg.Auth.HeaderUser == "" {
		cfg.Auth.HeaderUser = "X-Remote-User"
	}
	if cfg.Auth.HeaderGroups == "" {
		cfg.Auth.HeaderGroups = "X-Remote-Groups"
	}

	return &cfg, nil
}

// Default retourne une configuration minimale pour le développement.
func Default() *Config {
	return &Config{
		Listen:  ":8080",
		DataDir: "./data",
		Auth: struct {
			TrustHeaders  bool     `json:"trust_headers"`
			HeaderUser    string   `json:"header_user"`
			HeaderGroups  string   `json:"header_groups"`
			ADAdminGroups []string `json:"ad_admin_groups"`
			ADUserGroups  []string `json:"ad_user_groups"`
			AutoProvision bool     `json:"auto_provision"`
		}{
			TrustHeaders:  true,
			HeaderUser:    "X-Remote-User",
			HeaderGroups:  "X-Remote-Groups",
			AutoProvision: true,
		},
	}
}
