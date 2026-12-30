package config

import (
	"encoding/json"
	"net/url"
	"strings"
)

const redacted = "***"

// RedactedCopy retourne une copie de la configuration dont les secrets sont masqués.
func (c *Config) RedactedCopy() *Config {
	raw, err := json.Marshal(c)
	if err != nil {
		cp := *c
		return &cp
	}
	var cp Config
	if err := json.Unmarshal(raw, &cp); err != nil {
		out := *c
		return &out
	}
	cp.SessionSecret = maskSecret(cp.SessionSecret)
	cp.Bootstrap.Password = maskSecret(cp.Bootstrap.Password)
	cp.Internal.SharedSecret = maskSecret(cp.Internal.SharedSecret)
	cp.S3.SecretKey = maskSecret(cp.S3.SecretKey)
	cp.S3.AccessKey = maskSecret(cp.S3.AccessKey)
	cp.DB.DSN = redactDSN(cp.DB.DSN)
	return &cp
}

// PrepareImport conserve les secrets courants, complète les valeurs par défaut et valide le résultat.
func (c *Config) PrepareImport(current *Config) error {
	c.MergeImportedSecrets(current)
	c.applyDefaults()
	return c.Validate()
}

// MergeImportedSecrets conserve les secrets courants lorsque l'export les a masqués ou omis.
func (c *Config) MergeImportedSecrets(current *Config) {
	if current == nil {
		return
	}
	if keepSecret(c.SessionSecret) {
		c.SessionSecret = current.SessionSecret
	}
	if keepSecret(c.Bootstrap.Password) {
		c.Bootstrap.Password = current.Bootstrap.Password
	}
	if keepSecret(c.Internal.SharedSecret) {
		c.Internal.SharedSecret = current.Internal.SharedSecret
	}
	if keepSecret(c.S3.SecretKey) {
		c.S3.SecretKey = current.S3.SecretKey
	}
	if keepSecret(c.S3.AccessKey) {
		c.S3.AccessKey = current.S3.AccessKey
	}
	if c.DB.DSN == "" || strings.Contains(c.DB.DSN, redacted) || strings.Contains(c.DB.DSN, url.QueryEscape(redacted)) {
		c.DB.DSN = current.DB.DSN
	}
}

func maskSecret(v string) string {
	if v == "" {
		return ""
	}
	return redacted
}

func keepSecret(v string) bool {
	return v == "" || v == redacted
}

func redactDSN(dsn string) string {
	if dsn == "" {
		return ""
	}
	if u, err := url.Parse(dsn); err == nil && u.User != nil {
		if _, ok := u.User.Password(); ok {
			u.User = url.UserPassword(u.User.Username(), redacted)
			return u.String()
		}
	}
	lower := strings.ToLower(dsn)
	if i := strings.Index(lower, "password="); i >= 0 {
		rest := dsn[i+len("password="):]
		end := len(rest)
		if j := strings.IndexAny(rest, " \t"); j >= 0 {
			end = j
		}
		return dsn[:i] + "password=" + redacted + rest[end:]
	}
	return dsn
}
