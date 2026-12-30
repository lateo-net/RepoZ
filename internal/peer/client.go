package peer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// HeaderSecret est l'en-tête partagé entre instances.
const HeaderSecret = "X-RepoZ-Secret"

// HeaderForwarded évite qu'un transfert de spécialisation rebondisse.
const HeaderForwarded = "X-RepoZ-Forwarded"

// Item est un artefact annoncé par une instance.
type Item struct {
	Repo       string    `json:"repo"`
	Type       string    `json:"type"`
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256"`
	UploadedAt time.Time `json:"uploaded_at"`
}

// Catalog est la réponse de /internal/catalog.
type Catalog struct {
	Instance string `json:"instance"`
	Items    []Item `json:"items"`
}

// Notice signale à un pair qu'un artefact ou une liste de vulnérabilités a changé.
type Notice struct {
	Instance string `json:"instance"`
	Repo     string `json:"repo,omitempty"`
	Path     string `json:"path,omitempty"`
	Name     string `json:"name,omitempty"`
	Action   string `json:"action"`
}

// VulnListInfo décrit une liste annoncée par une instance.
type VulnListInfo struct {
	Name       string    `json:"name"`
	Format     string    `json:"format"`
	ImportedAt time.Time `json:"imported_at"`
	Records    int       `json:"records"`
	Digest     string    `json:"digest"`
}

// VulnDeletion décrit une liste supprimée, encore mémorisée pour la synchronisation.
type VulnDeletion struct {
	Name      string    `json:"name"`
	DeletedAt time.Time `json:"deleted_at"`
}

// VulnCatalog est la réponse de /internal/vulns.
type VulnCatalog struct {
	Instance string         `json:"instance"`
	Lists    []VulnListInfo `json:"lists"`
	Deleted  []VulnDeletion `json:"deleted"`
}

// VulnRecord est un enregistrement normalisé transmis entre instances.
type VulnRecord struct {
	VulnID       string `json:"vuln_id"`
	Ecosystem    string `json:"ecosystem"`
	Package      string `json:"package"`
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	ExactVersion string `json:"exact_version"`
	Severity     string `json:"severity"`
	Summary      string `json:"summary"`
}

// VulnListPayload est le contenu de /internal/vulns/{name}.
type VulnListPayload struct {
	Name       string       `json:"name"`
	Format     string       `json:"format"`
	ImportedAt time.Time    `json:"imported_at"`
	Digest     string       `json:"digest"`
	Records    []VulnRecord `json:"records"`
}

// AuditEntry est une entrée de journal rendue par un pair.
type AuditEntry struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
}

// AuditLog est la réponse de /internal/audit.
type AuditLog struct {
	Instance string       `json:"instance"`
	Entries  []AuditEntry `json:"entries"`
}

// Remote associe un artefact au pair qui le détient.
type Remote struct {
	PeerName string
	BaseURL  string
	Item     Item
}

// Client parle aux autres instances RepoZ.
type Client struct {
	http   *http.Client
	secret string
}

// NewClient construit un client HTTPS.
// Si caFile est renseigné, seule cette CA est acceptée pour les pairs.
func NewClient(caFile, secret string) (*Client, error) {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("lecture de la CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("aucun certificat dans %s", caFile)
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &Client{
		secret: secret,
		http: &http.Client{
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" {
					return fmt.Errorf("redirection hors HTTPS refusée")
				}
				if len(via) >= 5 {
					return fmt.Errorf("trop de redirections")
				}
				if len(via) > 0 && req.URL.Host != via[0].URL.Host {
					req.Header.Del(HeaderSecret)
				}
				return nil
			},
		},
	}, nil
}

func requireHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("la communication entre instances exige HTTPS: %s", raw)
	}
	return nil
}

func (c *Client) auth(req *http.Request) {
	if c.secret != "" {
		req.Header.Set(HeaderSecret, c.secret)
	}
}

// FetchCatalog interroge /internal/catalog d'un pair.
func (c *Client) FetchCatalog(ctx context.Context, base string) (Catalog, error) {
	var cat Catalog
	if err := requireHTTPS(base); err != nil {
		return cat, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/internal/catalog", nil)
	if err != nil {
		return cat, err
	}
	c.auth(req)
	res, err := c.http.Do(req)
	if err != nil {
		return cat, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return cat, fmt.Errorf("catalogue %s: %s (%s)", base, res.Status, strings.TrimSpace(string(body)))
	}
	if err := json.NewDecoder(res.Body).Decode(&cat); err != nil {
		return cat, err
	}
	return cat, nil
}

// PutArtifact envoie un fichier à un pair compétent.
func (c *Client) PutArtifact(ctx context.Context, base, repo, rel string, body io.Reader) error {
	if err := requireHTTPS(base); err != nil {
		return err
	}
	endpoint := strings.TrimRight(base, "/") + "/internal/repos/" + url.PathEscape(repo) + "/artifacts/" + escapeRel(rel)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, body)
	if err != nil {
		return err
	}
	c.auth(req)
	req.Header.Set(HeaderForwarded, "1")
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated && res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("%s: %s (%s)", base, res.Status, strings.TrimSpace(string(b)))
	}
	return nil
}

// GetArtifact télécharge un artefact depuis l'API interne d'un pair.
func (c *Client) GetArtifact(ctx context.Context, base, repo, rel string) (io.ReadCloser, error) {
	if err := requireHTTPS(base); err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(base, "/") + "/internal/repos/" + url.PathEscape(repo) + "/artifacts/" + escapeRel(rel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	c.auth(req)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		defer res.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return nil, fmt.Errorf("%s: %s (%s)", base, res.Status, strings.TrimSpace(string(b)))
	}
	return res.Body, nil
}

// DeleteArtifact demande à un pair de supprimer un fichier.
func (c *Client) DeleteArtifact(ctx context.Context, base, repo, rel string) error {
	if err := requireHTTPS(base); err != nil {
		return err
	}
	endpoint := strings.TrimRight(base, "/") + "/internal/repos/" + url.PathEscape(repo) + "/artifacts/" + escapeRel(rel)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	c.auth(req)
	req.Header.Set(HeaderForwarded, "1")
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent && res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("%s: %s (%s)", base, res.Status, strings.TrimSpace(string(b)))
	}
	return nil
}

// FetchVulnCatalog interroge /internal/vulns d'un pair.
func (c *Client) FetchVulnCatalog(ctx context.Context, base string) (VulnCatalog, error) {
	var cat VulnCatalog
	if err := requireHTTPS(base); err != nil {
		return cat, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/internal/vulns", nil)
	if err != nil {
		return cat, err
	}
	c.auth(req)
	res, err := c.http.Do(req)
	if err != nil {
		return cat, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return cat, fmt.Errorf("listes %s: %s (%s)", base, res.Status, strings.TrimSpace(string(body)))
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&cat); err != nil {
		return cat, err
	}
	return cat, nil
}

// FetchVulnList télécharge les enregistrements d'une liste depuis un pair.
func (c *Client) FetchVulnList(ctx context.Context, base, name string) (VulnListPayload, error) {
	var payload VulnListPayload
	if err := requireHTTPS(base); err != nil {
		return payload, err
	}
	endpoint := strings.TrimRight(base, "/") + "/internal/vulns/" + url.PathEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return payload, err
	}
	c.auth(req)
	res, err := c.http.Do(req)
	if err != nil {
		return payload, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return payload, fmt.Errorf("liste %s: %s (%s)", base, res.Status, strings.TrimSpace(string(body)))
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 128<<20)).Decode(&payload); err != nil {
		return payload, err
	}
	return payload, nil
}

// FetchAudit interroge /internal/audit d'un pair en HTTPS.
// Le pair plafonne la limite ; la réponse n'est pas enregistrée localement.
func (c *Client) FetchAudit(ctx context.Context, base string, limit int) (AuditLog, error) {
	var log AuditLog
	if err := requireHTTPS(base); err != nil {
		return log, err
	}
	if limit <= 0 {
		limit = 50
	}
	endpoint := fmt.Sprintf("%s/internal/audit?limit=%d", strings.TrimRight(base, "/"), limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return log, err
	}
	c.auth(req)
	res, err := c.http.Do(req)
	if err != nil {
		return log, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return log, fmt.Errorf("audit %s: %s (%s)", base, res.Status, strings.TrimSpace(string(body)))
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&log); err != nil {
		return log, err
	}
	return log, nil
}

// Notify prévient un pair qu'un artefact a changé.
func (c *Client) Notify(ctx context.Context, base string, notice Notice) error {
	if err := requireHTTPS(base); err != nil {
		return err
	}
	body, err := json.Marshal(notice)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/internal/notify", bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.auth(req)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent && res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("%s: %s (%s)", base, res.Status, strings.TrimSpace(string(b)))
	}
	return nil
}

// PublicURL est l'URL de téléchargement présentée à un utilisateur.
func PublicURL(base, repo, rel string) string {
	return strings.TrimRight(base, "/") + "/r/" + url.PathEscape(repo) + "/" + escapeRel(rel)
}

func escapeRel(rel string) string {
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}
