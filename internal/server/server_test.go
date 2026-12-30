package server

import (
	"archive/zip"
	"bytes"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/repoz/repoz/internal/auth"
	"github.com/repoz/repoz/internal/config"
	"github.com/repoz/repoz/internal/s3"
	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

func testServer(t *testing.T) (*httptest.Server, *store.SQLStore) {
	t.Helper()
	ts, st, _ := testServerWith(t, nil)
	return ts, st
}

func testServerWith(t *testing.T, tweak func(*config.Config)) (*httptest.Server, *store.SQLStore, *Server) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.DB.DSN = "file:" + filepath.Join(dir, "meta.db") + "?_pragma=foreign_keys(1)"
	cfg.Bootstrap.Username = "admin"
	cfg.Bootstrap.Password = "password123"
	cfg.Antivirus.Enabled = false
	cfg.Scan.Interval = "off"
	cfg.SessionSecret = "test-secret-test-secret"
	if tweak != nil {
		tweak(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(cfg.DB.Driver, cfg.DB.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, _, err := auth.EnsureBootstrapAdmin(t.Context(), st, cfg.Bootstrap.Username, cfg.Bootstrap.Password); err != nil {
		t.Fatal(err)
	}
	files, err := storage.New(cfg.DataPath())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auth.NewSessionSigner(cfg.SessionSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), st, files, signer)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, srv
}

func testTLSServerWith(t *testing.T, tweak func(*config.Config)) (*httptest.Server, *store.SQLStore, *Server) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.DB.DSN = "file:" + filepath.Join(dir, "meta.db") + "?_pragma=foreign_keys(1)"
	cfg.Bootstrap.Username = "admin"
	cfg.Bootstrap.Password = "password123"
	cfg.Antivirus.Enabled = false
	cfg.Scan.Interval = "off"
	cfg.SessionSecret = "test-secret-test-secret"
	if tweak != nil {
		tweak(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.DB.Driver, cfg.DB.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, _, err := auth.EnsureBootstrapAdmin(t.Context(), st, cfg.Bootstrap.Username, cfg.Bootstrap.Password); err != nil {
		t.Fatal(err)
	}
	files, err := storage.New(cfg.DataPath())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auth.NewSessionSigner(cfg.SessionSecret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), st, files, signer)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, st, srv
}

func writeTestCA(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(path, raw, 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func tlsClient(t *testing.T, ts *httptest.Server) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := ts.Client()
	c.Jar = jar
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return c
}

func newClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func login(t *testing.T, ts *httptest.Server, client *http.Client, user, pass string) {
	t.Helper()
	res, err := client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	csrf := cookieValue(t, client, ts.URL, "repoz_csrf")
	form := url.Values{"username": {user}, "password": {pass}, "csrf": {csrf}}
	res, err = client.PostForm(ts.URL+"/login", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status %d", res.StatusCode)
	}
}

func cookieValue(t *testing.T, client *http.Client, rawURL, name string) string {
	t.Helper()
	u, _ := url.Parse(rawURL)
	for _, c := range client.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	t.Fatalf("cookie %s absent", name)
	return ""
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([a-f0-9]+)"`)

func pageCSRF(t *testing.T, client *http.Client, page string) string {
	t.Helper()
	res, err := client.Get(page)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	m := csrfRe.FindSubmatch(body)
	if m == nil {
		t.Fatalf("csrf introuvable dans %s (status %d)", page, res.StatusCode)
	}
	return string(m[1])
}

func TestUploadDownloadACL(t *testing.T) {
	ts, st := testServer(t)
	admin := newClient(t)
	login(t, ts, admin, "admin", "password123")

	csrf := pageCSRF(t, admin, ts.URL+"/admin")
	form := url.Values{
		"csrf": {csrf}, "name": {"libs"}, "type": {"raw"},
		"description": {"bibliothèques"}, "public": {"0"},
	}
	res, err := admin.PostForm(ts.URL+"/admin/repos", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("création dépôt %d", res.StatusCode)
	}

	csrf = pageCSRF(t, admin, ts.URL+"/repos/libs")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", csrf)
	_ = mw.WriteField("path", "pkg/hello.txt")
	fw, err := mw.CreateFormFile("file", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("bonjour"))
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/repos/libs/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err = admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("upload %d", res.StatusCode)
	}

	res, err = admin.Get(ts.URL + "/r/libs/pkg/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "bonjour" {
		t.Fatalf("download %d %q", res.StatusCode, body)
	}
	if res.Header.Get("X-Checksum-SHA256") == "" {
		t.Fatal("empreinte absente")
	}

	anon := newClient(t)
	res, err = anon.Get(ts.URL + "/r/libs/pkg/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || res.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("anonyme devrait recevoir 401, status %d", res.StatusCode)
	}

	// Compte sans droit.
	hash, err := auth.HashPassword("password123")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(t.Context(), &store.User{
		Username: "bob", DisplayName: "Bob", Source: "local", PasswordHash: hash,
	}); err != nil {
		t.Fatal(err)
	}
	bob := newClient(t)
	login(t, ts, bob, "bob", "password123")
	res, err = bob.Get(ts.URL + "/r/libs/pkg/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("bob status %d", res.StatusCode)
	}

	// Traversée de chemin refusée via l'API, avec un jeton.
	csrf = pageCSRF(t, admin, ts.URL+"/account")
	res, err = admin.PostForm(ts.URL+"/account/tokens", url.Values{"csrf": {csrf}, "name": {"ci"}})
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	const prefix = "jeton (copiez-le maintenant) : "
	idx := strings.Index(string(page), prefix)
	if idx < 0 {
		t.Fatalf("jeton non affiché: %s", page)
	}
	token := string(page)[idx+len(prefix):]
	if i := strings.IndexAny(token, " <\n\r"); i >= 0 {
		token = token[:i]
	}

	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/api/v1/repos/libs/artifacts/a%2F..%2F..%2Fsecret", strings.NewReader("x"))
	req.Header.Set("Authorization", "Bearer "+token)
	res, err = admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusNotFound {
		t.Fatalf("traversal status %d", res.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/api/v1/repos/libs/artifacts/ok.bin", strings.NewReader("abc"))
	req.Header.Set("Authorization", "Bearer "+token)
	res, err = admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("put api %d %s", res.StatusCode, b)
	}
}

func TestHealth(t *testing.T) {
	ts, _ := testServer(t)
	res, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("health %d", res.StatusCode)
	}
}

func TestLogoInUI(t *testing.T) {
	ts, _ := testServer(t)
	res, err := http.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("login %d", res.StatusCode)
	}
	page := string(body)
	for _, want := range []string{`/static/logo.png`, `/static/favicon.png`, `alt="RepoZ"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("login page missing %s", want)
		}
	}

	admin := newClient(t)
	login(t, ts, admin, "admin", "password123")
	res, err = admin.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `/static/logo-mark.png`) {
		t.Fatalf("dashboard logo %d", res.StatusCode)
	}

	for _, path := range []string{"/static/logo.png", "/static/logo-mark.png", "/static/favicon.png", "/favicon.ico"} {
		res, err = http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s status %d", path, res.StatusCode)
		}
		ct := res.Header.Get("Content-Type")
		if !strings.HasPrefix(ct, "image/") {
			t.Fatalf("%s content-type %s", path, ct)
		}
	}
}

func TestPipSimpleIndex(t *testing.T) {
	ts, _ := testServer(t)
	admin := newClient(t)
	login(t, ts, admin, "admin", "password123")
	csrf := pageCSRF(t, admin, ts.URL+"/admin")
	res, err := admin.PostForm(ts.URL+"/admin/repos", url.Values{
		"csrf": {csrf}, "name": {"pypi"}, "type": {"pip"}, "public": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	csrf = pageCSRF(t, admin, ts.URL+"/repos/pypi")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", csrf)
	_ = mw.WriteField("path", "demo-1.0.0-py3-none-any.whl")
	fw, err := mw.CreateFormFile("file", "demo-1.0.0-py3-none-any.whl")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("roue"))
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/repos/pypi/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err = admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("upload %d", res.StatusCode)
	}

	res, err = admin.Get(ts.URL + "/r/pypi/simple/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `href="demo/"`) {
		t.Fatalf("index simple %d %s", res.StatusCode, body)
	}
	res, err = admin.Get(ts.URL + "/r/pypi/simple/demo/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(body), "demo-1.0.0-py3-none-any.whl#sha256=") {
		t.Fatalf("page projet: %s", body)
	}
}

func TestInternalCatalogAndReplication(t *testing.T) {
	const secret = "secret-de-test"
	tsA, _, _ := testTLSServerWith(t, func(cfg *config.Config) {
		cfg.Name = "alpha"
		cfg.Internal.SharedSecret = secret
	})
	admin := tlsClient(t, tsA)
	login(t, tsA, admin, "admin", "password123")
	csrf := pageCSRF(t, admin, tsA.URL+"/admin")
	res, err := admin.PostForm(tsA.URL+"/admin/repos", url.Values{
		"csrf": {csrf}, "name": {"libs"}, "type": {"raw"}, "public": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	req, _ := http.NewRequest(http.MethodPut, tsA.URL+"/api/v1/repos/libs/artifacts/a.bin", strings.NewReader("aaa"))
	// Le cookie de session exige un CSRF : on passe par le jeton après l'avoir créé.
	csrf = pageCSRF(t, admin, tsA.URL+"/account")
	res, err = admin.PostForm(tsA.URL+"/account/tokens", url.Values{"csrf": {csrf}, "name": {"sync"}})
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	const prefix = "jeton (copiez-le maintenant) : "
	idx := strings.Index(string(page), prefix)
	if idx < 0 {
		t.Fatalf("jeton absent: %s", page)
	}
	token := string(page)[idx+len(prefix):]
	if i := strings.IndexAny(token, " <\n\r"); i >= 0 {
		token = token[:i]
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err = admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("put %d", res.StatusCode)
	}

	res, err = tsA.Client().Get(tsA.URL + "/internal/catalog")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("catalogue sans secret: %d", res.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, tsA.URL+"/internal/catalog", nil)
	req.Header.Set("X-RepoZ-Secret", secret)
	res, err = tsA.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"path":"a.bin"`) {
		t.Fatalf("catalogue %d %s", res.StatusCode, body)
	}

	caFile := writeTestCA(t, tsA)
	tsB, stB, srvB := testServerWith(t, func(cfg *config.Config) {
		cfg.Name = "beta"
		cfg.Internal.SharedSecret = secret
		cfg.Internal.CAFile = caFile
		cfg.Replication.Enabled = true
		cfg.Peers = []config.Peer{{Name: "alpha", URL: tsA.URL}}
	})
	if err := stB.CreateRepository(t.Context(), &store.Repository{
		Name: "libs", Type: "raw", CreatedBy: "admin", AntivirusEnabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	adminB := newClient(t)
	login(t, tsB, adminB, "admin", "password123")
	res, err = adminB.Get(tsB.URL + "/r/libs/a.bin")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "aaa" {
		t.Fatalf("tirage %d %s", res.StatusCode, body)
	}
	res, err = adminB.Get(tsB.URL + "/catalog")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("catalogue html %d", res.StatusCode)
	}
	if err := srvB.replicateOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	rp, err := stB.GetRepositoryByName(t.Context(), "libs")
	if err != nil {
		t.Fatal(err)
	}
	got, err := stB.GetArtifact(t.Context(), rp.ID, "", "a.bin")
	if err != nil || got.Size != 3 {
		t.Fatalf("%+v %v", got, err)
	}

	tsC, stC, _ := testServerWith(t, func(cfg *config.Config) {
		cfg.Name = "gamma"
		cfg.Internal.SharedSecret = secret
		cfg.Internal.CAFile = caFile
		cfg.Peers = []config.Peer{{Name: "alpha", URL: tsA.URL}}
	})
	if err := stC.CreateRepository(t.Context(), &store.Repository{
		Name: "libs", Type: "raw", CreatedBy: "admin", AntivirusEnabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	adminC := newClient(t)
	login(t, tsC, adminC, "admin", "password123")
	res, err = adminC.Get(tsC.URL + "/r/libs/a.bin")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "aaa" {
		t.Fatalf("proxy %d %s", res.StatusCode, body)
	}
}

func TestPeerNotifyPullsArtifact(t *testing.T) {
	const secret = "secret-de-test"
	tsA, _, _ := testTLSServerWith(t, func(cfg *config.Config) {
		cfg.Name = "alpha"
		cfg.Internal.SharedSecret = secret
	})
	admin := tlsClient(t, tsA)
	login(t, tsA, admin, "admin", "password123")
	csrf := pageCSRF(t, admin, tsA.URL+"/admin")
	res, err := admin.PostForm(tsA.URL+"/admin/repos", url.Values{
		"csrf": {csrf}, "name": {"libs"}, "type": {"raw"}, "public": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	caFile := writeTestCA(t, tsA)
	tsB, stB, _ := testServerWith(t, func(cfg *config.Config) {
		cfg.Name = "beta"
		cfg.Internal.SharedSecret = secret
		cfg.Internal.CAFile = caFile
		cfg.Replication.Enabled = true
		cfg.Peers = []config.Peer{{Name: "alpha", URL: tsA.URL}}
	})
	if err := stB.CreateRepository(t.Context(), &store.Repository{
		Name: "libs", Type: "raw", CreatedBy: "admin", AntivirusEnabled: false,
	}); err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest(http.MethodPost, tsB.URL+"/internal/notify", strings.NewReader(`{"instance":"alpha","repo":"libs","path":"b.bin","action":"upload"}`))
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("notify sans secret: %d", res.StatusCode)
	}

	csrf = pageCSRF(t, admin, tsA.URL+"/account")
	res, err = admin.PostForm(tsA.URL+"/account/tokens", url.Values{"csrf": {csrf}, "name": {"sync"}})
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	const prefix = "jeton (copiez-le maintenant) : "
	idx := strings.Index(string(page), prefix)
	if idx < 0 {
		t.Fatalf("jeton absent: %s", page)
	}
	token := string(page)[idx+len(prefix):]
	if i := strings.IndexAny(token, " <\n\r"); i >= 0 {
		token = token[:i]
	}
	put, _ := http.NewRequest(http.MethodPut, tsA.URL+"/api/v1/repos/libs/artifacts/b.bin", strings.NewReader("bbb"))
	put.Header.Set("Authorization", "Bearer "+token)
	res, err = admin.Do(put)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("put %d", res.StatusCode)
	}

	// alpha ne déclare pas beta : la notification est envoyée comme le ferait le pair.
	req, _ = http.NewRequest(http.MethodPost, tsB.URL+"/internal/notify", strings.NewReader(`{"instance":"alpha","repo":"libs","path":"b.bin","action":"upload"}`))
	req.Header.Set("X-RepoZ-Secret", secret)
	req.Header.Set("Content-Type", "application/json")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("notify %d", res.StatusCode)
	}

	rp, err := stB.GetRepositoryByName(t.Context(), "libs")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		got, err := stB.GetArtifact(t.Context(), rp.ID, "", "b.bin")
		if err == nil && got.Size == 3 && !got.Deleted() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("artefact non tiré après notification: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestAdminShowsAntivirusDetections(t *testing.T) {
	ts, st, _ := testServerWith(t, nil)
	if err := st.AppendAudit(t.Context(), "system", "scan.infected", "libs/bad.bin: Eicar"); err != nil {
		t.Fatal(err)
	}
	admin := newClient(t)
	login(t, ts, admin, "admin", "password123")
	res, err := admin.Get(ts.URL + "/admin")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "libs/bad.bin: Eicar") {
		t.Fatalf("détection absente: %d %s", res.StatusCode, body)
	}
}

func TestScheduledIntegrityStartsJob(t *testing.T) {
	_, st, srv := testServerWith(t, nil)
	srv.startScheduledIntegrity()
	deadline := time.Now().Add(3 * time.Second)
	for {
		jobs, err := st.ListJobs(t.Context(), 5)
		if err != nil {
			t.Fatal(err)
		}
		if len(jobs) == 1 && jobs[0].Kind == "maintain.integrity" && jobs[0].Status == "done" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("tâche planifiée: %+v", jobs)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestVulnImportAndScan(t *testing.T) {
	ts, _ := testServer(t)
	admin := newClient(t)
	login(t, ts, admin, "admin", "password123")

	csrf := pageCSRF(t, admin, ts.URL+"/admin")
	res, err := admin.PostForm(ts.URL+"/admin/repos", url.Values{
		"csrf": {csrf}, "name": {"wheels"}, "type": {"pip"}, "public": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	csrf = pageCSRF(t, admin, ts.URL+"/admin")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", csrf)
	_ = mw.WriteField("name", "demo")
	fw, err := mw.CreateFormFile("file", "liste.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("pypi demo 1.0.0 CVE-2024-0001 HIGH\n"))
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/admin/vulns/import", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err = admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("import %d", res.StatusCode)
	}

	csrf = pageCSRF(t, admin, ts.URL+"/repos/wheels")
	buf.Reset()
	mw = multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", csrf)
	_ = mw.WriteField("path", "demo-1.0.0-py3-none-any.whl")
	fw, err = mw.CreateFormFile("file", "demo-1.0.0-py3-none-any.whl")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("wheel"))
	_ = mw.Close()
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/repos/wheels/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err = admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("upload wheel %d", res.StatusCode)
	}

	csrf = pageCSRF(t, admin, ts.URL+"/repos/wheels")
	res, err = admin.PostForm(ts.URL+"/repos/wheels/scan", url.Values{"csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	loc := res.Header.Get("Location")
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || strings.Contains(loc, "err=") {
		t.Fatalf("analyse %d %s", res.StatusCode, loc)
	}

	res, err = admin.Get(ts.URL + "/repos/wheels")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("CVE-2024-0001")) {
		t.Fatalf("page dépôt %d %s", res.StatusCode, body)
	}
}

func TestVulnListReplication(t *testing.T) {
	const secret = "secret-listes"
	tsA, stA, _ := testTLSServerWith(t, func(cfg *config.Config) {
		cfg.Name = "alpha"
		cfg.Internal.SharedSecret = secret
	})
	admin := tlsClient(t, tsA)
	login(t, tsA, admin, "admin", "password123")
	csrf := pageCSRF(t, admin, tsA.URL+"/admin")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", csrf)
	_ = mw.WriteField("name", "demo")
	fw, err := mw.CreateFormFile("file", "liste.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("pypi demo 1.0.0 CVE-2024-0001 HIGH\n"))
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, tsA.URL+"/admin/vulns/import", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err := admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("import %d", res.StatusCode)
	}

	res, err = tsA.Client().Get(tsA.URL + "/internal/vulns")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("listes sans secret: %d", res.StatusCode)
	}

	caFile := writeTestCA(t, tsA)
	tsB, stB, _ := testServerWith(t, func(cfg *config.Config) {
		cfg.Name = "beta"
		cfg.Internal.SharedSecret = secret
		cfg.Internal.CAFile = caFile
		cfg.Replication.Enabled = false
		cfg.Peers = []config.Peer{{Name: "alpha", URL: tsA.URL}}
	})
	req, _ = http.NewRequest(http.MethodPost, tsB.URL+"/internal/notify", strings.NewReader(`{"instance":"alpha","name":"demo","action":"vuln.import"}`))
	req.Header.Set("X-RepoZ-Secret", secret)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("notify %d", res.StatusCode)
	}

	var got *store.VulnList
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, err = stB.GetVulnList(t.Context(), "demo")
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	src, err := stA.GetVulnList(t.Context(), "demo")
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != "simple" || got.Records != 1 || !got.ImportedAt.Equal(src.ImportedAt) {
		t.Fatalf("liste répliquée %+v source %+v", got, src)
	}
	recs, err := stB.VulnsOfList(t.Context(), "demo")
	if err != nil || len(recs) != 1 || recs[0].VulnID != "CVE-2024-0001" {
		t.Fatalf("enregistrements %+v %v", recs, err)
	}

	csrf = pageCSRF(t, admin, tsA.URL+"/admin")
	res, err = admin.PostForm(tsA.URL+"/admin/vulns/delete", url.Values{"csrf": {csrf}, "name": {"demo"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	req, _ = http.NewRequest(http.MethodPost, tsB.URL+"/internal/notify", strings.NewReader(`{"instance":"alpha","name":"demo","action":"vuln.delete"}`))
	req.Header.Set("X-RepoZ-Secret", secret)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, err = stB.GetVulnList(t.Context(), "demo")
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("liste encore présente: %v", err)
	}
	if err := srvSyncAgain(t, tsB, stB); err != nil {
		t.Fatal(err)
	}
	if _, err := stB.GetVulnList(t.Context(), "demo"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("liste réinjectée: %v", err)
	}
}

func srvSyncAgain(t *testing.T, ts *httptest.Server, st *store.SQLStore) error {
	t.Helper()
	// La suppression distante ne doit pas être annulée par un nouveau tirage.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/internal/notify", strings.NewReader(`{"instance":"alpha","name":"demo","action":"vuln.delete"}`))
	req.Header.Set("X-RepoZ-Secret", "secret-listes")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		_, err = st.GetVulnList(t.Context(), "demo")
		if err == nil {
			return err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil
}

func TestFederatedAudit(t *testing.T) {
	const secret = "secret-audit"
	tsA, _, _ := testTLSServerWith(t, func(cfg *config.Config) {
		cfg.Name = "alpha"
		cfg.Internal.SharedSecret = secret
	})
	adminA := tlsClient(t, tsA)
	login(t, tsA, adminA, "admin", "password123")
	csrf := pageCSRF(t, adminA, tsA.URL+"/admin")
	res, err := adminA.PostForm(tsA.URL+"/admin/repos", url.Values{
		"csrf": {csrf}, "name": {"auditdemo"}, "type": {"raw"}, "public": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("création %d", res.StatusCode)
	}

	res, err = tsA.Client().Get(tsA.URL + "/internal/audit")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("audit sans secret: %d", res.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, tsA.URL+"/internal/audit?limit=20", nil)
	req.Header.Set("X-RepoZ-Secret", secret)
	res, err = tsA.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`"instance":"alpha"`)) || !bytes.Contains(body, []byte("auditdemo")) {
		t.Fatalf("audit interne %d %s", res.StatusCode, body)
	}

	caFile := writeTestCA(t, tsA)
	tsB, stB, _ := testServerWith(t, func(cfg *config.Config) {
		cfg.Name = "beta"
		cfg.Internal.SharedSecret = secret
		cfg.Internal.CAFile = caFile
		cfg.Peers = []config.Peer{
			{Name: "alpha", URL: tsA.URL},
			{Name: "gamma", URL: "https://127.0.0.1:1"},
		}
	})
	adminB := newClient(t)
	login(t, tsB, adminB, "admin", "password123")
	res, err = adminB.Get(tsB.URL + "/admin")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	text := string(page)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("admin beta %d", res.StatusCode)
	}
	if !strings.Contains(text, "auditdemo type=raw") || !strings.Contains(text, ">alpha<") || !strings.Contains(text, ">beta<") {
		t.Fatalf("journal fédéré incomplet: %s", text)
	}
	if !strings.Contains(text, "Journal de gamma indisponible.") {
		t.Fatalf("pair absent non signalé: %s", text)
	}
	local, err := stB.ListAudit(t.Context(), 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range local {
		if strings.Contains(e.Detail, "auditdemo") {
			t.Fatalf("entrée distante recopiée: %+v", e)
		}
	}
}

func TestPackageIndexesAndBasicAuth(t *testing.T) {
	ts, _ := testServer(t)
	admin := newClient(t)
	login(t, ts, admin, "admin", "password123")
	csrf := pageCSRF(t, admin, ts.URL+"/admin")
	for _, spec := range []struct{ name, typ string }{
		{"pypi2", "pip"},
		{"conda", "conda"},
		{"npms", "npm"},
		{"crates", "cargo"},
		{"nugets", "nuget"},
	} {
		res, err := admin.PostForm(ts.URL+"/admin/repos", url.Values{
			"csrf": {csrf}, "name": {spec.name}, "type": {spec.typ}, "public": {"1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		csrf = pageCSRF(t, admin, ts.URL+"/admin")
	}

	uploadRepoFile(t, admin, ts.URL, "conda", "noarch/demo-1.0-0.tar.bz2", condaTestArchive(t))
	res, err := http.Get(ts.URL + "/r/conda/noarch/repodata.json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`"name": "demo"`)) {
		t.Fatalf("repodata %d %s", res.StatusCode, body)
	}

	uploadRepoFile(t, admin, ts.URL, "npms", "demo-1.0.0.tgz", []byte("tarball"))
	res, err = http.Get(ts.URL + "/r/npms/demo")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("demo-1.0.0.tgz")) || !bytes.Contains(body, []byte(`"shasum"`)) {
		t.Fatalf("npm %d %s", res.StatusCode, body)
	}

	uploadRepoFile(t, admin, ts.URL, "crates", "demo-1.0.0.crate", []byte("crate"))
	res, err = http.Get(ts.URL + "/r/crates/config.json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("/dl")) {
		t.Fatalf("cargo config %d %s", res.StatusCode, body)
	}
	res, err = http.Get(ts.URL + "/r/crates/de/mo/demo")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`"vers":"1.0.0"`)) {
		t.Fatalf("cargo index %d %s", res.StatusCode, body)
	}

	uploadRepoFile(t, admin, ts.URL, "nugets", "Demo.Lib.1.2.3.nupkg", nugetTestPackage(t))
	res, err = http.Get(ts.URL + "/r/nugets/v3-flatcontainer/demo.lib/index.json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("1.2.3")) {
		t.Fatalf("nuget %d %s", res.StatusCode, body)
	}

	res, err = admin.PostForm(ts.URL+"/admin/repos", url.Values{
		"csrf": {csrf}, "name": {"secret"}, "type": {"raw"}, "public": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	uploadRepoFile(t, admin, ts.URL, "secret", "a.bin", []byte("secret"))
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/r/secret/a.bin", nil)
	req.SetBasicAuth("admin", "password123")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "secret" {
		t.Fatalf("basic %d %s", res.StatusCode, body)
	}
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/r/secret/a.bin", nil)
	req.SetBasicAuth("admin", "mauvais")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("basic refusé %d", res.StatusCode)
	}
}

func uploadRepoFile(t *testing.T, client *http.Client, base, repo, path string, content []byte) {
	t.Helper()
	csrf := pageCSRF(t, client, base+"/repos/"+repo)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", csrf)
	_ = mw.WriteField("path", path)
	fw, err := mw.CreateFormFile("file", path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(content)
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, base+"/repos/"+repo+"/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("upload %s %d", path, res.StatusCode)
	}
}

func TestS3API(t *testing.T) {
	ts, _, _ := testServerWith(t, func(cfg *config.Config) {
		cfg.S3.AccessKey = "AKIA"
		cfg.S3.SecretKey = "secret"
		cfg.S3.User = "admin"
	})
	res := s3Call(t, http.MethodPut, ts.URL+"/s3/photos", nil)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("création %d", res.StatusCode)
	}
	res = s3Call(t, http.MethodPut, ts.URL+"/s3/photos/a.txt", []byte("bonjour"))
	res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("ETag") == "" {
		t.Fatalf("put %d etag %q", res.StatusCode, res.Header.Get("ETag"))
	}

	res = s3Call(t, http.MethodGet, ts.URL+"/s3/photos/a.txt", nil)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "bonjour" {
		t.Fatalf("get %d %q", res.StatusCode, body)
	}

	res = s3Call(t, http.MethodGet, ts.URL+"/s3/photos?list-type=2", nil)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("<Key>a.txt</Key>")) {
		t.Fatalf("liste %d %s", res.StatusCode, body)
	}

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/s3/photos/a.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = req.URL.Host
	s3.Presign(req, "AKIA", "secret", "us-east-1", time.Now(), time.Minute)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "bonjour" {
		t.Fatalf("pré-signé %d %q", res.StatusCode, body)
	}

	res, err = http.Get(ts.URL + "/s3/photos/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("anonyme %d", res.StatusCode)
	}

	req, err = http.NewRequest(http.MethodGet, ts.URL+"/s3", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = req.URL.Host
	s3.Sign(req, nil, "AKIA", "secret", "us-east-1", time.Now())
	req.Header.Set("Authorization", req.Header.Get("Authorization")+"00")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || !bytes.Contains(body, []byte("SignatureDoesNotMatch")) {
		t.Fatalf("mauvaise signature %d %s", res.StatusCode, body)
	}

	res = s3Call(t, http.MethodGet, ts.URL+"/s3", nil)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("<Name>photos</Name>")) {
		t.Fatalf("compartiments %d %s", res.StatusCode, body)
	}

	res = s3Call(t, http.MethodDelete, ts.URL+"/s3/photos/a.txt", nil)
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete %d", res.StatusCode)
	}

	res = s3Call(t, http.MethodPost, ts.URL+"/s3/photos/gros.bin?uploads", nil)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("initiate %d %s", res.StatusCode, body)
	}
	uploadID := xmlTag(string(body), "UploadId")
	if uploadID == "" {
		t.Fatalf("upload id absent: %s", body)
	}
	res = s3Call(t, http.MethodPut, ts.URL+"/s3/photos/gros.bin?partNumber=1&uploadId="+uploadID, []byte("hello "))
	etag1 := strings.Trim(res.Header.Get("ETag"), `"`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || etag1 == "" {
		t.Fatalf("part 1 %d", res.StatusCode)
	}
	res = s3Call(t, http.MethodPut, ts.URL+"/s3/photos/gros.bin?partNumber=2&uploadId="+uploadID, []byte("world"))
	etag2 := strings.Trim(res.Header.Get("ETag"), `"`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || etag2 == "" {
		t.Fatalf("part 2 %d", res.StatusCode)
	}
	complete := []byte(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"` + etag1 + `"</ETag></Part><Part><PartNumber>2</PartNumber><ETag>"` + etag2 + `"</ETag></Part></CompleteMultipartUpload>`)
	res = s3Call(t, http.MethodPost, ts.URL+"/s3/photos/gros.bin?uploadId="+uploadID, complete)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("CompleteMultipartUploadResult")) {
		t.Fatalf("complete %d %s", res.StatusCode, body)
	}
	res = s3Call(t, http.MethodGet, ts.URL+"/s3/photos/gros.bin", nil)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "hello world" {
		t.Fatalf("objet assemblé %d %q", res.StatusCode, body)
	}
}

func TestS3RangeAndVirtualHost(t *testing.T) {
	ts, _, _ := testServerWith(t, func(cfg *config.Config) {
		cfg.S3.AccessKey = "AKIA"
		cfg.S3.SecretKey = "secret"
		cfg.S3.User = "admin"
		cfg.S3.VirtualHost = "s3.lan"
	})
	res := s3Call(t, http.MethodPut, ts.URL+"/s3/photos", nil)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("création %d", res.StatusCode)
	}
	res = s3Call(t, http.MethodPut, ts.URL+"/s3/photos/note.txt", []byte("abcdef"))
	etag := strings.Trim(res.Header.Get("ETag"), `"`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || len(etag) != 32 {
		t.Fatalf("put %d etag %q", res.StatusCode, etag)
	}

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/s3/photos/note.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = req.URL.Host
	req.Header.Set("Range", "bytes=1-3")
	s3.Sign(req, nil, "AKIA", "secret", "us-east-1", time.Now())
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusPartialContent || string(body) != "bcd" {
		t.Fatalf("range %d %q", res.StatusCode, body)
	}

	req, err = http.NewRequest(http.MethodGet, ts.URL+"/note.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "photos.s3.lan"
	req.Header.Set("Range", "bytes=0-1")
	s3.Sign(req, nil, "AKIA", "secret", "us-east-1", time.Now())
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusPartialContent || string(body) != "ab" {
		t.Fatalf("virtual %d %q", res.StatusCode, body)
	}
}

func xmlTag(body, tag string) string {
	start := "<" + tag + ">"
	end := "</" + tag + ">"
	i := strings.Index(body, start)
	j := strings.Index(body, end)
	if i < 0 || j < 0 || j < i {
		return ""
	}
	return body[i+len(start) : j]
}

func s3Call(t *testing.T, method, rawURL string, body []byte) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = req.URL.Host
	s3.Sign(req, body, "AKIA", "secret", "us-east-1", time.Now())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestTrashRestoreAndPurge(t *testing.T) {
	ts, st := testServer(t)
	admin := newClient(t)
	login(t, ts, admin, "admin", "password123")

	csrf := pageCSRF(t, admin, ts.URL+"/admin")
	res, err := admin.PostForm(ts.URL+"/admin/repos", url.Values{
		"csrf": {csrf}, "name": {"libs"}, "type": {"raw"}, "public": {"1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	req, err := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/repos/libs/artifacts/a.bin", strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("admin", "password123")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("put %d", res.StatusCode)
	}

	csrf = pageCSRF(t, admin, ts.URL+"/repos/libs")
	res, err = admin.PostForm(ts.URL+"/repos/libs/delete", url.Values{"csrf": {csrf}, "path": {"a.bin"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete %d", res.StatusCode)
	}
	res, err = admin.Get(ts.URL + "/r/libs/a.bin")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("téléchargement après corbeille %d", res.StatusCode)
	}
	rp, err := st.GetRepositoryByName(t.Context(), "libs")
	if err != nil {
		t.Fatal(err)
	}
	art, err := st.GetArtifact(t.Context(), rp.ID, "", "a.bin")
	if err != nil || !art.Deleted() {
		t.Fatalf("marque de suppression: %+v %v", art, err)
	}

	csrf = pageCSRF(t, admin, ts.URL+"/repos/libs")
	res, err = admin.PostForm(ts.URL+"/repos/libs/restore", url.Values{"csrf": {csrf}, "path": {"a.bin"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	res, err = admin.Get(ts.URL + "/r/libs/a.bin")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "abc" {
		t.Fatalf("restauration %d %q", res.StatusCode, body)
	}

	csrf = pageCSRF(t, admin, ts.URL+"/repos/libs")
	res, err = admin.PostForm(ts.URL+"/repos/libs/delete", url.Values{"csrf": {csrf}, "path": {"a.bin"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	csrf = pageCSRF(t, admin, ts.URL+"/admin")
	res, err = admin.PostForm(ts.URL+"/admin/maintenance", url.Values{"csrf": {csrf}, "action": {"purge"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	waitAdminText(t, admin, ts.URL+"/admin", "purge :")
	if _, err := st.GetArtifact(t.Context(), rp.ID, "", "a.bin"); err == nil {
		t.Fatal("la purge doit retirer les métadonnées")
	}
}

func waitAdminText(t *testing.T, client *http.Client, page, needle string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		res, err := client.Get(page)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		last = string(body)
		if res.StatusCode == http.StatusOK && strings.Contains(last, needle) {
			return last
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("texte %q absent de %s", needle, page)
	return last
}

func TestAdminJobsExportImport(t *testing.T) {
	ts, st, _ := testServerWith(t, nil)
	admin := newClient(t)
	login(t, ts, admin, "admin", "password123")

	csrf := pageCSRF(t, admin, ts.URL+"/admin")
	res, err := admin.PostForm(ts.URL+"/admin/repos", url.Values{
		"csrf": {csrf}, "name": {"vault"}, "type": {"raw"}, "description": {"avant"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("création dépôt %d", res.StatusCode)
	}

	csrf = pageCSRF(t, admin, ts.URL+"/admin")
	res, err = admin.PostForm(ts.URL+"/admin/scan", url.Values{"csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("rescan %d", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); !strings.Contains(loc, "lanc") {
		t.Fatalf("le rescan doit rendre la main tout de suite: %s", loc)
	}
	waitAdminText(t, admin, ts.URL+"/admin", "rescan terminé")

	csrf = pageCSRF(t, admin, ts.URL+"/admin")
	res, err = admin.PostForm(ts.URL+"/admin/maintenance", url.Values{"csrf": {csrf}, "action": {"antivirus"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("antivirus %d", res.StatusCode)
	}
	waitAdminText(t, admin, ts.URL+"/admin", "antivirus désactivé")

	csrf = pageCSRF(t, admin, ts.URL+"/admin")
	res, err = admin.PostForm(ts.URL+"/admin/export", url.Values{"csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("export %d", res.StatusCode)
	}
	page := waitAdminText(t, admin, ts.URL+"/admin", "export prêt")
	m := regexp.MustCompile(`/admin/exports/([0-9]+)`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("lien de téléchargement absent")
	}
	res, err = admin.Get(ts.URL + "/admin/exports/" + m[1])
	if err != nil {
		t.Fatal(err)
	}
	exported, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("téléchargement %d", res.StatusCode)
	}
	if strings.Contains(string(exported), "test-secret-test-secret") || strings.Contains(string(exported), "password123") {
		t.Fatal("l'export ne doit pas contenir les secrets en clair")
	}
	var bundle struct {
		Version  int `json:"version"`
		Metadata struct {
			Repositories []struct {
				Name        string `json:"Name"`
				Description string `json:"Description"`
			} `json:"repositories"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(exported, &bundle); err != nil || bundle.Version != 1 {
		t.Fatalf("export illisible: %v", err)
	}

	rp, err := st.GetRepositoryByName(t.Context(), "vault")
	if err != nil {
		t.Fatal(err)
	}
	rp.Description = "après"
	if err := st.UpdateRepository(t.Context(), rp); err != nil {
		t.Fatal(err)
	}

	csrf = pageCSRF(t, admin, ts.URL+"/admin")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", csrf)
	fw, err := mw.CreateFormFile("file", "export.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(exported); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/import", &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err = admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("import %d", res.StatusCode)
	}
	waitAdminText(t, admin, ts.URL+"/admin", "métadonnées restaurées")
	rp, err = st.GetRepositoryByName(t.Context(), "vault")
	if err != nil || rp.Description != "avant" {
		t.Fatalf("description restaurée: %+v %v", rp, err)
	}
}

func condaTestArchive(t *testing.T) []byte {
	t.Helper()
	return []byte{
		66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 103, 223, 165, 50, 0, 0, 142, 219, 136, 204, 128, 80, 5, 237, 144, 32, 10, 255, 119, 223, 106, 0, 1, 8, 8, 32, 0, 146, 17, 52, 77, 52, 158, 154, 76, 0, 0, 70, 12, 77, 2, 81, 6, 168, 122, 33, 166, 128, 245, 27, 80, 0, 26, 28, 101, 249, 84, 16, 47, 128, 128, 131, 251, 89, 128, 178, 81, 100, 4, 20, 21, 78, 186, 10, 87, 190, 163, 187, 237, 25, 111, 118, 215, 156, 244, 149, 220, 233, 252, 203, 177, 145, 38, 213, 91, 116, 68, 40, 244, 36, 208, 221, 50, 20, 104, 176, 142, 196, 237, 102, 161, 113, 177, 104, 11, 86, 5, 4, 110, 39, 75, 5, 230, 148, 253, 42, 16, 221, 218, 34, 214, 131, 236, 255, 57, 37, 57, 132, 171, 153, 178, 41, 255, 208, 64, 151, 140, 81, 138, 174, 254, 163, 227, 134, 160, 83, 142, 155, 60, 53, 228, 33, 0, 61, 23, 114, 69, 56, 80, 144, 103, 223, 165, 50,
	}
}

func nugetTestPackage(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("Demo.Lib.nuspec")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`<package><metadata><id>Demo.Lib</id><version>1.2.3</version></metadata></package>`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestNuGetRegistration(t *testing.T) {
	ts, _ := testServer(t)
	admin := newClient(t)
	login(t, ts, admin, "admin", "password123")
	csrf := pageCSRF(t, admin, ts.URL+"/admin")
	res, err := admin.PostForm(ts.URL+"/admin/repos", url.Values{
		"csrf": {csrf}, "name": {"nuget"}, "type": {"nuget"}, "public": {"1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/repos/nuget/artifacts/Demo.Lib.1.2.3.nupkg", bytes.NewReader(nugetTestPackage(t)))
	req.SetBasicAuth("admin", "password123")
	res, err = admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("nupkg %d", res.StatusCode)
	}

	res, err = http.Get(ts.URL + "/r/nuget/index.json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "RegistrationsBaseUrl/3.6.0") {
		t.Fatalf("index %d %s", res.StatusCode, body)
	}
	res, err = http.Get(ts.URL + "/r/nuget/v3/registration/demo.lib/index.json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"version":"1.2.3"`) {
		t.Fatalf("registration %d %s", res.StatusCode, body)
	}
}

func TestPipPublishAndPasswordChange(t *testing.T) {
	ts, _ := testServer(t)
	admin := newClient(t)
	login(t, ts, admin, "admin", "password123")

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/admin/repos", strings.NewReader("csrf="+url.QueryEscape(pageCSRF(t, admin, ts.URL+"/admin"))+"&name=pypi&type=pip"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField(":action", "file_upload")
	fw, err := mw.CreateFormFile("content", "demo-1.0.0-py3-none-any.whl")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("roue-twine"))
	_ = mw.Close()
	pub, _ := http.NewRequest(http.MethodPost, ts.URL+"/r/pypi/", &buf)
	pub.Header.Set("Content-Type", mw.FormDataContentType())
	pub.SetBasicAuth("admin", "password123")
	res, err = http.DefaultClient.Do(pub)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("twine %d", res.StatusCode)
	}
	idx, _ := http.NewRequest(http.MethodGet, ts.URL+"/r/pypi/simple/demo/", nil)
	idx.SetBasicAuth("admin", "password123")
	res, err = http.DefaultClient.Do(idx)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "demo-1.0.0-py3-none-any.whl") {
		t.Fatalf("index après twine %d %s", res.StatusCode, body)
	}

	csrf := pageCSRF(t, admin, ts.URL+"/account")
	form := url.Values{"csrf": {csrf}, "current": {"password123"}, "password": {"password456"}, "confirm": {"password456"}}
	res, err = admin.PostForm(ts.URL+"/account/password", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("changement de mot de passe %d", res.StatusCode)
	}
	fresh := newClient(t)
	login(t, ts, fresh, "admin", "password456")
}
