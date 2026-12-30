package server

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/repoz/repoz/internal/auth"
	"github.com/repoz/repoz/internal/authz"
	"github.com/repoz/repoz/internal/config"
	"github.com/repoz/repoz/internal/maintain"
	"github.com/repoz/repoz/internal/peer"
	"github.com/repoz/repoz/internal/repo"
	"github.com/repoz/repoz/internal/scan"
	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
	"github.com/repoz/repoz/internal/web"
)

// Server est le serveur HTTP principal de RepoZ.
type Server struct {
	cfg      *config.Config
	logger   *slog.Logger
	store    store.Store
	files    *storage.FS
	repos    *repo.Registry
	authz    *authz.Checker
	sessions *auth.SessionSigner
	av       *scan.Scanner
	peers    *peer.Client
	catalog  struct {
		mu    sync.Mutex
		at    time.Time
		items []peer.Remote
	}
	tmpl *template.Template
	mux  *http.ServeMux

	configPath string
	jobMu      sync.Mutex
	jobCtx     context.Context

	multipartMu sync.Mutex

	loginMu sync.Mutex
	logins  map[string]loginAttempt
}

type loginAttempt struct {
	fails int
	until time.Time
}

// New assemble le serveur, les templates et les routes.
func New(cfg *config.Config, logger *slog.Logger, st store.Store, files *storage.FS, sessions *auth.SessionSigner) (*Server, error) {
	tmpl, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	avTimeout, err := cfg.AntivirusTimeout()
	if err != nil {
		return nil, err
	}
	peers, err := peer.NewClient(cfg.Internal.CAFile, cfg.Internal.SharedSecret)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:      cfg,
		logger:   logger,
		store:    st,
		files:    files,
		repos:    repo.NewRegistry(files, st),
		authz:    authz.New(st),
		sessions: sessions,
		av:       scan.New(cfg.Antivirus.Enabled, cfg.Antivirus.Required, cfg.Antivirus.ClamdSocket, avTimeout, cfg.Antivirus.MaxSize),
		peers:    peers,
		tmpl:     tmpl,
		mux:      http.NewServeMux(),
		logins:   map[string]loginAttempt{},
	}
	s.routes()
	return s, nil
}

// routes enregistre les handlers HTTP.
func (s *Server) routes() {
	static, err := fs.Sub(web.FS, "static")
	if err != nil {
		panic(err)
	}
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	s.mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, static, "favicon.ico")
	})

	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /internal/health", s.handleHealth)
	s.mux.HandleFunc("GET /internal/status", s.handleInternalStatus)
	s.mux.HandleFunc("GET /internal/catalog", s.handleInternalCatalog)
	s.mux.HandleFunc("GET /internal/repos/{name}/artifacts/{path...}", s.handleInternalGet)
	s.mux.HandleFunc("PUT /internal/repos/{name}/artifacts/{path...}", s.handleInternalPut)
	s.mux.HandleFunc("DELETE /internal/repos/{name}/artifacts/{path...}", s.handleInternalDelete)
	s.mux.HandleFunc("POST /internal/notify", s.handleInternalNotify)
	s.mux.HandleFunc("GET /internal/vulns", s.handleInternalVulnCatalog)
	s.mux.HandleFunc("GET /internal/vulns/{name}", s.handleInternalVulnList)
	s.mux.HandleFunc("GET /internal/audit", s.handleInternalAudit)

	s.mux.HandleFunc("GET /login", s.handleLoginGet)
	s.mux.HandleFunc("POST /login", s.handleLoginPost)
	s.mux.HandleFunc("POST /logout", s.handleLogout)

	s.mux.HandleFunc("GET /{$}", s.handleDashboard)
	s.mux.HandleFunc("GET /catalog", s.handleCatalog)
	s.mux.HandleFunc("GET /api/v1/catalog", s.handleAPICatalog)
	s.mux.HandleFunc("GET /repos", s.handleRepoList)
	s.mux.HandleFunc("GET /repos/{name}", s.handleRepo)
	s.mux.HandleFunc("POST /repos/{name}/upload", s.handleUpload)
	s.mux.HandleFunc("POST /repos/{name}/index", s.handleRegenIndex)
	s.mux.HandleFunc("POST /repos/{name}/scan", s.handleRepoScan)
	s.mux.HandleFunc("POST /repos/{name}/delete", s.handleDeleteArtifact)
	s.mux.HandleFunc("POST /repos/{name}/restore", s.handleRestoreArtifact)
	s.mux.HandleFunc("POST /repos/{name}/acl", s.handleACLAdd)
	s.mux.HandleFunc("POST /repos/{name}/acl/delete", s.handleACLDelete)
	s.mux.HandleFunc("GET /r/{name}/{path...}", s.handleDownload)
	s.mux.HandleFunc("POST /r/{name}", s.handlePublish)
	s.mux.HandleFunc("POST /r/{name}/{$}", s.handlePublish)
	s.mux.HandleFunc("PUT /r/{name}", s.handlePublish)
	s.mux.HandleFunc("PUT /r/{name}/{$}", s.handlePublish)
	s.mux.HandleFunc("POST /r/{name}/{path...}", s.handlePublish)
	s.mux.HandleFunc("PUT /r/{name}/{path...}", s.handlePublish)

	s.mux.HandleFunc("GET /account", s.handleAccount)
	s.mux.HandleFunc("POST /account/password", s.handlePasswordChange)
	s.mux.HandleFunc("POST /account/tokens", s.handleTokenCreate)
	s.mux.HandleFunc("POST /account/tokens/delete", s.handleTokenDelete)

	s.mux.HandleFunc("GET /admin", s.handleAdmin)
	s.mux.HandleFunc("POST /admin/repos", s.handleAdminCreateRepo)
	s.mux.HandleFunc("POST /admin/repos/update", s.handleAdminUpdateRepo)
	s.mux.HandleFunc("POST /admin/repos/delete", s.handleAdminDeleteRepo)
	s.mux.HandleFunc("POST /admin/users", s.handleAdminCreateUser)
	s.mux.HandleFunc("POST /admin/users/delete", s.handleAdminDeleteUser)
	s.mux.HandleFunc("POST /admin/scan", s.handleAdminScan)
	s.mux.HandleFunc("POST /admin/maintenance", s.handleAdminMaintenance)
	s.mux.HandleFunc("POST /admin/export", s.handleAdminExport)
	s.mux.HandleFunc("GET /admin/exports/{id}", s.handleAdminExportDownload)
	s.mux.HandleFunc("POST /admin/import", s.handleAdminImport)
	s.mux.HandleFunc("POST /admin/vulns/import", s.handleVulnImport)
	s.mux.HandleFunc("POST /admin/vulns/delete", s.handleVulnDelete)
	s.mux.HandleFunc("POST /admin/trivy/cache", s.handleTrivyCache)

	s.mux.HandleFunc("GET /api/v1/me", s.handleAPIMe)
	s.mux.HandleFunc("GET /api/v1/repos", s.handleAPIListRepos)
	s.mux.HandleFunc("POST /api/v1/repos", s.handleAPICreateRepo)
	s.mux.HandleFunc("GET /api/v1/repos/{name}", s.handleAPIGetRepo)
	s.mux.HandleFunc("DELETE /api/v1/repos/{name}", s.handleAPIDeleteRepo)
	s.mux.HandleFunc("GET /api/v1/repos/{name}/artifacts", s.handleAPIListArtifacts)
	s.mux.HandleFunc("PUT /api/v1/repos/{name}/artifacts/{path...}", s.handleAPIPutArtifact)
	s.mux.HandleFunc("GET /api/v1/repos/{name}/artifacts/{path...}", s.handleDownload)
	s.mux.HandleFunc("DELETE /api/v1/repos/{name}/artifacts/{path...}", s.handleAPIDeleteArtifact)

	s.mux.HandleFunc("GET /s3", s.handleS3)
	s.mux.HandleFunc("GET /s3/", s.handleS3)
	s.mux.HandleFunc("HEAD /s3/{bucket}", s.handleS3)
	s.mux.HandleFunc("GET /s3/{bucket}", s.handleS3)
	s.mux.HandleFunc("PUT /s3/{bucket}", s.handleS3)
	s.mux.HandleFunc("DELETE /s3/{bucket}", s.handleS3)
	s.mux.HandleFunc("HEAD /s3/{bucket}/{key...}", s.handleS3)
	s.mux.HandleFunc("GET /s3/{bucket}/{key...}", s.handleS3)
	s.mux.HandleFunc("PUT /s3/{bucket}/{key...}", s.handleS3)
	s.mux.HandleFunc("POST /s3/{bucket}/{key...}", s.handleS3)
	s.mux.HandleFunc("DELETE /s3/{bucket}/{key...}", s.handleS3)
}

// Handler retourne le mux enveloppé par l'authentification et le journal.
func (s *Server) Handler() http.Handler {
	return s.logRequests(s.authenticate(s.mux))
}

// s3VirtualBucket retourne le compartiment d'une requête bucket.<virtual_host>.
func (s *Server) s3VirtualBucket(r *http.Request) string {
	host := s.cfg.S3.VirtualHost
	if host == "" {
		return ""
	}
	reqHost := r.Host
	if h, _, ok := strings.Cut(reqHost, ":"); ok {
		reqHost = h
	}
	suffix := "." + host
	if !strings.HasSuffix(strings.ToLower(reqHost), strings.ToLower(suffix)) {
		return ""
	}
	bucket := reqHost[:len(reqHost)-len(suffix)]
	if bucket == "" || strings.Contains(bucket, ".") {
		return ""
	}
	return bucket
}

// rewriteS3Request transforme bucket.<virtual_host>/clé en /s3/bucket/clé.
func (s *Server) rewriteS3Request(r *http.Request) *http.Request {
	bucket := s.s3VirtualBucket(r)
	if bucket == "" {
		return r
	}
	clone := r.Clone(r.Context())
	key := strings.TrimPrefix(r.URL.Path, "/")
	if key == "" {
		clone.URL.Path = "/s3/" + bucket
	} else {
		clone.URL.Path = "/s3/" + bucket + "/" + key
	}
	clone.URL.RawPath = ""
	return clone
}

// Start démarre le serveur et le scan périodique, puis attend l'annulation du contexte.
func (s *Server) Start(ctx context.Context) error {
	if err := s.store.FailInterruptedJobs(ctx); err != nil {
		return err
	}
	s.jobMu.Lock()
	s.jobCtx = ctx
	s.jobMu.Unlock()

	interval, err := s.cfg.ScanInterval()
	if err != nil {
		return err
	}
	if interval > 0 {
		go s.scanLoop(ctx, interval)
	}
	if s.cfg.Replication.Enabled {
		if every, err := s.cfg.ReplicationInterval(); err == nil && every > 0 {
			go s.replicateLoop(ctx, every)
		}
	}
	if every, err := s.cfg.MaintenanceInterval(); err == nil && every > 0 {
		go s.maintainLoop(ctx, every)
	}
	go s.pendingLoop(ctx)
	if len(s.cfg.Peers) > 0 {
		go s.vulnSyncLoop(ctx)
	}

	srv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if s.cfg.TLS.CertFile != "" && s.cfg.TLS.KeyFile != "" {
		srv.ReadTimeout = 0
		srv.WriteTimeout = 0
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Info("serveur HTTP en écoute", "addr", s.cfg.Listen)
		var err error
		if s.cfg.TLS.CertFile != "" && s.cfg.TLS.KeyFile != "" {
			err = srv.ListenAndServeTLS(s.cfg.TLS.CertFile, s.cfg.TLS.KeyFile)
		} else {
			err = srv.ListenAndServe()
		}
		errCh <- err
	}()

	select {
	case <-ctx.Done():
		s.logger.Info("arrêt demandé, fermeture du serveur")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

func (s *Server) scanLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if active, err := s.store.ActiveJob(ctx); err == nil && active != nil {
				continue
			}
			report, err := scan.ScanFilesystem(ctx, s.store, s.files, s.av, "system")
			if err != nil {
				s.logger.Error("scan filesystem", "error", err)
				continue
			}
			s.forwardScanned(ctx, report.Found)
			s.retryPendingTransfers(ctx)
			s.logger.Info("scan filesystem", "added", report.Added, "updated", report.Updated, "removed", report.Removed)
		}
	}
}

// maintainLoop lance une vérification d'intégrité quand aucune autre tâche n'est active.
func (s *Server) maintainLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.startScheduledIntegrity()
		}
	}
}

func (s *Server) startScheduledIntegrity() {
	_, err := s.startJob("maintain.integrity", "system", "", func(ctx context.Context, job *store.Job, progress scan.Progress) (string, string, error) {
		report, err := maintain.IntegrityProgress(ctx, s.store, s.files, maintain.Progress(progress))
		if err != nil {
			return "", "", err
		}
		msg := fmt.Sprintf("intégrité : %d métadonnées, %d fichiers absents, %d fichiers non indexés", report.Checked, report.Missing, report.Extra)
		_ = s.store.AppendAudit(context.Background(), "system", "maintain.integrity", msg)
		return msg, strings.Join(report.Details, "\n"), nil
	})
	if err != nil && !errors.Is(err, errJobBusy) {
		s.logger.Error("maintenance planifiée", "error", err)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	status := "ok"
	code := http.StatusOK
	if err := s.store.Ping(ctx); err != nil {
		status = "degraded"
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]string{"status": status})
}
