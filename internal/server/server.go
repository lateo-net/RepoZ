package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/repoz/repoz/internal/config"
)

// Server est le serveur HTTP principal de RepoZ.
type Server struct {
	cfg    *config.Config
	logger *slog.Logger
	mux    *http.ServeMux
}

// New crée un nouveau serveur.
func New(cfg *config.Config, logger *slog.Logger) *Server {
	s := &Server{
		cfg:    cfg,
		logger: logger,
		mux:    http.NewServeMux(),
	}
	s.routes()
	return s
}

// routes enregistre les handlers.
func (s *Server) routes() {
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /", s.handleIndex)

	// TODO: routes dépôts, admin, API, etc.
}

// Start démarre le serveur et attend l'annulation du contexte.
func (s *Server) Start(ctx context.Context) error {
	srv := &http.Server{
		Addr:         s.cfg.Listen,
		Handler:      s.mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Info("serveur HTTP en écoute", "addr", s.cfg.Listen)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		s.logger.Info("arrêt demandé, fermeture du serveur...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!DOCTYPE html>
<html>
<head><title>RepoZ</title></head>
<body>
<h1>RepoZ</h1>
<p>Magasin de binaires autogéré pour réseaux air-gap.</p>
<p><a href="/health">Health</a></p>
</body>
</html>`))
}
