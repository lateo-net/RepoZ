package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/repoz/repoz/internal/config"
	"github.com/repoz/repoz/internal/server"
)

func main() {
	// Configuration par défaut ou via variable d'environnement
	cfgPath := os.Getenv("REPOZ_CONFIG")
	if cfgPath == "" {
		cfgPath = "/etc/repoz/config.json"
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		// En développement, on continue avec une config par défaut
		slog.Warn("impossible de charger la configuration, utilisation des valeurs par défaut", "error", err, "path", cfgPath)
		cfg = config.Default()
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	srv := server.New(cfg, logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	slog.Info("démarrage de RepoZ", "listen", cfg.Listen, "data_dir", cfg.DataDir)

	if err := srv.Start(ctx); err != nil {
		slog.Error("erreur serveur", "error", err)
		os.Exit(1)
	}

	slog.Info("RepoZ arrêté proprement")
}
