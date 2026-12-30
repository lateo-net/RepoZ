package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/repoz/repoz/internal/auth"
	"github.com/repoz/repoz/internal/config"
	"github.com/repoz/repoz/internal/server"
	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

func main() {
	cfgPath := os.Getenv("REPOZ_CONFIG")
	if cfgPath == "" {
		cfgPath = "/etc/repoz/config.json"
	}

	cfg, err := config.Load(cfgPath)
	configLoaded := err == nil
	if err != nil {
		if os.Getenv("REPOZ_CONFIG") != "" || !os.IsNotExist(err) {
			slog.Error("configuration illisible", "error", err, "path", cfgPath)
			os.Exit(1)
		}
		slog.Warn("fichier de configuration absent, utilisation des valeurs par défaut", "path", cfgPath)
		cfg = config.Default()
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: parseLevel(cfg.LogLevel),
	}))
	slog.SetDefault(logger)

	if err := os.MkdirAll(cfg.DataDir, 0750); err != nil {
		logger.Error("création du répertoire de données", "error", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(cfg.DataPath(), 0750); err != nil {
		logger.Error("création du répertoire des artefacts", "error", err)
		os.Exit(1)
	}

	secret, err := auth.EnsureSecret(filepath.Join(cfg.DataDir, "session.key"), cfg.SessionSecret)
	if err != nil {
		logger.Error("secret de session", "error", err)
		os.Exit(1)
	}
	ttl, err := cfg.SessionDuration()
	if err != nil {
		logger.Error("durée de session", "error", err)
		os.Exit(1)
	}
	signer, err := auth.NewSessionSigner(secret, ttl)
	if err != nil {
		logger.Error("signeur de session", "error", err)
		os.Exit(1)
	}

	st, err := store.Open(cfg.DB.Driver, cfg.DB.DSN)
	if err != nil {
		logger.Error("ouverture de la base", "error", err, "driver", cfg.DB.Driver)
		os.Exit(1)
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	created, password, err := auth.EnsureBootstrapAdmin(ctx, st, cfg.Bootstrap.Username, cfg.Bootstrap.Password)
	if err != nil {
		logger.Error("compte bootstrap", "error", err)
		os.Exit(1)
	}
	if created && cfg.Bootstrap.Password == "" {
		pwPath := filepath.Join(cfg.DataDir, "bootstrap-password")
		if err := os.WriteFile(pwPath, []byte(password+"\n"), 0600); err != nil {
			logger.Error("écriture du mot de passe initial", "error", err)
			os.Exit(1)
		}
		logger.Warn("compte administrateur initial créé — changez ce mot de passe", "username", cfg.Bootstrap.Username, "password_file", pwPath)
	} else if created {
		logger.Info("compte administrateur initial créé", "username", cfg.Bootstrap.Username)
	}

	files, err := storage.New(cfg.DataPath())
	if err != nil {
		logger.Error("stockage", "error", err)
		os.Exit(1)
	}

	srv, err := server.New(cfg, logger, st, files, signer)
	if err != nil {
		logger.Error("initialisation du serveur", "error", err)
		os.Exit(1)
	}
	if configLoaded {
		srv.SetConfigPath(cfgPath)
	}

	logger.Info("démarrage de RepoZ", "listen", cfg.Listen, "data_dir", cfg.DataDir, "db", cfg.DB.Driver)
	if err := srv.Start(ctx); err != nil {
		logger.Error("erreur serveur", "error", err)
		os.Exit(1)
	}
	logger.Info("RepoZ arrêté proprement")
}

func parseLevel(s string) slog.Level {
	var level slog.Level
	if err := level.UnmarshalText([]byte(s)); err != nil {
		return slog.LevelInfo
	}
	return level
}
