package store

import (
	"context"
	"fmt"
)

// migrations SQLite. PostgreSQL utilise le même schéma logique avec des types adaptés.
var sqliteMigrations = []string{
	`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT NOT NULL UNIQUE,
		display_name TEXT NOT NULL DEFAULT '',
		is_admin INTEGER NOT NULL DEFAULT 0,
		source TEXT NOT NULL,
		password_hash TEXT,
		created_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS groups (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		source TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS user_groups (
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
		PRIMARY KEY (user_id, group_id)
	)`,
	`CREATE TABLE IF NOT EXISTS repositories (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		type TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		is_public INTEGER NOT NULL DEFAULT 0,
		antivirus_enabled INTEGER NOT NULL DEFAULT 1,
		created_by TEXT NOT NULL,
		created_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS permissions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		repository_id INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
		principal_type TEXT NOT NULL,
		principal_name TEXT NOT NULL,
		role TEXT NOT NULL,
		UNIQUE(repository_id, principal_type, principal_name)
	)`,
	`CREATE TABLE IF NOT EXISTS artifacts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		repository_id INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
		path TEXT NOT NULL DEFAULT '',
		filename TEXT NOT NULL,
		size INTEGER NOT NULL,
		sha256 TEXT NOT NULL,
		uploader TEXT NOT NULL,
		uploaded_at TEXT NOT NULL,
		metadata TEXT NOT NULL DEFAULT '{}',
		UNIQUE(repository_id, path, filename)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_artifacts_repo ON artifacts(repository_id, path, filename)`,
	`CREATE TABLE IF NOT EXISTS tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		repository_id INTEGER REFERENCES repositories(id) ON DELETE CASCADE,
		expires_at TEXT,
		created_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS audit_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		at TEXT NOT NULL,
		actor TEXT NOT NULL,
		action TEXT NOT NULL,
		detail TEXT NOT NULL DEFAULT ''
	)`,
}

var postgresMigrations = []string{
	`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TIMESTAMPTZ NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS users (
		id BIGSERIAL PRIMARY KEY,
		username TEXT NOT NULL UNIQUE,
		display_name TEXT NOT NULL DEFAULT '',
		is_admin BOOLEAN NOT NULL DEFAULT FALSE,
		source TEXT NOT NULL,
		password_hash TEXT,
		created_at TIMESTAMPTZ NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS groups (
		id BIGSERIAL PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		source TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS user_groups (
		user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		group_id BIGINT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
		PRIMARY KEY (user_id, group_id)
	)`,
	`CREATE TABLE IF NOT EXISTS repositories (
		id BIGSERIAL PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		type TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		is_public BOOLEAN NOT NULL DEFAULT FALSE,
		antivirus_enabled BOOLEAN NOT NULL DEFAULT TRUE,
		created_by TEXT NOT NULL,
		created_at TIMESTAMPTZ NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS permissions (
		id BIGSERIAL PRIMARY KEY,
		repository_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
		principal_type TEXT NOT NULL,
		principal_name TEXT NOT NULL,
		role TEXT NOT NULL,
		UNIQUE(repository_id, principal_type, principal_name)
	)`,
	`CREATE TABLE IF NOT EXISTS artifacts (
		id BIGSERIAL PRIMARY KEY,
		repository_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
		path TEXT NOT NULL DEFAULT '',
		filename TEXT NOT NULL,
		size BIGINT NOT NULL,
		sha256 TEXT NOT NULL,
		uploader TEXT NOT NULL,
		uploaded_at TIMESTAMPTZ NOT NULL,
		metadata TEXT NOT NULL DEFAULT '{}',
		UNIQUE(repository_id, path, filename)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_artifacts_repo ON artifacts(repository_id, path, filename)`,
	`CREATE TABLE IF NOT EXISTS tokens (
		id BIGSERIAL PRIMARY KEY,
		user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		repository_id BIGINT REFERENCES repositories(id) ON DELETE CASCADE,
		expires_at TIMESTAMPTZ,
		created_at TIMESTAMPTZ NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS audit_log (
		id BIGSERIAL PRIMARY KEY,
		at TIMESTAMPTZ NOT NULL,
		actor TEXT NOT NULL,
		action TEXT NOT NULL,
		detail TEXT NOT NULL DEFAULT ''
	)`,
}

// migrate applique les migrations versionnées encore absentes.
func (s *SQLStore) migrate(ctx context.Context) error {
	boot := sqliteMigrations[0]
	steps := []struct {
		version int
		stmts   []string
	}{
		{1, sqliteMigrations[1:]},
		{2, sqliteVulnMigrations},
		{3, sqliteJobMigrations},
		{4, sqliteTrashMigrations},
		{5, sqlitePeerMigrations},
		{6, sqliteVulnDeletionMigrations},
	}
	if s.dialect == dialectPostgres {
		boot = postgresMigrations[0]
		steps = []struct {
			version int
			stmts   []string
		}{
			{1, postgresMigrations[1:]},
			{2, postgresVulnMigrations},
			{3, postgresJobMigrations},
			{4, postgresTrashMigrations},
			{5, postgresPeerMigrations},
			{6, postgresVulnDeletionMigrations},
		}
	}

	if _, err := s.db.ExecContext(ctx, boot); err != nil {
		return fmt.Errorf("création schema_migrations: %w", err)
	}

	var current int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return err
	}

	for _, step := range steps {
		if current >= step.version {
			continue
		}
		if err := s.applyMigration(ctx, step.version, step.stmts); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLStore) applyMigration(ctx context.Context, version int, stmts []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migration %d: %w\nSQL: %s", version, err, stmt)
		}
	}
	insert := `INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)`
	if s.dialect == dialectPostgres {
		insert = `INSERT INTO schema_migrations(version, applied_at) VALUES ($1, $2)`
	}
	if _, err := tx.ExecContext(ctx, insert, version, formatTime(nowUTC())); err != nil {
		return err
	}
	return tx.Commit()
}

var sqliteVulnMigrations = []string{
	`CREATE TABLE IF NOT EXISTS vuln_lists (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		format TEXT NOT NULL,
		imported_at TEXT NOT NULL,
		records INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS vulns (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		list_id INTEGER NOT NULL REFERENCES vuln_lists(id) ON DELETE CASCADE,
		vuln_id TEXT NOT NULL,
		ecosystem TEXT NOT NULL,
		package TEXT NOT NULL,
		introduced TEXT NOT NULL DEFAULT '',
		fixed TEXT NOT NULL DEFAULT '',
		exact_version TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT '',
		summary TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_vulns_pkg ON vulns(ecosystem, package)`,
	`CREATE TABLE IF NOT EXISTS scan_results (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		repository_id INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
		artifact_id INTEGER REFERENCES artifacts(id) ON DELETE CASCADE,
		scanner TEXT NOT NULL,
		status TEXT NOT NULL,
		summary TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		scanned_at TEXT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_scans_repo ON scan_results(repository_id, scanned_at)`,
}

var postgresVulnMigrations = []string{
	`CREATE TABLE IF NOT EXISTS vuln_lists (
		id BIGSERIAL PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		format TEXT NOT NULL,
		imported_at TIMESTAMPTZ NOT NULL,
		records INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS vulns (
		id BIGSERIAL PRIMARY KEY,
		list_id BIGINT NOT NULL REFERENCES vuln_lists(id) ON DELETE CASCADE,
		vuln_id TEXT NOT NULL,
		ecosystem TEXT NOT NULL,
		package TEXT NOT NULL,
		introduced TEXT NOT NULL DEFAULT '',
		fixed TEXT NOT NULL DEFAULT '',
		exact_version TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT '',
		summary TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_vulns_pkg ON vulns(ecosystem, package)`,
	`CREATE TABLE IF NOT EXISTS scan_results (
		id BIGSERIAL PRIMARY KEY,
		repository_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
		artifact_id BIGINT REFERENCES artifacts(id) ON DELETE CASCADE,
		scanner TEXT NOT NULL,
		status TEXT NOT NULL,
		summary TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		scanned_at TIMESTAMPTZ NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_scans_repo ON scan_results(repository_id, scanned_at)`,
}

var sqliteJobMigrations = []string{
	`CREATE TABLE IF NOT EXISTS jobs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		kind TEXT NOT NULL,
		status TEXT NOT NULL,
		done INTEGER NOT NULL DEFAULT 0,
		total INTEGER NOT NULL DEFAULT 0,
		message TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		actor TEXT NOT NULL,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		finished_at TEXT
	)`,
}

var postgresJobMigrations = []string{
	`CREATE TABLE IF NOT EXISTS jobs (
		id BIGSERIAL PRIMARY KEY,
		kind TEXT NOT NULL,
		status TEXT NOT NULL,
		done INTEGER NOT NULL DEFAULT 0,
		total INTEGER NOT NULL DEFAULT 0,
		message TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		actor TEXT NOT NULL,
		created_at TIMESTAMPTZ NOT NULL,
		updated_at TIMESTAMPTZ NOT NULL,
		finished_at TIMESTAMPTZ
	)`,
}

var sqliteTrashMigrations = []string{
	`ALTER TABLE artifacts ADD COLUMN deleted_at TEXT`,
}

var postgresTrashMigrations = []string{
	`ALTER TABLE artifacts ADD COLUMN deleted_at TIMESTAMPTZ`,
}

var sqlitePeerMigrations = []string{
	`CREATE TABLE IF NOT EXISTS peers (
		name TEXT PRIMARY KEY,
		url TEXT NOT NULL,
		last_seen TEXT,
		last_error TEXT NOT NULL DEFAULT '',
		artifact_count INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS replication_status (
		peer_name TEXT NOT NULL,
		repo TEXT NOT NULL,
		path TEXT NOT NULL,
		sha256 TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL,
		detail TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL,
		PRIMARY KEY (peer_name, repo, path)
	)`,
}

var sqliteVulnDeletionMigrations = []string{
	`CREATE TABLE IF NOT EXISTS vuln_list_deletions (
		name TEXT PRIMARY KEY,
		deleted_at TEXT NOT NULL
	)`,
}

var postgresVulnDeletionMigrations = []string{
	`CREATE TABLE IF NOT EXISTS vuln_list_deletions (
		name TEXT PRIMARY KEY,
		deleted_at TIMESTAMPTZ NOT NULL
	)`,
}

var postgresPeerMigrations = []string{
	`CREATE TABLE IF NOT EXISTS peers (
		name TEXT PRIMARY KEY,
		url TEXT NOT NULL,
		last_seen TIMESTAMPTZ,
		last_error TEXT NOT NULL DEFAULT '',
		artifact_count INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS replication_status (
		peer_name TEXT NOT NULL,
		repo TEXT NOT NULL,
		path TEXT NOT NULL,
		sha256 TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL,
		detail TEXT NOT NULL DEFAULT '',
		updated_at TIMESTAMPTZ NOT NULL,
		PRIMARY KEY (peer_name, repo, path)
	)`,
}
