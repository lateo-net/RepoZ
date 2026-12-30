package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

// Store abstrait l'accès aux métadonnées (SQLite ou PostgreSQL).
type Store interface {
	Close() error
	Ping(ctx context.Context) error

	CreateUser(ctx context.Context, u *User) error
	GetUserByID(ctx context.Context, id int64) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	ListUsers(ctx context.Context) ([]User, error)
	UpdateUser(ctx context.Context, u *User) error
	DeleteUser(ctx context.Context, id int64) error
	CountUsers(ctx context.Context) (int, error)
	SetUserGroups(ctx context.Context, userID int64, groupNames []string, source string) error
	UserGroupNames(ctx context.Context, userID int64) ([]string, error)
	ListGroups(ctx context.Context) ([]Group, error)

	CreateRepository(ctx context.Context, r *Repository) error
	GetRepositoryByID(ctx context.Context, id int64) (*Repository, error)
	GetRepositoryByName(ctx context.Context, name string) (*Repository, error)
	ListRepositories(ctx context.Context) ([]Repository, error)
	UpdateRepository(ctx context.Context, r *Repository) error
	DeleteRepository(ctx context.Context, id int64) error

	UpsertPermission(ctx context.Context, p *Permission) error
	DeletePermission(ctx context.Context, id int64) error
	ListPermissions(ctx context.Context, repositoryID int64) ([]Permission, error)
	// EffectiveRole retourne le rôle le plus élevé (admin > write > read) ou "".
	EffectiveRole(ctx context.Context, repositoryID int64, username string, groups []string) (string, error)

	UpsertArtifact(ctx context.Context, a *Artifact) error
	GetArtifact(ctx context.Context, repositoryID int64, path, filename string) (*Artifact, error)
	ListArtifacts(ctx context.Context, repositoryID int64, opt ArtifactListOptions) ([]Artifact, int, error)
	DeleteArtifact(ctx context.Context, repositoryID int64, path, filename string) error
	ListAllArtifacts(ctx context.Context, repositoryID int64) ([]Artifact, error)
	ListDeletedArtifacts(ctx context.Context, repositoryID int64) ([]Artifact, error)
	ListAllDeletedArtifacts(ctx context.Context) ([]Artifact, error)
	MarkArtifactDeleted(ctx context.Context, repositoryID int64, path, filename string) error
	RestoreArtifact(ctx context.Context, repositoryID int64, path, filename string) error
	DeleteArtifactsNotIn(ctx context.Context, repositoryID int64, keep map[string]struct{}) (int, error)
	LatestArtifactScans(ctx context.Context, repositoryID int64) (map[int64]ScanResult, error)

	CreateToken(ctx context.Context, t *Token) error
	GetTokenByHash(ctx context.Context, hash string) (*Token, error)
	ListTokensByUser(ctx context.Context, userID int64) ([]Token, error)
	DeleteToken(ctx context.Context, id, userID int64) error

	AppendAudit(ctx context.Context, actor, action, detail string) error
	ListAudit(ctx context.Context, limit int) ([]AuditEntry, error)
	ListAuditByAction(ctx context.Context, action string, limit int) ([]AuditEntry, error)

	ReplaceVulnList(ctx context.Context, name, format string, records []Vuln) error
	ReplaceVulnListAt(ctx context.Context, name, format string, records []Vuln, importedAt time.Time) error
	ListVulnLists(ctx context.Context) ([]VulnList, error)
	GetVulnList(ctx context.Context, name string) (*VulnList, error)
	VulnsOfList(ctx context.Context, name string) ([]Vuln, error)
	DeleteVulnList(ctx context.Context, name string) error
	DeleteVulnListAt(ctx context.Context, name string, deletedAt time.Time) error
	GetVulnListDeletion(ctx context.Context, name string) (time.Time, error)
	ListVulnListDeletions(ctx context.Context) ([]VulnListDeletion, error)
	FindVulns(ctx context.Context, ecosystem, pkg string) ([]Vuln, error)
	SaveScan(ctx context.Context, sc *ScanResult) error
	ListScans(ctx context.Context, repositoryID int64, limit int) ([]ScanResult, error)

	CreateJob(ctx context.Context, job *Job) error
	UpdateJob(ctx context.Context, job *Job) error
	GetJob(ctx context.Context, id int64) (*Job, error)
	ListJobs(ctx context.Context, limit int) ([]Job, error)
	ActiveJob(ctx context.Context) (*Job, error)
	FailInterruptedJobs(ctx context.Context) error

	ExportBackup(ctx context.Context) (*Backup, error)
	ImportBackup(ctx context.Context, backup *Backup) error

	UpsertPeer(ctx context.Context, p *PeerStatus) error
	ListPeers(ctx context.Context) ([]PeerStatus, error)
	UpsertReplication(ctx context.Context, st *ReplicationStatus) error
	ListReplication(ctx context.Context, limit int) ([]ReplicationStatus, error)
}

// SQLStore implémente Store via database/sql.
type SQLStore struct {
	db      *sql.DB
	driver  string
	dialect dialect
}

type dialect int

const (
	dialectSQLite dialect = iota
	dialectPostgres
)

// Open ouvre la base, applique les migrations et retourne le store.
func Open(driver, dsn string) (*SQLStore, error) {
	driver = strings.ToLower(driver)
	var (
		sqlDriver string
		d         dialect
	)
	switch driver {
	case "sqlite":
		sqlDriver = "sqlite"
		d = dialectSQLite
	case "postgres":
		sqlDriver = "pgx"
		d = dialectPostgres
	default:
		return nil, fmt.Errorf("driver de base inconnu: %s", driver)
	}

	db, err := sql.Open(sqlDriver, dsn)
	if err != nil {
		return nil, err
	}
	if driver == "sqlite" {
		db.SetMaxOpenConns(1) // SQLite : un writer à la fois
	} else {
		db.SetMaxOpenConns(25)
		db.SetMaxIdleConns(5)
		db.SetConnMaxLifetime(30 * time.Minute)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connexion base: %w", err)
	}
	if driver == "sqlite" {
		if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
			_ = db.Close()
			return nil, err
		}
	}

	s := &SQLStore{db: db, driver: driver, dialect: d}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close ferme le pool de connexions.
func (s *SQLStore) Close() error {
	return s.db.Close()
}

// Ping vérifie que la base répond.
func (s *SQLStore) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// rebind convertit les placeholders "?" vers "$n" pour PostgreSQL.
func (s *SQLStore) rebind(query string) string {
	if s.dialect != dialectPostgres {
		return query
	}
	var b strings.Builder
	n := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			fmt.Fprintf(&b, "$%d", n)
			n++
			continue
		}
		b.WriteByte(query[i])
	}
	return b.String()
}

func (s *SQLStore) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.db.ExecContext(ctx, s.rebind(query), args...)
}

func (s *SQLStore) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return s.db.QueryContext(ctx, s.rebind(query), args...)
}

func (s *SQLStore) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return s.db.QueryRowContext(ctx, s.rebind(query), args...)
}

func parseTime(v string) time.Time {
	if v == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t
		}
	}
	return time.Time{}
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
