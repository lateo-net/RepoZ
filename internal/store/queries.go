package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

func nowUTC() time.Time { return time.Now().UTC() }

func scanBool(driver string, dest *bool) any {
	if driver == "postgres" {
		return dest
	}
	return &boolInt{dest}
}

// boolInt scanne un INTEGER SQLite vers un bool.
type boolInt struct{ b *bool }

func (v *boolInt) Scan(src any) error {
	switch x := src.(type) {
	case int64:
		*v.b = x != 0
	case int:
		*v.b = x != 0
	case bool:
		*v.b = x
	case []byte:
		*v.b = string(x) == "1" || strings.EqualFold(string(x), "true")
	case nil:
		*v.b = false
	default:
		return fmt.Errorf("boolInt: type %T", src)
	}
	return nil
}

func (s *SQLStore) boolArg(b bool) any {
	if s.dialect == dialectPostgres {
		return b
	}
	return boolToInt(b)
}

// --- Users ---

// CreateUser insère un utilisateur et renseigne son ID.
func (s *SQLStore) CreateUser(ctx context.Context, u *User) error {
	if u.CreatedAt.IsZero() {
		u.CreatedAt = nowUTC()
	}
	if s.dialect == dialectPostgres {
		err := s.queryRow(ctx, `
			INSERT INTO users (username, display_name, is_admin, source, password_hash, created_at)
			VALUES (?, ?, ?, ?, ?, ?) RETURNING id`,
			u.Username, u.DisplayName, u.IsAdmin, u.Source, nullIfEmpty(u.PasswordHash), u.CreatedAt,
		).Scan(&u.ID)
		return err
	}
	res, err := s.exec(ctx, `
		INSERT INTO users (username, display_name, is_admin, source, password_hash, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		u.Username, u.DisplayName, s.boolArg(u.IsAdmin), u.Source, nullIfEmpty(u.PasswordHash), formatTime(u.CreatedAt),
	)
	if err != nil {
		return err
	}
	u.ID, err = res.LastInsertId()
	return err
}

func (s *SQLStore) scanUser(scanner interface{ Scan(dest ...any) error }) (*User, error) {
	var u User
	var created string
	var hash sql.NullString
	var createdT time.Time
	if s.dialect == dialectPostgres {
		err := scanner.Scan(&u.ID, &u.Username, &u.DisplayName, &u.IsAdmin, &u.Source, &hash, &createdT)
		if err != nil {
			return nil, err
		}
		u.CreatedAt = createdT
	} else {
		err := scanner.Scan(&u.ID, &u.Username, &u.DisplayName, scanBool(s.driver, &u.IsAdmin), &u.Source, &hash, &created)
		if err != nil {
			return nil, err
		}
		u.CreatedAt = parseTime(created)
	}
	if hash.Valid {
		u.PasswordHash = hash.String
	}
	return &u, nil
}

const userCols = `id, username, display_name, is_admin, source, password_hash, created_at`

// GetUserByID retourne un utilisateur par identifiant.
func (s *SQLStore) GetUserByID(ctx context.Context, id int64) (*User, error) {
	return s.scanUser(s.queryRow(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

// GetUserByUsername retourne un utilisateur par nom de connexion.
func (s *SQLStore) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	return s.scanUser(s.queryRow(ctx, `SELECT `+userCols+` FROM users WHERE username = ?`, username))
}

// ListUsers retourne tous les comptes, triés par nom.
func (s *SQLStore) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.query(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := s.scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// UpdateUser met à jour le profil, le rôle admin et éventuellement le hash.
func (s *SQLStore) UpdateUser(ctx context.Context, u *User) error {
	_, err := s.exec(ctx, `
		UPDATE users SET display_name = ?, is_admin = ?, source = ?, password_hash = ? WHERE id = ?`,
		u.DisplayName, s.boolArg(u.IsAdmin), u.Source, nullIfEmpty(u.PasswordHash), u.ID)
	return err
}

// DeleteUser supprime un compte et ses liaisons (CASCADE).
func (s *SQLStore) DeleteUser(ctx context.Context, id int64) error {
	_, err := s.exec(ctx, `DELETE FROM users WHERE id = ?`, id)
	return err
}

// CountUsers retourne le nombre de comptes.
func (s *SQLStore) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.queryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// SetUserGroups remplace l'appartenance d'un utilisateur aux groupes fournis.
func (s *SQLStore) SetUserGroups(ctx context.Context, userID int64, groupNames []string, source string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	del := s.rebind(`DELETE FROM user_groups WHERE user_id = ?`)
	if _, err := tx.ExecContext(ctx, del, userID); err != nil {
		return err
	}

	for _, name := range groupNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if err := s.ensureGroupTx(ctx, tx, name, source); err != nil {
			return err
		}
		var gid int64
		sel := s.rebind(`SELECT id FROM groups WHERE name = ?`)
		if err := tx.QueryRowContext(ctx, sel, name).Scan(&gid); err != nil {
			return err
		}
		ins := s.rebind(`INSERT INTO user_groups (user_id, group_id) VALUES (?, ?)`)
		if s.dialect == dialectPostgres {
			ins = `INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`
		} else {
			ins = `INSERT OR IGNORE INTO user_groups (user_id, group_id) VALUES (?, ?)`
		}
		if _, err := tx.ExecContext(ctx, ins, userID, gid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLStore) ensureGroupTx(ctx context.Context, tx *sql.Tx, name, source string) error {
	var q string
	if s.dialect == dialectPostgres {
		q = `INSERT INTO groups (name, source) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING`
	} else {
		q = `INSERT OR IGNORE INTO groups (name, source) VALUES (?, ?)`
	}
	_, err := tx.ExecContext(ctx, q, name, source)
	return err
}

// UserGroupNames retourne les noms de groupes d'un utilisateur.
func (s *SQLStore) UserGroupNames(ctx context.Context, userID int64) ([]string, error) {
	rows, err := s.query(ctx, `
		SELECT g.name FROM groups g
		JOIN user_groups ug ON ug.group_id = g.id
		WHERE ug.user_id = ? ORDER BY g.name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, rows.Err()
}

// ListGroups retourne tous les groupes connus.
func (s *SQLStore) ListGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.query(ctx, `SELECT id, name, source FROM groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Group
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.Name, &g.Source); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// --- Repositories ---

const repoCols = `id, name, type, description, is_public, antivirus_enabled, created_by, created_at`

func (s *SQLStore) scanRepo(scanner interface{ Scan(dest ...any) error }) (*Repository, error) {
	var r Repository
	var created string
	var createdT time.Time
	if s.dialect == dialectPostgres {
		err := scanner.Scan(&r.ID, &r.Name, &r.Type, &r.Description, &r.IsPublic, &r.AntivirusEnabled, &r.CreatedBy, &createdT)
		if err != nil {
			return nil, err
		}
		r.CreatedAt = createdT
		return &r, nil
	}
	err := scanner.Scan(&r.ID, &r.Name, &r.Type, &r.Description, scanBool(s.driver, &r.IsPublic), scanBool(s.driver, &r.AntivirusEnabled), &r.CreatedBy, &created)
	if err != nil {
		return nil, err
	}
	r.CreatedAt = parseTime(created)
	return &r, nil
}

// CreateRepository insère un dépôt.
func (s *SQLStore) CreateRepository(ctx context.Context, r *Repository) error {
	if r.CreatedAt.IsZero() {
		r.CreatedAt = nowUTC()
	}
	if s.dialect == dialectPostgres {
		return s.queryRow(ctx, `
			INSERT INTO repositories (name, type, description, is_public, antivirus_enabled, created_by, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
			r.Name, r.Type, r.Description, r.IsPublic, r.AntivirusEnabled, r.CreatedBy, r.CreatedAt,
		).Scan(&r.ID)
	}
	res, err := s.exec(ctx, `
		INSERT INTO repositories (name, type, description, is_public, antivirus_enabled, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.Type, r.Description, s.boolArg(r.IsPublic), s.boolArg(r.AntivirusEnabled), r.CreatedBy, formatTime(r.CreatedAt),
	)
	if err != nil {
		return err
	}
	r.ID, err = res.LastInsertId()
	return err
}

// GetRepositoryByID retourne un dépôt par identifiant.
func (s *SQLStore) GetRepositoryByID(ctx context.Context, id int64) (*Repository, error) {
	return s.scanRepo(s.queryRow(ctx, `SELECT `+repoCols+` FROM repositories WHERE id = ?`, id))
}

// GetRepositoryByName retourne un dépôt par nom unique.
func (s *SQLStore) GetRepositoryByName(ctx context.Context, name string) (*Repository, error) {
	return s.scanRepo(s.queryRow(ctx, `SELECT `+repoCols+` FROM repositories WHERE name = ?`, name))
}

// ListRepositories retourne tous les dépôts.
func (s *SQLStore) ListRepositories(ctx context.Context) ([]Repository, error) {
	rows, err := s.query(ctx, `SELECT `+repoCols+` FROM repositories ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Repository
	for rows.Next() {
		r, err := s.scanRepo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// UpdateRepository met à jour description, visibilité et antivirus.
func (s *SQLStore) UpdateRepository(ctx context.Context, r *Repository) error {
	_, err := s.exec(ctx, `
		UPDATE repositories SET description = ?, is_public = ?, antivirus_enabled = ?, type = ? WHERE id = ?`,
		r.Description, s.boolArg(r.IsPublic), s.boolArg(r.AntivirusEnabled), r.Type, r.ID)
	return err
}

// DeleteRepository supprime un dépôt et ses métadonnées liées.
func (s *SQLStore) DeleteRepository(ctx context.Context, id int64) error {
	_, err := s.exec(ctx, `DELETE FROM repositories WHERE id = ?`, id)
	return err
}

// --- Permissions ---

// UpsertPermission crée ou met à jour une ACL.
func (s *SQLStore) UpsertPermission(ctx context.Context, p *Permission) error {
	if s.dialect == dialectPostgres {
		return s.queryRow(ctx, `
			INSERT INTO permissions (repository_id, principal_type, principal_name, role)
			VALUES (?, ?, ?, ?)
			ON CONFLICT (repository_id, principal_type, principal_name)
			DO UPDATE SET role = EXCLUDED.role
			RETURNING id`,
			p.RepositoryID, p.PrincipalType, p.PrincipalName, p.Role,
		).Scan(&p.ID)
	}
	_, err := s.exec(ctx, `
		INSERT INTO permissions (repository_id, principal_type, principal_name, role)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(repository_id, principal_type, principal_name)
		DO UPDATE SET role = excluded.role`,
		p.RepositoryID, p.PrincipalType, p.PrincipalName, p.Role)
	if err != nil {
		return err
	}
	return s.queryRow(ctx, `
		SELECT id FROM permissions WHERE repository_id = ? AND principal_type = ? AND principal_name = ?`,
		p.RepositoryID, p.PrincipalType, p.PrincipalName).Scan(&p.ID)
}

// DeletePermission supprime une ACL par identifiant.
func (s *SQLStore) DeletePermission(ctx context.Context, id int64) error {
	_, err := s.exec(ctx, `DELETE FROM permissions WHERE id = ?`, id)
	return err
}

// ListPermissions liste les ACL d'un dépôt.
func (s *SQLStore) ListPermissions(ctx context.Context, repositoryID int64) ([]Permission, error) {
	rows, err := s.query(ctx, `
		SELECT id, repository_id, principal_type, principal_name, role
		FROM permissions WHERE repository_id = ? ORDER BY principal_type, principal_name`, repositoryID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Permission
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.ID, &p.RepositoryID, &p.PrincipalType, &p.PrincipalName, &p.Role); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func roleRank(role string) int {
	switch role {
	case "admin":
		return 3
	case "write":
		return 2
	case "read":
		return 1
	default:
		return 0
	}
}

// EffectiveRole calcule le droit le plus élevé parmi les ACL utilisateur et groupes.
func (s *SQLStore) EffectiveRole(ctx context.Context, repositoryID int64, username string, groups []string) (string, error) {
	rows, err := s.query(ctx, `
		SELECT principal_type, principal_name, role FROM permissions WHERE repository_id = ?`, repositoryID)
	if err != nil {
		return "", err
	}
	defer rows.Close()

	best := ""
	for rows.Next() {
		var ptype, pname, role string
		if err := rows.Scan(&ptype, &pname, &role); err != nil {
			return "", err
		}
		match := (ptype == "user" && strings.EqualFold(pname, username)) || (ptype == "group" && groupMatch(groups, pname))
		if match && roleRank(role) > roleRank(best) {
			best = role
		}
	}
	return best, rows.Err()
}

func groupMatch(groups []string, name string) bool {
	for _, g := range groups {
		if strings.EqualFold(g, name) {
			return true
		}
	}
	return false
}

// --- Artifacts ---

const artifactCols = `id, repository_id, path, filename, size, sha256, uploader, uploaded_at, metadata, deleted_at`

func (s *SQLStore) scanArtifact(scanner interface{ Scan(dest ...any) error }) (*Artifact, error) {
	var a Artifact
	var uploaded string
	var uploadedT time.Time
	var deleted sql.NullString
	var deletedT sql.NullTime
	if s.dialect == dialectPostgres {
		err := scanner.Scan(&a.ID, &a.RepositoryID, &a.Path, &a.Filename, &a.Size, &a.SHA256, &a.Uploader, &uploadedT, &a.Metadata, &deletedT)
		if err != nil {
			return nil, err
		}
		a.UploadedAt = uploadedT
		if deletedT.Valid {
			a.DeletedAt = deletedT.Time
		}
		return &a, nil
	}
	err := scanner.Scan(&a.ID, &a.RepositoryID, &a.Path, &a.Filename, &a.Size, &a.SHA256, &a.Uploader, &uploaded, &a.Metadata, &deleted)
	if err != nil {
		return nil, err
	}
	a.UploadedAt = parseTime(uploaded)
	if deleted.Valid && deleted.String != "" {
		a.DeletedAt = parseTime(deleted.String)
	}
	return &a, nil
}

// UpsertArtifact crée ou met à jour les métadonnées d'un fichier.
func (s *SQLStore) UpsertArtifact(ctx context.Context, a *Artifact) error {
	if a.UploadedAt.IsZero() {
		a.UploadedAt = nowUTC()
	}
	if a.Metadata == "" {
		a.Metadata = "{}"
	}
	if s.dialect == dialectPostgres {
		return s.queryRow(ctx, `
			INSERT INTO artifacts (repository_id, path, filename, size, sha256, uploader, uploaded_at, metadata)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (repository_id, path, filename) DO UPDATE SET
				size = EXCLUDED.size, sha256 = EXCLUDED.sha256, uploader = EXCLUDED.uploader,
				uploaded_at = EXCLUDED.uploaded_at, metadata = EXCLUDED.metadata, deleted_at = NULL
			RETURNING id`,
			a.RepositoryID, a.Path, a.Filename, a.Size, a.SHA256, a.Uploader, a.UploadedAt, a.Metadata,
		).Scan(&a.ID)
	}
	_, err := s.exec(ctx, `
		INSERT INTO artifacts (repository_id, path, filename, size, sha256, uploader, uploaded_at, metadata)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(repository_id, path, filename) DO UPDATE SET
			size = excluded.size, sha256 = excluded.sha256, uploader = excluded.uploader,
			uploaded_at = excluded.uploaded_at, metadata = excluded.metadata, deleted_at = NULL`,
		a.RepositoryID, a.Path, a.Filename, a.Size, a.SHA256, a.Uploader, formatTime(a.UploadedAt), a.Metadata)
	if err != nil {
		return err
	}
	return s.queryRow(ctx, `
		SELECT id FROM artifacts WHERE repository_id = ? AND path = ? AND filename = ?`,
		a.RepositoryID, a.Path, a.Filename).Scan(&a.ID)
}

// GetArtifact retourne un artefact par dépôt et chemin.
func (s *SQLStore) GetArtifact(ctx context.Context, repositoryID int64, path, filename string) (*Artifact, error) {
	return s.scanArtifact(s.queryRow(ctx, `
		SELECT `+artifactCols+` FROM artifacts WHERE repository_id = ? AND path = ? AND filename = ?`,
		repositoryID, path, filename))
}

// ListArtifacts liste les artefacts d'un dépôt avec pagination.
func (s *SQLStore) ListArtifacts(ctx context.Context, repositoryID int64, opt ArtifactListOptions) ([]Artifact, int, error) {
	if opt.Limit <= 0 {
		opt.Limit = 100
	}
	if opt.Limit > 1000 {
		opt.Limit = 1000
	}

	where := `repository_id = ? AND deleted_at IS NULL`
	args := []any{repositoryID}
	if opt.Prefix != "" {
		where += ` AND (path = ? OR path LIKE ? OR (path = '' AND filename LIKE ?))`
		args = append(args, opt.Prefix, opt.Prefix+"/%", opt.Prefix+"%")
	}

	var total int
	if err := s.queryRow(ctx, `SELECT COUNT(*) FROM artifacts WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	q := `SELECT ` + artifactCols + ` FROM artifacts WHERE ` + where + ` ORDER BY path, filename LIMIT ? OFFSET ?`
	args = append(args, opt.Limit, opt.Offset)
	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Artifact
	for rows.Next() {
		a, err := s.scanArtifact(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *a)
	}
	return out, total, rows.Err()
}

// ListAllArtifacts retourne tous les artefacts d'un dépôt (scan / maintenance).
func (s *SQLStore) ListAllArtifacts(ctx context.Context, repositoryID int64) ([]Artifact, error) {
	rows, err := s.query(ctx, `SELECT `+artifactCols+` FROM artifacts WHERE repository_id = ? AND deleted_at IS NULL`, repositoryID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Artifact
	for rows.Next() {
		a, err := s.scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// DeleteArtifact supprime définitivement les métadonnées d'un fichier.
func (s *SQLStore) DeleteArtifact(ctx context.Context, repositoryID int64, path, filename string) error {
	_, err := s.exec(ctx, `DELETE FROM artifacts WHERE repository_id = ? AND path = ? AND filename = ?`,
		repositoryID, path, filename)
	return err
}

// MarkArtifactDeleted place un artefact dans la corbeille sans effacer ses métadonnées.
func (s *SQLStore) MarkArtifactDeleted(ctx context.Context, repositoryID int64, path, filename string) error {
	now := nowUTC()
	var stamp any = now
	if s.dialect != dialectPostgres {
		stamp = formatTime(now)
	}
	_, err := s.exec(ctx, `
		UPDATE artifacts SET deleted_at = ?
		WHERE repository_id = ? AND path = ? AND filename = ? AND deleted_at IS NULL`,
		stamp, repositoryID, path, filename)
	return err
}

// RestoreArtifact sort un artefact de la corbeille.
func (s *SQLStore) RestoreArtifact(ctx context.Context, repositoryID int64, path, filename string) error {
	_, err := s.exec(ctx, `
		UPDATE artifacts SET deleted_at = NULL
		WHERE repository_id = ? AND path = ? AND filename = ? AND deleted_at IS NOT NULL`,
		repositoryID, path, filename)
	return err
}

// ListDeletedArtifacts retourne la corbeille d'un dépôt.
func (s *SQLStore) ListDeletedArtifacts(ctx context.Context, repositoryID int64) ([]Artifact, error) {
	return s.listArtifactsWhere(ctx, `repository_id = ? AND deleted_at IS NOT NULL`, repositoryID)
}

// ListAllDeletedArtifacts retourne toute la corbeille.
func (s *SQLStore) ListAllDeletedArtifacts(ctx context.Context) ([]Artifact, error) {
	return s.listArtifactsWhere(ctx, `deleted_at IS NOT NULL`)
}

// ListArtifactsIncludingDeleted sert à l'export, qui doit conserver les marques de suppression.
func (s *SQLStore) ListArtifactsIncludingDeleted(ctx context.Context, repositoryID int64) ([]Artifact, error) {
	return s.listArtifactsWhere(ctx, `repository_id = ?`, repositoryID)
}

func (s *SQLStore) listArtifactsWhere(ctx context.Context, where string, args ...any) ([]Artifact, error) {
	rows, err := s.query(ctx, `SELECT `+artifactCols+` FROM artifacts WHERE `+where+` ORDER BY path, filename`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Artifact
	for rows.Next() {
		a, err := s.scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// DeleteArtifactsNotIn marque comme supprimés les artefacts dont le fichier n'est plus sur le disque.
func (s *SQLStore) DeleteArtifactsNotIn(ctx context.Context, repositoryID int64, keep map[string]struct{}) (int, error) {
	all, err := s.ListAllArtifacts(ctx, repositoryID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range all {
		if _, ok := keep[a.RelPath()]; !ok {
			if err := s.MarkArtifactDeleted(ctx, repositoryID, a.Path, a.Filename); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// --- Tokens ---

// CreateToken enregistre un jeton hashé.
func (s *SQLStore) CreateToken(ctx context.Context, t *Token) error {
	if t.CreatedAt.IsZero() {
		t.CreatedAt = nowUTC()
	}
	var exp any
	if t.ExpiresAt != nil {
		if s.dialect == dialectPostgres {
			exp = *t.ExpiresAt
		} else {
			exp = formatTime(*t.ExpiresAt)
		}
	}
	var repo any
	if t.RepositoryID != nil {
		repo = *t.RepositoryID
	}
	if s.dialect == dialectPostgres {
		return s.queryRow(ctx, `
			INSERT INTO tokens (user_id, name, token_hash, repository_id, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?) RETURNING id`,
			t.UserID, t.Name, t.TokenHash, repo, exp, t.CreatedAt,
		).Scan(&t.ID)
	}
	res, err := s.exec(ctx, `
		INSERT INTO tokens (user_id, name, token_hash, repository_id, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		t.UserID, t.Name, t.TokenHash, repo, exp, formatTime(t.CreatedAt))
	if err != nil {
		return err
	}
	t.ID, err = res.LastInsertId()
	return err
}

func (s *SQLStore) scanToken(scanner interface{ Scan(dest ...any) error }) (*Token, error) {
	var t Token
	var repo sql.NullInt64
	var exp sql.NullString
	var expT sql.NullTime
	var created string
	var createdT time.Time
	if s.dialect == dialectPostgres {
		err := scanner.Scan(&t.ID, &t.UserID, &t.Name, &t.TokenHash, &repo, &expT, &createdT)
		if err != nil {
			return nil, err
		}
		t.CreatedAt = createdT
		if expT.Valid {
			tt := expT.Time
			t.ExpiresAt = &tt
		}
	} else {
		err := scanner.Scan(&t.ID, &t.UserID, &t.Name, &t.TokenHash, &repo, &exp, &created)
		if err != nil {
			return nil, err
		}
		t.CreatedAt = parseTime(created)
		if exp.Valid && exp.String != "" {
			tt := parseTime(exp.String)
			t.ExpiresAt = &tt
		}
	}
	if repo.Valid {
		id := repo.Int64
		t.RepositoryID = &id
	}
	return &t, nil
}

const tokenCols = `id, user_id, name, token_hash, repository_id, expires_at, created_at`

// GetTokenByHash retrouve un jeton à partir de son hash SHA-256.
func (s *SQLStore) GetTokenByHash(ctx context.Context, hash string) (*Token, error) {
	return s.scanToken(s.queryRow(ctx, `SELECT `+tokenCols+` FROM tokens WHERE token_hash = ?`, hash))
}

// ListTokensByUser liste les jetons d'un utilisateur (sans le secret).
func (s *SQLStore) ListTokensByUser(ctx context.Context, userID int64) ([]Token, error) {
	rows, err := s.query(ctx, `SELECT `+tokenCols+` FROM tokens WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		t, err := s.scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// DeleteToken révoque un jeton appartenant à l'utilisateur.
func (s *SQLStore) DeleteToken(ctx context.Context, id, userID int64) error {
	_, err := s.exec(ctx, `DELETE FROM tokens WHERE id = ? AND user_id = ?`, id, userID)
	return err
}

// --- Audit ---

// AppendAudit ajoute une entrée au journal d'audit.
func (s *SQLStore) AppendAudit(ctx context.Context, actor, action, detail string) error {
	at := nowUTC()
	if s.dialect == dialectPostgres {
		_, err := s.exec(ctx, `INSERT INTO audit_log (at, actor, action, detail) VALUES (?, ?, ?, ?)`,
			at, actor, action, detail)
		return err
	}
	_, err := s.exec(ctx, `INSERT INTO audit_log (at, actor, action, detail) VALUES (?, ?, ?, ?)`,
		formatTime(at), actor, action, detail)
	return err
}

// ListAudit retourne les dernières entrées d'audit.
func (s *SQLStore) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.query(ctx, `SELECT id, at, actor, action, detail FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	return s.scanAudit(rows)
}

// ListAuditByAction retourne les dernières entrées d'une action donnée.
func (s *SQLStore) ListAuditByAction(ctx context.Context, action string, limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.query(ctx, `SELECT id, at, actor, action, detail FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT ?`, action, limit)
	if err != nil {
		return nil, err
	}
	return s.scanAudit(rows)
}

func (s *SQLStore) scanAudit(rows *sql.Rows) ([]AuditEntry, error) {
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if s.dialect == dialectPostgres {
			if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.Detail); err != nil {
				return nil, err
			}
		} else {
			var at string
			if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.Detail); err != nil {
				return nil, err
			}
			e.At = parseTime(at)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
