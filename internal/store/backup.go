package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Backup est l'export des métadonnées. Les fichiers restent sur le disque.
type Backup struct {
	Version      int                `json:"version"`
	ExportedAt   time.Time          `json:"exported_at"`
	Users        []BackupUser       `json:"users"`
	Groups       []Group            `json:"groups"`
	UserGroups   []BackupUserGroup  `json:"user_groups"`
	Repositories []Repository       `json:"repositories"`
	Permissions  []BackupPermission `json:"permissions"`
	Artifacts    []BackupArtifact   `json:"artifacts"`
	Tokens       []BackupToken      `json:"tokens"`
	VulnLists    []BackupVulnList   `json:"vuln_lists"`
	Scans        []BackupScan       `json:"scans"`
}

// BackupUser reprend un compte, y compris l'empreinte du mot de passe.
type BackupUser struct {
	Username     string    `json:"username"`
	DisplayName  string    `json:"display_name"`
	IsAdmin      bool      `json:"is_admin"`
	Source       string    `json:"source"`
	PasswordHash string    `json:"password_hash"`
	CreatedAt    time.Time `json:"created_at"`
}

// BackupUserGroup relie un compte à ses groupes.
type BackupUserGroup struct {
	Username string   `json:"username"`
	Groups   []string `json:"groups"`
}

// BackupPermission est une ACL désignée par le nom du dépôt.
type BackupPermission struct {
	Repository    string `json:"repository"`
	PrincipalType string `json:"principal_type"`
	PrincipalName string `json:"principal_name"`
	Role          string `json:"role"`
}

// BackupArtifact est une métadonnée d'artefact, sans le contenu du fichier.
type BackupArtifact struct {
	Repository string     `json:"repository"`
	Path       string     `json:"path"`
	Filename   string     `json:"filename"`
	Size       int64      `json:"size"`
	SHA256     string     `json:"sha256"`
	Uploader   string     `json:"uploader"`
	UploadedAt time.Time  `json:"uploaded_at"`
	Metadata   string     `json:"metadata"`
	DeletedAt  *time.Time `json:"deleted_at,omitempty"`
}

// BackupToken reprend le hash d'un jeton, jamais le secret.
type BackupToken struct {
	Username   string     `json:"username"`
	Name       string     `json:"name"`
	TokenHash  string     `json:"token_hash"`
	Repository string     `json:"repository,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// BackupVulnList est une liste importée avec ses enregistrements.
type BackupVulnList struct {
	Name       string    `json:"name"`
	Format     string    `json:"format"`
	ImportedAt time.Time `json:"imported_at"`
	Records    []Vuln    `json:"records"`
}

// BackupScan est un résultat d'analyse rattaché à un dépôt.
type BackupScan struct {
	Repository string    `json:"repository"`
	Scanner    string    `json:"scanner"`
	Status     string    `json:"status"`
	Summary    string    `json:"summary"`
	Detail     string    `json:"detail"`
	ScannedAt  time.Time `json:"scanned_at"`
	Path       string    `json:"path,omitempty"`
}

// ExportBackup lit les métadonnées nécessaires à une restauration.
func (s *SQLStore) ExportBackup(ctx context.Context) (*Backup, error) {
	out := &Backup{Version: 1, ExportedAt: nowUTC()}
	users, err := s.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		out.Users = append(out.Users, BackupUser{
			Username: u.Username, DisplayName: u.DisplayName, IsAdmin: u.IsAdmin,
			Source: u.Source, PasswordHash: u.PasswordHash, CreatedAt: u.CreatedAt,
		})
		groups, err := s.UserGroupNames(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		out.UserGroups = append(out.UserGroups, BackupUserGroup{Username: u.Username, Groups: groups})
	}
	groups, err := s.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	out.Groups = groups
	repos, err := s.ListRepositories(ctx)
	if err != nil {
		return nil, err
	}
	out.Repositories = repos
	for _, rp := range repos {
		perms, err := s.ListPermissions(ctx, rp.ID)
		if err != nil {
			return nil, err
		}
		for _, p := range perms {
			out.Permissions = append(out.Permissions, BackupPermission{
				Repository: rp.Name, PrincipalType: p.PrincipalType, PrincipalName: p.PrincipalName, Role: p.Role,
			})
		}
		arts, err := s.ListArtifactsIncludingDeleted(ctx, rp.ID)
		if err != nil {
			return nil, err
		}
		for _, a := range arts {
			item := BackupArtifact{
				Repository: rp.Name, Path: a.Path, Filename: a.Filename, Size: a.Size, SHA256: a.SHA256,
				Uploader: a.Uploader, UploadedAt: a.UploadedAt, Metadata: a.Metadata,
			}
			if a.Deleted() {
				t := a.DeletedAt
				item.DeletedAt = &t
			}
			out.Artifacts = append(out.Artifacts, item)
		}
		scans, err := s.ListScans(ctx, rp.ID, 100000)
		if err != nil {
			return nil, err
		}
		for _, sc := range scans {
			out.Scans = append(out.Scans, BackupScan{
				Repository: rp.Name, Scanner: sc.Scanner, Status: sc.Status,
				Summary: sc.Summary, Detail: sc.Detail, ScannedAt: sc.ScannedAt,
			})
		}
		artScans, err := s.LatestArtifactScans(ctx, rp.ID)
		if err != nil {
			return nil, err
		}
		for _, sc := range artScans {
			item := BackupScan{
				Repository: rp.Name, Scanner: sc.Scanner, Status: sc.Status,
				Summary: sc.Summary, Detail: sc.Detail, ScannedAt: sc.ScannedAt,
			}
			if sc.ArtifactID != nil {
				if art, err := s.scanArtifact(s.queryRow(ctx, `SELECT `+artifactCols+` FROM artifacts WHERE id = ?`, *sc.ArtifactID)); err == nil {
					item.Path = art.RelPath()
				}
			}
			out.Scans = append(out.Scans, item)
		}
	}
	tokens, err := s.listAllTokens(ctx)
	if err != nil {
		return nil, err
	}
	out.Tokens = tokens
	lists, err := s.ListVulnLists(ctx)
	if err != nil {
		return nil, err
	}
	for _, list := range lists {
		recs, err := s.vulnsOfList(ctx, list.ID)
		if err != nil {
			return nil, err
		}
		out.VulnLists = append(out.VulnLists, BackupVulnList{
			Name: list.Name, Format: list.Format, ImportedAt: list.ImportedAt, Records: recs,
		})
	}
	return out, nil
}

func (s *SQLStore) listAllTokens(ctx context.Context) ([]BackupToken, error) {
	rows, err := s.query(ctx, `
		SELECT u.username, t.name, t.token_hash, r.name, t.expires_at, t.created_at
		FROM tokens t
		JOIN users u ON u.id = t.user_id
		LEFT JOIN repositories r ON r.id = t.repository_id
		ORDER BY t.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupToken
	for rows.Next() {
		var tok BackupToken
		var repo sql.NullString
		var exp sql.NullString
		var expT sql.NullTime
		var created string
		var createdT time.Time
		if s.dialect == dialectPostgres {
			if err := rows.Scan(&tok.Username, &tok.Name, &tok.TokenHash, &repo, &expT, &createdT); err != nil {
				return nil, err
			}
			tok.CreatedAt = createdT
			if expT.Valid {
				t := expT.Time
				tok.ExpiresAt = &t
			}
		} else {
			if err := rows.Scan(&tok.Username, &tok.Name, &tok.TokenHash, &repo, &exp, &created); err != nil {
				return nil, err
			}
			tok.CreatedAt = parseTime(created)
			if exp.Valid && exp.String != "" {
				t := parseTime(exp.String)
				tok.ExpiresAt = &t
			}
		}
		if repo.Valid {
			tok.Repository = repo.String
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

func (s *SQLStore) vulnsOfList(ctx context.Context, listID int64) ([]Vuln, error) {
	rows, err := s.query(ctx, `
		SELECT vuln_id, ecosystem, package, introduced, fixed, exact_version, severity, summary
		FROM vulns WHERE list_id = ?`, listID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Vuln
	for rows.Next() {
		var v Vuln
		if err := rows.Scan(&v.VulnID, &v.Ecosystem, &v.Package, &v.Introduced, &v.Fixed, &v.ExactVersion, &v.Severity, &v.Summary); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ImportBackup remplace les métadonnées par celles de l'export.
// Les identifiants des comptes dont le nom est conservé restent stables.
func (s *SQLStore) ImportBackup(ctx context.Context, backup *Backup) error {
	if backup == nil || backup.Version != 1 {
		return fmt.Errorf("export incompatible")
	}
	hasAdmin := false
	for _, u := range backup.Users {
		if u.IsAdmin {
			hasAdmin = true
			break
		}
	}
	if !hasAdmin {
		return fmt.Errorf("l'export ne contient aucun administrateur")
	}

	keepUsers := map[string]struct{}{}
	for _, u := range backup.Users {
		keepUsers[u.Username] = struct{}{}
		existing, err := s.GetUserByUsername(ctx, u.Username)
		if err == sql.ErrNoRows {
			nu := &User{
				Username: u.Username, DisplayName: u.DisplayName, IsAdmin: u.IsAdmin,
				Source: u.Source, PasswordHash: u.PasswordHash, CreatedAt: u.CreatedAt,
			}
			if err := s.CreateUser(ctx, nu); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		existing.DisplayName = u.DisplayName
		existing.IsAdmin = u.IsAdmin
		existing.Source = u.Source
		existing.PasswordHash = u.PasswordHash
		if err := s.UpdateUser(ctx, existing); err != nil {
			return err
		}
	}
	users, err := s.ListUsers(ctx)
	if err != nil {
		return err
	}
	for _, u := range users {
		if _, ok := keepUsers[u.Username]; !ok {
			if err := s.DeleteUser(ctx, u.ID); err != nil {
				return err
			}
		}
	}

	for _, g := range backup.Groups {
		if err := s.ensureGroup(ctx, g.Name, g.Source); err != nil {
			return err
		}
	}
	for _, ug := range backup.UserGroups {
		u, err := s.GetUserByUsername(ctx, ug.Username)
		if err != nil {
			return err
		}
		source := "local"
		if u.Source != "" {
			source = u.Source
		}
		if err := s.SetUserGroups(ctx, u.ID, ug.Groups, source); err != nil {
			return err
		}
	}

	keepRepos := map[string]struct{}{}
	for _, rp := range backup.Repositories {
		keepRepos[rp.Name] = struct{}{}
		existing, err := s.GetRepositoryByName(ctx, rp.Name)
		if err == sql.ErrNoRows {
			cp := rp
			cp.ID = 0
			if err := s.CreateRepository(ctx, &cp); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		rp.ID = existing.ID
		if err := s.UpdateRepository(ctx, &rp); err != nil {
			return err
		}
	}
	repos, err := s.ListRepositories(ctx)
	if err != nil {
		return err
	}
	for _, rp := range repos {
		if _, ok := keepRepos[rp.Name]; !ok {
			if err := s.DeleteRepository(ctx, rp.ID); err != nil {
				return err
			}
		}
	}

	for _, rp := range backup.Repositories {
		live, err := s.GetRepositoryByName(ctx, rp.Name)
		if err != nil {
			return err
		}
		perms, err := s.ListPermissions(ctx, live.ID)
		if err != nil {
			return err
		}
		for _, p := range perms {
			if err := s.DeletePermission(ctx, p.ID); err != nil {
				return err
			}
		}
	}
	for _, p := range backup.Permissions {
		rp, err := s.GetRepositoryByName(ctx, p.Repository)
		if err != nil {
			return err
		}
		if err := s.UpsertPermission(ctx, &Permission{
			RepositoryID: rp.ID, PrincipalType: p.PrincipalType, PrincipalName: p.PrincipalName, Role: p.Role,
		}); err != nil {
			return err
		}
	}

	byRepo := map[string][]BackupArtifact{}
	for _, a := range backup.Artifacts {
		byRepo[a.Repository] = append(byRepo[a.Repository], a)
	}
	for name := range keepRepos {
		rp, err := s.GetRepositoryByName(ctx, name)
		if err != nil {
			return err
		}
		keep := map[string]struct{}{}
		for _, a := range byRepo[name] {
			art := &Artifact{
				RepositoryID: rp.ID, Path: a.Path, Filename: a.Filename, Size: a.Size, SHA256: a.SHA256,
				Uploader: a.Uploader, UploadedAt: a.UploadedAt, Metadata: a.Metadata,
			}
			if err := s.UpsertArtifact(ctx, art); err != nil {
				return err
			}
			if a.DeletedAt != nil && !a.DeletedAt.IsZero() {
				if err := s.MarkArtifactDeleted(ctx, rp.ID, a.Path, a.Filename); err != nil {
					return err
				}
			}
			rel := a.Filename
			if a.Path != "" {
				rel = a.Path + "/" + a.Filename
			}
			keep[rel] = struct{}{}
		}
		live, err := s.ListAllArtifacts(ctx, rp.ID)
		if err != nil {
			return err
		}
		for _, art := range live {
			if _, ok := keep[art.RelPath()]; !ok {
				if err := s.DeleteArtifact(ctx, rp.ID, art.Path, art.Filename); err != nil {
					return err
				}
			}
		}
	}

	if _, err := s.exec(ctx, `DELETE FROM tokens`); err != nil {
		return err
	}
	for _, tok := range backup.Tokens {
		u, err := s.GetUserByUsername(ctx, tok.Username)
		if err != nil {
			return err
		}
		row := &Token{UserID: u.ID, Name: tok.Name, TokenHash: tok.TokenHash, ExpiresAt: tok.ExpiresAt, CreatedAt: tok.CreatedAt}
		if tok.Repository != "" {
			rp, err := s.GetRepositoryByName(ctx, tok.Repository)
			if err != nil {
				return err
			}
			row.RepositoryID = &rp.ID
		}
		if err := s.CreateToken(ctx, row); err != nil {
			return err
		}
	}

	existingLists, err := s.ListVulnLists(ctx)
	if err != nil {
		return err
	}
	keepLists := map[string]struct{}{}
	for _, list := range backup.VulnLists {
		keepLists[list.Name] = struct{}{}
		if err := s.ReplaceVulnList(ctx, list.Name, list.Format, list.Records); err != nil {
			return err
		}
	}
	for _, list := range existingLists {
		if _, ok := keepLists[list.Name]; !ok {
			if err := s.DeleteVulnList(ctx, list.Name); err != nil {
				return err
			}
		}
	}

	for _, sc := range backup.Scans {
		rp, err := s.GetRepositoryByName(ctx, sc.Repository)
		if err != nil {
			continue
		}
		row := &ScanResult{
			RepositoryID: rp.ID, Scanner: sc.Scanner, Status: sc.Status,
			Summary: sc.Summary, Detail: sc.Detail, ScannedAt: sc.ScannedAt,
		}
		if sc.Path != "" {
			dir, filename, splitErr := splitBackupPath(sc.Path)
			if splitErr == nil {
				if art, err := s.GetArtifact(ctx, rp.ID, dir, filename); err == nil {
					row.ArtifactID = &art.ID
				}
			}
		}
		if err := s.SaveScan(ctx, row); err != nil {
			return err
		}
	}
	return nil
}

func splitBackupPath(rel string) (string, string, error) {
	rel = strings.Trim(rel, "/")
	if rel == "" || strings.Contains(rel, "..") {
		return "", "", fmt.Errorf("chemin invalide")
	}
	if i := strings.LastIndex(rel, "/"); i >= 0 {
		return rel[:i], rel[i+1:], nil
	}
	return "", rel, nil
}

func (s *SQLStore) ensureGroup(ctx context.Context, name, source string) error {
	if source == "" {
		source = "local"
	}
	_, err := s.exec(ctx, `INSERT INTO groups (name, source) VALUES (?, ?) ON CONFLICT(name) DO NOTHING`, name, source)
	return err
}
