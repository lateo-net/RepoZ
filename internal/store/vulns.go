package store

import (
	"context"
	"database/sql"
)

// ReplaceVulnList remplace entièrement une liste nommée.
func (s *SQLStore) ReplaceVulnList(ctx context.Context, name, format string, records []Vuln) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM vuln_lists WHERE name = ?`), name); err != nil {
		return err
	}

	var listID int64
	now := nowUTC()
	if s.dialect == dialectPostgres {
		err = tx.QueryRowContext(ctx, `
			INSERT INTO vuln_lists (name, format, imported_at, records)
			VALUES ($1, $2, $3, $4) RETURNING id`,
			name, format, now, len(records)).Scan(&listID)
	} else {
		res, errIns := tx.ExecContext(ctx, `
			INSERT INTO vuln_lists (name, format, imported_at, records)
			VALUES (?, ?, ?, ?)`,
			name, format, formatTime(now), len(records))
		if errIns != nil {
			return errIns
		}
		listID, err = res.LastInsertId()
	}
	if err != nil {
		return err
	}

	stmt := `INSERT INTO vulns (list_id, vuln_id, ecosystem, package, introduced, fixed, exact_version, severity, summary)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	if s.dialect == dialectPostgres {
		stmt = `INSERT INTO vulns (list_id, vuln_id, ecosystem, package, introduced, fixed, exact_version, severity, summary)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`
	}
	for _, v := range records {
		if _, err := tx.ExecContext(ctx, stmt, listID, v.VulnID, v.Ecosystem, v.Package, v.Introduced, v.Fixed, v.ExactVersion, v.Severity, v.Summary); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListVulnLists retourne les listes importées.
func (s *SQLStore) ListVulnLists(ctx context.Context) ([]VulnList, error) {
	rows, err := s.query(ctx, `SELECT id, name, format, imported_at, records FROM vuln_lists ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VulnList
	for rows.Next() {
		var v VulnList
		if s.dialect == dialectPostgres {
			if err := rows.Scan(&v.ID, &v.Name, &v.Format, &v.ImportedAt, &v.Records); err != nil {
				return nil, err
			}
		} else {
			var at string
			if err := rows.Scan(&v.ID, &v.Name, &v.Format, &at, &v.Records); err != nil {
				return nil, err
			}
			v.ImportedAt = parseTime(at)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// DeleteVulnList supprime une liste et ses enregistrements.
func (s *SQLStore) DeleteVulnList(ctx context.Context, name string) error {
	_, err := s.exec(ctx, `DELETE FROM vuln_lists WHERE name = ?`, name)
	return err
}

// FindVulns retourne les vulnérabilités d'un paquet dans un écosystème.
func (s *SQLStore) FindVulns(ctx context.Context, ecosystem, pkg string) ([]Vuln, error) {
	rows, err := s.query(ctx, `
		SELECT id, list_id, vuln_id, ecosystem, package, introduced, fixed, exact_version, severity, summary
		FROM vulns WHERE ecosystem = ? AND package = ?`, ecosystem, pkg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Vuln
	for rows.Next() {
		var v Vuln
		if err := rows.Scan(&v.ID, &v.ListID, &v.VulnID, &v.Ecosystem, &v.Package, &v.Introduced, &v.Fixed, &v.ExactVersion, &v.Severity, &v.Summary); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// SaveScan remplace le précédent résultat du même scanner pour cet artefact ou ce dépôt.
func (s *SQLStore) SaveScan(ctx context.Context, sc *ScanResult) error {
	if sc.ScannedAt.IsZero() {
		sc.ScannedAt = nowUTC()
	}
	var art any
	if sc.ArtifactID != nil {
		art = *sc.ArtifactID
	}
	if art == nil {
		if _, err := s.exec(ctx, `DELETE FROM scan_results WHERE repository_id = ? AND scanner = ? AND artifact_id IS NULL`, sc.RepositoryID, sc.Scanner); err != nil {
			return err
		}
	} else {
		if _, err := s.exec(ctx, `DELETE FROM scan_results WHERE repository_id = ? AND scanner = ? AND artifact_id = ?`, sc.RepositoryID, sc.Scanner, art); err != nil {
			return err
		}
	}
	if s.dialect == dialectPostgres {
		return s.queryRow(ctx, `
			INSERT INTO scan_results (repository_id, artifact_id, scanner, status, summary, detail, scanned_at)
			VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
			sc.RepositoryID, art, sc.Scanner, sc.Status, sc.Summary, sc.Detail, sc.ScannedAt).Scan(&sc.ID)
	}
	res, err := s.exec(ctx, `
		INSERT INTO scan_results (repository_id, artifact_id, scanner, status, summary, detail, scanned_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sc.RepositoryID, art, sc.Scanner, sc.Status, sc.Summary, sc.Detail, formatTime(sc.ScannedAt))
	if err != nil {
		return err
	}
	sc.ID, err = res.LastInsertId()
	return err
}

// ListScans retourne les derniers résultats d'analyse d'un dépôt.
func (s *SQLStore) ListScans(ctx context.Context, repositoryID int64, limit int) ([]ScanResult, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.query(ctx, `
		SELECT id, repository_id, artifact_id, scanner, status, summary, detail, scanned_at
		FROM scan_results WHERE repository_id = ? AND artifact_id IS NULL ORDER BY id DESC LIMIT ?`, repositoryID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanResult
	for rows.Next() {
		var sc ScanResult
		var art sql.NullInt64
		if s.dialect == dialectPostgres {
			if err := rows.Scan(&sc.ID, &sc.RepositoryID, &art, &sc.Scanner, &sc.Status, &sc.Summary, &sc.Detail, &sc.ScannedAt); err != nil {
				return nil, err
			}
		} else {
			var at string
			if err := rows.Scan(&sc.ID, &sc.RepositoryID, &art, &sc.Scanner, &sc.Status, &sc.Summary, &sc.Detail, &at); err != nil {
				return nil, err
			}
			sc.ScannedAt = parseTime(at)
		}
		if art.Valid {
			id := art.Int64
			sc.ArtifactID = &id
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// LatestArtifactScans retourne le dernier résultat d'analyse de chaque artefact.
func (s *SQLStore) LatestArtifactScans(ctx context.Context, repositoryID int64) (map[int64]ScanResult, error) {
	rows, err := s.query(ctx, `
		SELECT id, repository_id, artifact_id, scanner, status, summary, detail, scanned_at
		FROM scan_results WHERE repository_id = ? AND artifact_id IS NOT NULL ORDER BY id`, repositoryID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]ScanResult{}
	for rows.Next() {
		var sc ScanResult
		var art sql.NullInt64
		if s.dialect == dialectPostgres {
			if err := rows.Scan(&sc.ID, &sc.RepositoryID, &art, &sc.Scanner, &sc.Status, &sc.Summary, &sc.Detail, &sc.ScannedAt); err != nil {
				return nil, err
			}
		} else {
			var at string
			if err := rows.Scan(&sc.ID, &sc.RepositoryID, &art, &sc.Scanner, &sc.Status, &sc.Summary, &sc.Detail, &at); err != nil {
				return nil, err
			}
			sc.ScannedAt = parseTime(at)
		}
		if !art.Valid {
			continue
		}
		id := art.Int64
		sc.ArtifactID = &id
		if prev, ok := out[id]; ok && prev.Scanner != sc.Scanner {
			if sc.Status == "findings" || prev.Status == "findings" {
				sc.Status = "findings"
			}
			sc.Summary = prev.Summary + " — " + sc.Summary
			if prev.Detail != "" && sc.Detail != "" {
				sc.Detail = prev.Detail + "\n" + sc.Detail
			} else if prev.Detail != "" {
				sc.Detail = prev.Detail
			}
			sc.Scanner = prev.Scanner + "+" + sc.Scanner
		}
		out[id] = sc
	}
	return out, rows.Err()
}
