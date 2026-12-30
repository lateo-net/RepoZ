package store

import (
	"context"
	"database/sql"
)

// UpsertPeer enregistre le dernier contact avec un pair.
func (s *SQLStore) UpsertPeer(ctx context.Context, p *PeerStatus) error {
	var seen any
	if !p.LastSeen.IsZero() {
		if s.dialect == dialectPostgres {
			seen = p.LastSeen.UTC()
		} else {
			seen = formatTime(p.LastSeen)
		}
	}
	_, err := s.exec(ctx, `
		INSERT INTO peers (name, url, last_seen, last_error, artifact_count)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			url = excluded.url,
			last_seen = excluded.last_seen,
			last_error = excluded.last_error,
			artifact_count = excluded.artifact_count`,
		p.Name, p.URL, seen, p.LastError, p.ArtifactCount)
	return err
}

// ListPeers retourne l'état connu des pairs.
func (s *SQLStore) ListPeers(ctx context.Context) ([]PeerStatus, error) {
	rows, err := s.query(ctx, `SELECT name, url, last_seen, last_error, artifact_count FROM peers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PeerStatus
	for rows.Next() {
		var p PeerStatus
		if s.dialect == dialectPostgres {
			var seen sql.NullTime
			if err := rows.Scan(&p.Name, &p.URL, &seen, &p.LastError, &p.ArtifactCount); err != nil {
				return nil, err
			}
			if seen.Valid {
				p.LastSeen = seen.Time
			}
		} else {
			var seen sql.NullString
			if err := rows.Scan(&p.Name, &p.URL, &seen, &p.LastError, &p.ArtifactCount); err != nil {
				return nil, err
			}
			if seen.Valid {
				p.LastSeen = parseTime(seen.String)
			}
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpsertReplication enregistre l'état d'une copie depuis un pair.
func (s *SQLStore) UpsertReplication(ctx context.Context, st *ReplicationStatus) error {
	if st.UpdatedAt.IsZero() {
		st.UpdatedAt = nowUTC()
	}
	updated := any(formatTime(st.UpdatedAt))
	if s.dialect == dialectPostgres {
		updated = st.UpdatedAt.UTC()
	}
	_, err := s.exec(ctx, `
		INSERT INTO replication_status (peer_name, repo, path, sha256, status, detail, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(peer_name, repo, path) DO UPDATE SET
			sha256 = excluded.sha256,
			status = excluded.status,
			detail = excluded.detail,
			updated_at = excluded.updated_at`,
		st.PeerName, st.Repo, st.Path, st.SHA256, st.Status, st.Detail, updated)
	return err
}

// ListReplication retourne les derniers états de réplication.
func (s *SQLStore) ListReplication(ctx context.Context, limit int) ([]ReplicationStatus, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.query(ctx, `
		SELECT peer_name, repo, path, sha256, status, detail, updated_at
		FROM replication_status ORDER BY updated_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReplicationStatus
	for rows.Next() {
		var st ReplicationStatus
		if s.dialect == dialectPostgres {
			if err := rows.Scan(&st.PeerName, &st.Repo, &st.Path, &st.SHA256, &st.Status, &st.Detail, &st.UpdatedAt); err != nil {
				return nil, err
			}
		} else {
			var at string
			if err := rows.Scan(&st.PeerName, &st.Repo, &st.Path, &st.SHA256, &st.Status, &st.Detail, &at); err != nil {
				return nil, err
			}
			st.UpdatedAt = parseTime(at)
		}
		out = append(out, st)
	}
	return out, rows.Err()
}
