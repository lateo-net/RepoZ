package store

import (
	"context"
	"database/sql"
	"time"
)

// CreateJob enregistre une tâche et renseigne son identifiant.
func (s *SQLStore) CreateJob(ctx context.Context, job *Job) error {
	now := nowUTC()
	if job.CreatedAt.IsZero() {
		job.CreatedAt = now
	}
	job.UpdatedAt = now
	if s.dialect == dialectPostgres {
		return s.queryRow(ctx, `
			INSERT INTO jobs (kind, status, done, total, message, detail, actor, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
			job.Kind, job.Status, job.Done, job.Total, job.Message, job.Detail, job.Actor, job.CreatedAt, job.UpdatedAt,
		).Scan(&job.ID)
	}
	res, err := s.exec(ctx, `
		INSERT INTO jobs (kind, status, done, total, message, detail, actor, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		job.Kind, job.Status, job.Done, job.Total, job.Message, job.Detail, job.Actor, formatTime(job.CreatedAt), formatTime(job.UpdatedAt))
	if err != nil {
		return err
	}
	job.ID, err = res.LastInsertId()
	return err
}

// UpdateJob enregistre l'avancement ou la fin d'une tâche.
func (s *SQLStore) UpdateJob(ctx context.Context, job *Job) error {
	job.UpdatedAt = nowUTC()
	var finished any
	if !job.FinishedAt.IsZero() {
		if s.dialect == dialectPostgres {
			finished = job.FinishedAt
		} else {
			finished = formatTime(job.FinishedAt)
		}
	}
	updated := any(job.UpdatedAt)
	if s.dialect != dialectPostgres {
		updated = formatTime(job.UpdatedAt)
	}
	_, err := s.exec(ctx, `
		UPDATE jobs SET status = ?, done = ?, total = ?, message = ?, detail = ?, updated_at = ?, finished_at = ?
		WHERE id = ?`,
		job.Status, job.Done, job.Total, job.Message, job.Detail, updated, finished, job.ID)
	return err
}

// GetJob retourne une tâche par identifiant.
func (s *SQLStore) GetJob(ctx context.Context, id int64) (*Job, error) {
	return s.scanJob(s.queryRow(ctx, `
		SELECT id, kind, status, done, total, message, detail, actor, created_at, updated_at, finished_at
		FROM jobs WHERE id = ?`, id))
}

// ListJobs retourne les tâches les plus récentes.
func (s *SQLStore) ListJobs(ctx context.Context, limit int) ([]Job, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.query(ctx, `
		SELECT id, kind, status, done, total, message, detail, actor, created_at, updated_at, finished_at
		FROM jobs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		job, err := s.scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *job)
	}
	return out, rows.Err()
}

// ActiveJob retourne la tâche en file ou en cours, s'il y en a une.
func (s *SQLStore) ActiveJob(ctx context.Context) (*Job, error) {
	job, err := s.scanJob(s.queryRow(ctx, `
		SELECT id, kind, status, done, total, message, detail, actor, created_at, updated_at, finished_at
		FROM jobs WHERE status IN ('queued', 'running') ORDER BY id LIMIT 1`))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return job, err
}

// FailInterruptedJobs marque comme échouées les tâches restées ouvertes après un arrêt.
func (s *SQLStore) FailInterruptedJobs(ctx context.Context) error {
	now := nowUTC()
	finished := any(now)
	updated := any(now)
	if s.dialect != dialectPostgres {
		finished = formatTime(now)
		updated = formatTime(now)
	}
	_, err := s.exec(ctx, `
		UPDATE jobs SET status = 'failed', message = 'interrompue par un arrêt du serveur', updated_at = ?, finished_at = ?
		WHERE status IN ('queued', 'running')`, updated, finished)
	return err
}

func (s *SQLStore) scanJob(scanner interface{ Scan(dest ...any) error }) (*Job, error) {
	var job Job
	var finished sql.NullString
	var finishedT sql.NullTime
	if s.dialect == dialectPostgres {
		var created, updated time.Time
		if err := scanner.Scan(&job.ID, &job.Kind, &job.Status, &job.Done, &job.Total, &job.Message, &job.Detail, &job.Actor, &created, &updated, &finishedT); err != nil {
			return nil, err
		}
		job.CreatedAt = created
		job.UpdatedAt = updated
		if finishedT.Valid {
			job.FinishedAt = finishedT.Time
		}
		return &job, nil
	}
	var created, updated string
	if err := scanner.Scan(&job.ID, &job.Kind, &job.Status, &job.Done, &job.Total, &job.Message, &job.Detail, &job.Actor, &created, &updated, &finished); err != nil {
		return nil, err
	}
	job.CreatedAt = parseTime(created)
	job.UpdatedAt = parseTime(updated)
	if finished.Valid {
		job.FinishedAt = parseTime(finished.String)
	}
	return &job, nil
}
