package repo

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"

	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

// Raw implémente le dépôt de fichiers bruts.
type Raw struct {
	fs    *storage.FS
	store store.Store
}

// NewRaw construit le handler RAW.
func NewRaw(fs *storage.FS, st store.Store) *Raw {
	return &Raw{fs: fs, store: st}
}

// Type retourne "raw".
func (h *Raw) Type() string { return "raw" }

// Upload écrit le fichier puis met à jour les métadonnées.
func (h *Raw) Upload(ctx context.Context, repo store.Repository, relPath, uploader string, r io.Reader) (*store.Artifact, error) {
	dir, filename, err := storage.SplitPath(relPath)
	if err != nil {
		return nil, err
	}
	clean, err := storage.CleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	if err := h.fs.EnsureRepo(repo.Name); err != nil {
		return nil, err
	}
	size, sum, err := h.fs.Put(repo.Name, clean, r)
	if err != nil {
		return nil, err
	}
	art := &store.Artifact{
		RepositoryID: repo.ID,
		Path:         dir,
		Filename:     filename,
		Size:         size,
		SHA256:       sum,
		Uploader:     uploader,
		Metadata:     "{}",
	}
	if err := h.store.UpsertArtifact(ctx, art); err != nil {
		return nil, err
	}
	_ = h.fs.RemoveTrash(art.ID)
	return art, nil
}

// Open ouvre un artefact et charge ses métadonnées.
func (h *Raw) Open(ctx context.Context, repo store.Repository, relPath string) (io.ReadCloser, *store.Artifact, error) {
	dir, filename, err := storage.SplitPath(relPath)
	if err != nil {
		return nil, nil, err
	}
	art, err := h.store.GetArtifact(ctx, repo.ID, dir, filename)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	if art.Deleted() {
		return nil, nil, ErrNotFound
	}
	f, err := h.fs.Open(repo.Name, art.RelPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	return f, art, nil
}

// Delete place le fichier dans la corbeille et marque les métadonnées.
func (h *Raw) Delete(ctx context.Context, repo store.Repository, relPath string) error {
	dir, filename, err := storage.SplitPath(relPath)
	if err != nil {
		return err
	}
	art, err := h.store.GetArtifact(ctx, repo.ID, dir, filename)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if art.Deleted() {
		return nil
	}
	if err := h.fs.MoveToTrash(repo.Name, art.RelPath(), art.ID); err != nil {
		return err
	}
	return h.store.MarkArtifactDeleted(ctx, repo.ID, dir, filename)
}
