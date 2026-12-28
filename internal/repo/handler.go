package repo

import (
	"context"
	"fmt"
	"io"

	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

// Types de dépôts supportés. Les formats hors RAW stockent les fichiers
// de la même façon ; la génération d'index spécialisée viendra ensuite.
var KnownTypes = []string{"raw", "rpm", "deb", "conda", "pip", "cargo", "npm", "nuget", "s3"}

// Handler décrit le comportement d'un type de dépôt.
type Handler interface {
	Type() string
	Upload(ctx context.Context, repo store.Repository, relPath, uploader string, r io.Reader) (*store.Artifact, error)
	Open(ctx context.Context, repo store.Repository, relPath string) (io.ReadCloser, *store.Artifact, error)
	Delete(ctx context.Context, repo store.Repository, relPath string) error
}

// Registry associe un type de dépôt à son handler.
type Registry struct {
	handlers map[string]Handler
	fallback Handler
}

// NewRegistry enregistre les handlers connus. Tous les types utilisent
// pour l'instant le stockage brut (RAW), conformément à la v1.
func NewRegistry(fs *storage.FS, st store.Store) *Registry {
	raw := NewRaw(fs, st)
	r := &Registry{
		handlers: make(map[string]Handler),
		fallback: raw,
	}
	for _, t := range KnownTypes {
		r.handlers[t] = NewTyped(t, raw)
	}
	return r
}

// Get retourne le handler d'un type, ou le fallback RAW.
func (r *Registry) Get(typ string) Handler {
	if h, ok := r.handlers[typ]; ok {
		return h
	}
	return r.fallback
}

// ValidType indique si le type de dépôt est reconnu.
func ValidType(typ string) bool {
	for _, t := range KnownTypes {
		if t == typ {
			return true
		}
	}
	return false
}

// typed enveloppe le handler RAW en conservant le nom de type.
type typed struct {
	typ string
	raw *Raw
}

// NewTyped crée un handler qui stocke comme RAW sous un autre type.
func NewTyped(typ string, raw *Raw) Handler {
	return &typed{typ: typ, raw: raw}
}

func (t *typed) Type() string { return t.typ }

func (t *typed) Upload(ctx context.Context, repo store.Repository, relPath, uploader string, r io.Reader) (*store.Artifact, error) {
	return t.raw.Upload(ctx, repo, relPath, uploader, r)
}

func (t *typed) Open(ctx context.Context, repo store.Repository, relPath string) (io.ReadCloser, *store.Artifact, error) {
	return t.raw.Open(ctx, repo, relPath)
}

func (t *typed) Delete(ctx context.Context, repo store.Repository, relPath string) error {
	return t.raw.Delete(ctx, repo, relPath)
}

// ErrNotFound est renvoyé lorsqu'un artefact est absent.
var ErrNotFound = fmt.Errorf("artefact introuvable")
