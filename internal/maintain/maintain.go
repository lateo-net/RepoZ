package maintain

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

// Report résume une routine de maintenance.
type Report struct {
	Checked int
	Updated int
	Missing int
	Extra   int
	Details []string
}

func (r *Report) add(detail string) {
	if len(r.Details) < 20 {
		r.Details = append(r.Details, detail)
	}
}

// Progress signale l'avancement d'une routine.
type Progress func(done, total int, detail string)

// Rehash recalcule le SHA-256 des fichiers présents et met à jour les métadonnées.
func Rehash(ctx context.Context, st store.Store, files *storage.FS) (Report, error) {
	return RehashProgress(ctx, st, files, nil)
}

// RehashProgress recalcule les empreintes en signalant l'avancement.
func RehashProgress(ctx context.Context, st store.Store, files *storage.FS, progress Progress) (Report, error) {
	var report Report
	repos, err := st.ListRepositories(ctx)
	if err != nil {
		return report, err
	}
	total := 0
	for _, repo := range repos {
		arts, err := st.ListAllArtifacts(ctx, repo.ID)
		if err != nil {
			return report, err
		}
		total += len(arts)
	}
	for _, repo := range repos {
		arts, err := st.ListAllArtifacts(ctx, repo.ID)
		if err != nil {
			return report, err
		}
		for _, a := range arts {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			report.Checked++
			if progress != nil {
				progress(report.Checked, total, repo.Name+"/"+a.RelPath())
			}
			abs, err := files.AbsPath(repo.Name, a.RelPath())
			if err != nil {
				report.Missing++
				report.add(repo.Name + "/" + a.RelPath() + " : chemin refusé")
				continue
			}
			if _, err := os.Stat(abs); err != nil {
				report.Missing++
				report.add(repo.Name + "/" + a.RelPath() + " : fichier absent")
				continue
			}
			size, sum, err := storage.HashFile(abs)
			if err != nil {
				return report, err
			}
			if size == a.Size && sum == a.SHA256 {
				continue
			}
			a.Size = size
			a.SHA256 = sum
			if err := st.UpsertArtifact(ctx, &a); err != nil {
				return report, err
			}
			report.Updated++
		}
	}
	return report, nil
}

// Integrity compare la base et le disque sans rien modifier.
func Integrity(ctx context.Context, st store.Store, files *storage.FS) (Report, error) {
	return IntegrityProgress(ctx, st, files, nil)
}

// IntegrityProgress compare la base et le disque en signalant l'avancement.
func IntegrityProgress(ctx context.Context, st store.Store, files *storage.FS, progress Progress) (Report, error) {
	var report Report
	repos, err := st.ListRepositories(ctx)
	if err != nil {
		return report, err
	}
	total := 0
	for _, repo := range repos {
		arts, err := st.ListAllArtifacts(ctx, repo.ID)
		if err != nil {
			return report, err
		}
		total += len(arts)
	}
	for _, repo := range repos {
		arts, err := st.ListAllArtifacts(ctx, repo.ID)
		if err != nil {
			return report, err
		}
		known := map[string]struct{}{}
		for _, a := range arts {
			report.Checked++
			if progress != nil {
				progress(report.Checked, total, repo.Name+"/"+a.RelPath())
			}
			known[a.RelPath()] = struct{}{}
			abs, err := files.AbsPath(repo.Name, a.RelPath())
			if err != nil {
				report.Missing++
				continue
			}
			if _, err := os.Stat(abs); err != nil {
				report.Missing++
				report.add("manquant " + repo.Name + "/" + a.RelPath())
			}
		}
		root := files.RepoDir(repo.Name)
		if _, err := os.Stat(root); err != nil {
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != root && (strings.HasPrefix(d.Name(), ".") || hasIgnore(p)) {
					return fs.SkipDir
				}
				return nil
			}
			if strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), ".upload-") {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if _, ok := known[rel]; !ok {
				report.Extra++
				report.add("orphelin " + repo.Name + "/" + rel)
			}
			return nil
		})
		if err != nil {
			return report, err
		}
	}
	return report, nil
}

func hasIgnore(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".repoz-ignore"))
	return err == nil
}
