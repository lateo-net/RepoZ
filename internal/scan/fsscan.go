package scan

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

// FSReport résume un rescan du filesystem.
type FSReport struct {
	Added   int
	Updated int
	Removed int
	Skipped int
	// Found liste les fichiers nouveaux ou modifiés, sous la forme dépôt/chemin.
	Found []string
}

// ScanRepository aligne les métadonnées d'un seul dépôt sur son répertoire.
func ScanRepository(ctx context.Context, st store.Store, files *storage.FS, av *Scanner, repo store.Repository, actor string) (FSReport, error) {
	return scanRepo(ctx, st, files, av, repo, actor, nil)
}

// Progress signale l'avancement d'une routine. total vaut 0 tant qu'il est inconnu.
type Progress func(done, total int, detail string)

// ScanFilesystem parcourt <data>/<repo>/ et aligne les métadonnées sur le disque.
// Les fichiers découverts sont soumis à l'antivirus si le dépôt l'exige.
func ScanFilesystem(ctx context.Context, st store.Store, files *storage.FS, av *Scanner, actor string) (FSReport, error) {
	return ScanFilesystemProgress(ctx, st, files, av, actor, nil)
}

// ScanFilesystemProgress fait le même rescan en signalant l'avancement.
func ScanFilesystemProgress(ctx context.Context, st store.Store, files *storage.FS, av *Scanner, actor string, progress Progress) (FSReport, error) {
	var report FSReport
	repos, err := st.ListRepositories(ctx)
	if err != nil {
		return report, err
	}
	total := 0
	for _, repo := range repos {
		total += countRepoFiles(files.RepoDir(repo.Name))
	}
	done := 0
	for _, repo := range repos {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		r, err := scanRepo(ctx, st, files, av, repo, actor, func(detail string) {
			done++
			if progress != nil {
				progress(done, total, detail)
			}
		})
		if err != nil {
			return report, err
		}
		report.Added += r.Added
		report.Updated += r.Updated
		report.Removed += r.Removed
		report.Skipped += r.Skipped
		report.Found = append(report.Found, r.Found...)
	}
	if progress != nil {
		progress(done, total, "rescan terminé")
	}
	return report, nil
}

func countRepoFiles(root string) int {
	n := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if ignoredDir(p, root) {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if name == ".repoz-ignore" || strings.HasPrefix(name, ".upload-") {
			return nil
		}
		n++
		return nil
	})
	return n
}

func scanRepo(ctx context.Context, st store.Store, files *storage.FS, av *Scanner, repo store.Repository, actor string, step func(string)) (FSReport, error) {
	var report FSReport
	root := files.RepoDir(repo.Name)
	if _, err := os.Stat(root); os.IsNotExist(err) {
		return report, nil
	}

	keep := map[string]struct{}{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if ignoredDir(p, root) {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if name == ".repoz-ignore" || strings.HasPrefix(name, ".upload-") {
			report.Skipped++
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if _, err := storage.CleanRelPath(rel); err != nil {
			report.Skipped++
			if step != nil {
				step(repo.Name + "/" + rel)
			}
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		size, sum, err := storage.HashFile(p)
		if err != nil {
			return err
		}

		if repo.AntivirusEnabled && av != nil {
			res, scanErr := av.ScanFile(ctx, p, size)
			if scanErr != nil {
				return scanErr
			}
			if !res.Clean {
				report.Skipped++
				_ = st.AppendAudit(ctx, actor, "scan.infected", repo.Name+"/"+rel+": "+res.Threat)
				// Le fichier infecté est retiré du dépôt, comme à l'envoi.
				_ = os.Remove(p)
				if step != nil {
					step(repo.Name + "/" + rel)
				}
				return nil
			}
		}

		dir, filename, err := storage.SplitPath(rel)
		if err != nil {
			report.Skipped++
			if step != nil {
				step(repo.Name + "/" + rel)
			}
			return nil
		}

		existing, err := st.GetArtifact(ctx, repo.ID, dir, filename)
		art := &store.Artifact{
			RepositoryID: repo.ID,
			Path:         dir,
			Filename:     filename,
			Size:         size,
			SHA256:       sum,
			Uploader:     actor,
			UploadedAt:   info.ModTime().UTC(),
			Metadata:     `{"source":"filesystem"}`,
		}
		if err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err := st.UpsertArtifact(ctx, art); err != nil {
				return err
			}
			report.Added++
			report.Found = append(report.Found, repo.Name+"/"+rel)
		} else if existing.Deleted() || existing.SHA256 != sum || existing.Size != size {
			art.Uploader = existing.Uploader
			if err := st.UpsertArtifact(ctx, art); err != nil {
				return err
			}
			_ = files.RemoveTrash(existing.ID)
			report.Updated++
			report.Found = append(report.Found, repo.Name+"/"+rel)
		}
		keep[rel] = struct{}{}
		if step != nil {
			step(repo.Name + "/" + rel)
		}
		return nil
	})
	if err != nil {
		return report, err
	}

	removed, err := st.DeleteArtifactsNotIn(ctx, repo.ID, keep)
	if err != nil {
		return report, err
	}
	report.Removed = removed
	return report, nil
}

func ignoredDir(p, root string) bool {
	if p == root {
		return false
	}
	// Un fichier .repoz-ignore dans un répertoire exclut ce répertoire.
	if _, err := os.Stat(filepath.Join(p, ".repoz-ignore")); err == nil {
		return true
	}
	base := filepath.Base(p)
	return strings.HasPrefix(base, ".")
}
