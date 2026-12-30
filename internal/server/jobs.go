package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/repoz/repoz/internal/config"
	"github.com/repoz/repoz/internal/index"
	"github.com/repoz/repoz/internal/maintain"
	"github.com/repoz/repoz/internal/scan"
	"github.com/repoz/repoz/internal/store"
	"github.com/repoz/repoz/internal/vuln"
)

var errJobBusy = errors.New("une tâche est déjà en cours")

// exportBundle est le fichier d'export : configuration masquée et métadonnées.
type exportBundle struct {
	Version    int            `json:"version"`
	ExportedAt time.Time      `json:"exported_at"`
	Config     *config.Config `json:"config,omitempty"`
	Metadata   *store.Backup  `json:"metadata"`
}

type jobFunc func(ctx context.Context, job *store.Job, progress scan.Progress) (message, detail string, err error)

func (s *Server) jobContext() context.Context {
	s.jobMu.Lock()
	defer s.jobMu.Unlock()
	if s.jobCtx != nil {
		return s.jobCtx
	}
	return context.Background()
}

// startJob enregistre une tâche et l'exécute en arrière-plan. Une seule tâche à la fois.
func (s *Server) startJob(kind, actor, detail string, fn jobFunc) (*store.Job, error) {
	s.jobMu.Lock()
	defer s.jobMu.Unlock()
	ctx := context.Background()
	active, err := s.store.ActiveJob(ctx)
	if err != nil {
		return nil, err
	}
	if active != nil {
		return nil, errJobBusy
	}
	job := &store.Job{Kind: kind, Status: "queued", Actor: actor, Detail: detail, Message: "en file"}
	if err := s.store.CreateJob(ctx, job); err != nil {
		return nil, err
	}
	go s.runJob(job, fn)
	return job, nil
}

func (s *Server) runJob(job *store.Job, fn jobFunc) {
	ctx := s.jobContext()
	job.Status = "running"
	job.Message = "en cours"
	_ = s.store.UpdateJob(context.Background(), job)

	var mu sync.Mutex
	var last time.Time
	progress := func(done, total int, detail string) {
		mu.Lock()
		job.Done = done
		job.Total = total
		if detail != "" {
			job.Message = detail
		}
		snapshot := *job
		due := time.Since(last) >= 200*time.Millisecond || (total > 0 && done >= total)
		if due {
			last = time.Now()
		}
		mu.Unlock()
		if due {
			_ = s.store.UpdateJob(context.Background(), &snapshot)
		}
	}

	message, detail, err := fn(ctx, job, progress)
	mu.Lock()
	job.FinishedAt = time.Now().UTC()
	if detail != "" {
		job.Detail = detail
	}
	if err != nil {
		job.Status = "failed"
		job.Message = err.Error()
		if ctx.Err() != nil {
			job.Message = "interrompue par un arrêt du serveur"
		}
	} else {
		job.Status = "done"
		if message != "" {
			job.Message = message
		}
		if job.Total > 0 {
			job.Done = job.Total
		}
	}
	final := *job
	mu.Unlock()
	_ = s.store.UpdateJob(context.Background(), &final)
	if err != nil {
		s.logger.Error("tâche", "id", job.ID, "kind", job.Kind, "error", err)
		return
	}
	s.logger.Info("tâche terminée", "id", job.ID, "kind", job.Kind, "message", final.Message)
}

func (s *Server) launchAdminJob(w http.ResponseWriter, r *http.Request, kind, detail string, fn jobFunc) {
	actor := actorName(identityFrom(r))
	job, err := s.startJob(kind, actor, detail, fn)
	if err != nil {
		if errors.Is(err, errJobBusy) {
			s.redirect(w, r, "/admin", "", err.Error())
			return
		}
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actor, "job.start", kind+" #"+strconv.FormatInt(job.ID, 10))
	s.redirect(w, r, "/admin", "tâche lancée", "")
}

func (s *Server) handleAdminScan(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	actor := actorName(identityFrom(r))
	s.launchAdminJob(w, r, "fs.scan", "", func(ctx context.Context, job *store.Job, progress scan.Progress) (string, string, error) {
		report, err := scan.ScanFilesystemProgress(ctx, s.store, s.files, s.av, actor, progress)
		if err != nil {
			return "", "", err
		}
		s.forwardScanned(ctx, report.Found)
		s.retryPendingTransfers(ctx)
		msg := fmt.Sprintf("rescan terminé : %d ajoutés, %d mis à jour, %d retirés", report.Added, report.Updated, report.Removed)
		_ = s.store.AppendAudit(context.Background(), actor, "fs.scan", msg)
		return msg, "", nil
	})
}

func (s *Server) handleAdminMaintenance(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	actor := actorName(identityFrom(r))
	repoName := strings.TrimSpace(r.FormValue("repo"))
	switch r.FormValue("action") {
	case "checksums":
		s.launchAdminJob(w, r, "maintain.checksums", "", func(ctx context.Context, job *store.Job, progress scan.Progress) (string, string, error) {
			report, err := maintain.RehashProgress(ctx, s.store, s.files, maintain.Progress(progress))
			if err != nil {
				return "", "", err
			}
			msg := fmt.Sprintf("empreintes : %d vérifiées, %d mises à jour, %d fichiers absents", report.Checked, report.Updated, report.Missing)
			_ = s.store.AppendAudit(context.Background(), actor, "maintain.checksums", msg)
			return msg, strings.Join(report.Details, "\n"), nil
		})
	case "integrity":
		s.launchAdminJob(w, r, "maintain.integrity", "", func(ctx context.Context, job *store.Job, progress scan.Progress) (string, string, error) {
			report, err := maintain.IntegrityProgress(ctx, s.store, s.files, maintain.Progress(progress))
			if err != nil {
				return "", "", err
			}
			msg := fmt.Sprintf("intégrité : %d métadonnées, %d fichiers absents, %d fichiers non indexés", report.Checked, report.Missing, report.Extra)
			_ = s.store.AppendAudit(context.Background(), actor, "maintain.integrity", msg)
			return msg, strings.Join(report.Details, "\n"), nil
		})
	case "indexes":
		s.launchAdminJob(w, r, "maintain.indexes", "", func(ctx context.Context, job *store.Job, progress scan.Progress) (string, string, error) {
			return s.runIndexJob(ctx, actor, progress)
		})
	case "antivirus":
		s.launchAdminJob(w, r, "scan.antivirus", repoName, func(ctx context.Context, job *store.Job, progress scan.Progress) (string, string, error) {
			return s.runAntivirusJob(ctx, actor, repoName, progress)
		})
	case "trivy":
		s.launchAdminJob(w, r, "scan.trivy", repoName, func(ctx context.Context, job *store.Job, progress scan.Progress) (string, string, error) {
			return s.runTrivyJob(ctx, actor, repoName, progress)
		})
	case "purge":
		s.launchAdminJob(w, r, "maintain.purge", "", func(ctx context.Context, job *store.Job, progress scan.Progress) (string, string, error) {
			return s.runPurgeJob(ctx, actor, progress)
		})
	default:
		s.redirect(w, r, "/admin", "", "action inconnue")
	}
}

func (s *Server) runPurgeJob(ctx context.Context, actor string, progress scan.Progress) (string, string, error) {
	items, err := s.store.ListAllDeletedArtifacts(ctx)
	if err != nil {
		return "", "", err
	}
	for i, art := range items {
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
		if progress != nil {
			progress(i, len(items), art.RelPath())
		}
		if err := s.files.RemoveTrash(art.ID); err != nil {
			return "", "", err
		}
		if err := s.store.DeleteArtifact(ctx, art.RepositoryID, art.Path, art.Filename); err != nil {
			return "", "", err
		}
	}
	if progress != nil {
		progress(len(items), len(items), "purge")
	}
	msg := fmt.Sprintf("purge : %d artefact(s) retirés de la corbeille", len(items))
	_ = s.store.AppendAudit(context.Background(), actor, "maintain.purge", msg)
	return msg, "", nil
}

func (s *Server) runIndexJob(ctx context.Context, actor string, progress scan.Progress) (string, string, error) {
	repos, err := s.store.ListRepositories(ctx)
	if err != nil {
		return "", "", err
	}
	var targets []store.Repository
	for _, rp := range repos {
		if index.Supported(rp.Type) {
			targets = append(targets, rp)
		}
	}
	var done, failed []string
	for i, rp := range targets {
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
		if progress != nil {
			progress(i, len(targets), rp.Name)
		}
		if err := s.writeIndex(ctx, rp, actor); err != nil {
			failed = append(failed, rp.Name+": "+err.Error())
			continue
		}
		done = append(done, rp.Name)
	}
	if progress != nil {
		progress(len(targets), len(targets), "index")
	}
	msg := "index régénérés : " + strings.Join(done, ", ")
	if len(done) == 0 {
		msg = "aucun index régénéré"
	}
	if len(failed) > 0 {
		return msg, strings.Join(failed, "\n"), fmt.Errorf("%s", strings.Join(failed, "; "))
	}
	_ = s.store.AppendAudit(context.Background(), actor, "index.generate", msg)
	return msg, "", nil
}

func (s *Server) reposForJob(ctx context.Context, repoName string) ([]store.Repository, error) {
	if repoName == "" {
		return s.store.ListRepositories(ctx)
	}
	rp, err := s.store.GetRepositoryByName(ctx, repoName)
	if err != nil {
		return nil, fmt.Errorf("dépôt introuvable")
	}
	return []store.Repository{*rp}, nil
}

func (s *Server) runAntivirusJob(ctx context.Context, actor, repoName string, progress scan.Progress) (string, string, error) {
	if s.av == nil || !s.av.Enabled() {
		return "antivirus désactivé", "", nil
	}
	if !s.av.Available() {
		if s.av.Required() {
			return "", "", fmt.Errorf("ClamAV indisponible")
		}
		return "antivirus indisponible, analyse ignorée", "", nil
	}
	repos, err := s.reposForJob(ctx, repoName)
	if err != nil {
		return "", "", err
	}
	total := 0
	type item struct {
		repo store.Repository
		art  store.Artifact
	}
	var items []item
	for _, rp := range repos {
		if !rp.AntivirusEnabled {
			continue
		}
		arts, err := s.store.ListAllArtifacts(ctx, rp.ID)
		if err != nil {
			return "", "", err
		}
		for _, a := range arts {
			items = append(items, item{repo: rp, art: a})
		}
		total += len(arts)
	}
	var infected []string
	checked := 0
	for i, it := range items {
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
		rel := it.art.RelPath()
		if progress != nil {
			progress(i, total, it.repo.Name+"/"+rel)
		}
		abs, err := s.files.AbsPath(it.repo.Name, rel)
		if err != nil {
			continue
		}
		res, err := s.av.ScanFile(ctx, abs, it.art.Size)
		if err != nil {
			return "", "", err
		}
		checked++
		if !res.Clean && !res.Skipped {
			note := it.repo.Name + "/" + rel + ": " + res.Threat
			infected = append(infected, note)
			_ = s.store.AppendAudit(context.Background(), actor, "scan.infected", note)
		}
	}
	if progress != nil {
		progress(total, total, "antivirus")
	}
	msg := fmt.Sprintf("antivirus : %d fichiers analysés, %d détection(s)", checked, len(infected))
	_ = s.store.AppendAudit(context.Background(), actor, "scan.antivirus", msg)
	return msg, strings.Join(infected, "\n"), nil
}

func (s *Server) runTrivyJob(ctx context.Context, actor, repoName string, progress scan.Progress) (string, string, error) {
	repos, err := s.reposForJob(ctx, repoName)
	if err != nil {
		return "", "", err
	}
	cacheReady := trivyCacheReady(s.cfg.TrivyCachePath())
	var notes []string
	for i, rp := range repos {
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
		if progress != nil {
			progress(i, len(repos), rp.Name)
		}
		hits, err := vuln.MatchRepository(ctx, s.store, rp)
		if err != nil {
			return "", "", err
		}
		status, summary, detail := vuln.FormatHits(hits)
		if err := s.store.SaveScan(ctx, &store.ScanResult{
			RepositoryID: rp.ID, Scanner: "list", Status: status, Summary: summary, Detail: detail,
		}); err != nil {
			return "", "", err
		}
		if err := s.saveArtifactScans(ctx, rp, hits); err != nil {
			return "", "", err
		}
		note := rp.Name + " : " + summary
		if cacheReady {
			tStatus, tSum, tDetail, findings, tErr := vuln.RunTrivyFindings(ctx, s.cfg.Trivy.Binary, s.cfg.TrivyCachePath(), filepath.Join(s.cfg.DataPath(), rp.Name))
			if tErr != nil {
				note += " — Trivy non exécuté : " + tErr.Error()
			} else if err := s.store.SaveScan(ctx, &store.ScanResult{
				RepositoryID: rp.ID, Scanner: "trivy", Status: tStatus, Summary: tSum, Detail: tDetail,
			}); err != nil {
				return "", "", err
			} else if err := s.saveArtifactTrivy(ctx, rp, findings); err != nil {
				return "", "", err
			} else {
				note += " — Trivy : " + tSum
			}
		}
		notes = append(notes, note)
	}
	if progress != nil {
		progress(len(repos), len(repos), "analyses")
	}
	msg := fmt.Sprintf("analyses terminées sur %d dépôt(s)", len(repos))
	if !cacheReady {
		msg += " ; Trivy non lancé, cache absent"
	}
	_ = s.store.AppendAudit(context.Background(), actor, "vuln.scan", msg)
	return msg, strings.Join(notes, "\n"), nil
}

func (s *Server) handleAdminExport(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	s.launchAdminJob(w, r, "backup.export", "", func(ctx context.Context, job *store.Job, progress scan.Progress) (string, string, error) {
		if progress != nil {
			progress(0, 1, "export")
		}
		meta, err := s.store.ExportBackup(ctx)
		if err != nil {
			return "", "", err
		}
		bundle := exportBundle{
			Version:    1,
			ExportedAt: meta.ExportedAt,
			Config:     s.cfg.RedactedCopy(),
			Metadata:   meta,
		}
		dir := filepath.Join(s.cfg.DataDir, "exports")
		if err := os.MkdirAll(dir, 0750); err != nil {
			return "", "", err
		}
		name := fmt.Sprintf("repoz-export-%d.json", job.ID)
		raw, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			return "", "", err
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0640); err != nil {
			return "", "", err
		}
		if progress != nil {
			progress(1, 1, "export")
		}
		_ = s.store.AppendAudit(context.Background(), job.Actor, "backup.export", name)
		return "export prêt : " + name, name, nil
	})
}

func (s *Server) handleAdminExportDownload(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	job, err := s.store.GetJob(r.Context(), id)
	if err != nil || job.Kind != "backup.export" || job.Status != "done" {
		http.NotFound(w, r)
		return
	}
	name := fmt.Sprintf("repoz-export-%d.json", job.ID)
	path := filepath.Join(s.cfg.DataDir, "exports", name)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeFile(w, r, path)
}

func (s *Server) handleAdminImport(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		s.redirect(w, r, "/admin", "", "envoi invalide")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		s.redirect(w, r, "/admin", "", "fichier manquant")
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 64<<20))
	if err != nil {
		s.redirect(w, r, "/admin", "", "lecture impossible")
		return
	}
	var bundle exportBundle
	if err := json.Unmarshal(raw, &bundle); err != nil || bundle.Version != 1 || bundle.Metadata == nil {
		s.redirect(w, r, "/admin", "", "export incompatible")
		return
	}
	dir := filepath.Join(s.cfg.DataDir, "exports")
	if err := os.MkdirAll(dir, 0750); err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	tmp, err := os.CreateTemp(dir, "import-*.json")
	if err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	actor := actorName(identityFrom(r))
	job, err := s.startJob("backup.import", actor, "", func(ctx context.Context, job *store.Job, progress scan.Progress) (string, string, error) {
		defer os.Remove(tmpName)
		if progress != nil {
			progress(0, 1, "import")
		}
		body, err := os.ReadFile(tmpName)
		if err != nil {
			return "", "", err
		}
		var in exportBundle
		if err := json.Unmarshal(body, &in); err != nil {
			return "", "", err
		}
		if err := s.store.ImportBackup(ctx, in.Metadata); err != nil {
			return "", "", err
		}
		for _, rp := range in.Metadata.Repositories {
			_ = s.files.EnsureRepo(rp.Name)
		}
		msg := "métadonnées restaurées"
		if in.Config != nil {
			if s.configPath == "" {
				msg += " ; configuration non écrite, chemin inconnu"
			} else if err := s.writeImportedConfig(in.Config); err != nil {
				return "", "", err
			} else {
				msg += " ; configuration écrite, redémarrage nécessaire"
			}
		}
		if progress != nil {
			progress(1, 1, "import")
		}
		_ = s.store.AppendAudit(context.Background(), actor, "backup.import", msg)
		return msg, "", nil
	})
	if err != nil {
		_ = os.Remove(tmpName)
		if errors.Is(err, errJobBusy) {
			s.redirect(w, r, "/admin", "", err.Error())
			return
		}
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actor, "job.start", "backup.import #"+strconv.FormatInt(job.ID, 10))
	s.redirect(w, r, "/admin", "tâche lancée", "")
}

func (s *Server) writeImportedConfig(incoming *config.Config) error {
	if err := incoming.PrepareImport(s.cfg); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(incoming, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(s.configPath, raw, 0640); err != nil {
		fallback := filepath.Join(s.cfg.DataDir, "config.imported.json")
		if err2 := os.WriteFile(fallback, raw, 0640); err2 != nil {
			return err
		}
		s.logger.Warn("configuration importée écrite dans le répertoire de données", "path", fallback, "error", err)
	}
	return nil
}

// SetConfigPath indique le fichier de configuration à réécrire lors d'un import.
func (s *Server) SetConfigPath(path string) {
	s.configPath = path
}
