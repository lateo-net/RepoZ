package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/repoz/repoz/internal/authz"
	"github.com/repoz/repoz/internal/store"
	"github.com/repoz/repoz/internal/vuln"
)

// handleVulnImport enregistre une liste OSV, NVD ou simple. Aucun téléchargement sortant.
func (s *Server) handleVulnImport(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		s.redirect(w, r, "/admin", "", "envoi invalide")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		s.redirect(w, r, "/admin", "", "fichier manquant")
		return
	}
	defer file.Close()

	name := cleanListName(r.FormValue("name"), hdr.Filename)
	if name == "" {
		s.redirect(w, r, "/admin", "", "nom de liste invalide")
		return
	}
	format, records, err := vuln.Parse(hdr.Filename, file)
	if err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	if err := s.store.ReplaceVulnList(r.Context(), name, format, records); err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "vuln.import", fmt.Sprintf("%s %s %d", name, format, len(records)))
	s.notifyVulnPeers(name, "vuln.import")
	s.redirect(w, r, "/admin", fmt.Sprintf("liste %s importée (%d entrées, %s)", name, len(records), format), "")
}

// handleVulnDelete retire une liste importée et ses enregistrements.
func (s *Server) handleVulnDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		s.redirect(w, r, "/admin", "", "nom de liste manquant")
		return
	}
	if err := s.store.DeleteVulnList(r.Context(), name); err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "vuln.delete", name)
	s.notifyVulnPeers(name, "vuln.delete")
	s.redirect(w, r, "/admin", "liste supprimée", "")
}

// handleTrivyCache installe un bundle Trivy (tar, tar.gz ou zip) dans le cache local.
func (s *Server) handleTrivyCache(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<30)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		s.redirect(w, r, "/admin", "", "envoi invalide")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		s.redirect(w, r, "/admin", "", "fichier manquant")
		return
	}
	defer file.Close()

	tmp, err := os.CreateTemp("", "repoz-trivy-*")
	if err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, file); err != nil {
		tmp.Close()
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	if err := tmp.Close(); err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	if err := vuln.ExtractCache(tmp.Name(), s.cfg.TrivyCachePath()); err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "trivy.cache", s.cfg.TrivyCachePath())
	s.redirect(w, r, "/admin", "définitions Trivy installées", "")
}

// handleRepoScan rapproche le dépôt des listes importées, puis lance Trivy si un cache est présent.
func (s *Server) handleRepoScan(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := s.requireRepo(w, r, authz.RoleWrite)
	if !ok {
		return
	}
	back := "/repos/" + rp.Name
	hits, err := vuln.MatchRepository(r.Context(), s.store, *rp)
	if err != nil {
		s.redirect(w, r, back, "", err.Error())
		return
	}
	status, summary, detail := vuln.FormatHits(hits)
	if trivyCacheReady(s.cfg.TrivyCachePath()) {
		tStatus, tSum, tDetail, findings, tErr := vuln.RunTrivyFindings(r.Context(), s.cfg.Trivy.Binary, s.cfg.TrivyCachePath(), filepath.Join(s.cfg.DataPath(), rp.Name))
		if tErr != nil {
			note := "Trivy non exécuté : " + tErr.Error()
			if summary != "" && summary != "aucune correspondance" {
				summary += " — " + note
			} else if status == "clean" {
				summary = note
			} else {
				summary += " — " + note
			}
		} else if err := s.store.SaveScan(r.Context(), &store.ScanResult{
			RepositoryID: rp.ID,
			Scanner:      "trivy",
			Status:       tStatus,
			Summary:      tSum,
			Detail:       tDetail,
		}); err != nil {
			s.redirect(w, r, back, "", err.Error())
			return
		} else if err := s.saveArtifactTrivy(r.Context(), *rp, findings); err != nil {
			s.redirect(w, r, back, "", err.Error())
			return
		}
	}
	if err := s.store.SaveScan(r.Context(), &store.ScanResult{
		RepositoryID: rp.ID,
		Scanner:      "list",
		Status:       status,
		Summary:      summary,
		Detail:       detail,
	}); err != nil {
		s.redirect(w, r, back, "", err.Error())
		return
	}
	if err := s.saveArtifactScans(r.Context(), *rp, hits); err != nil {
		s.redirect(w, r, back, "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "vuln.scan", rp.Name+" "+summary)
	s.redirect(w, r, back, summary, "")
}

// saveArtifactScans enregistre le résultat de liste de chaque artefact identifiable.
func (s *Server) saveArtifactScans(ctx context.Context, rp store.Repository, hits []vuln.Hit) error {
	arts, err := s.store.ListAllArtifacts(ctx, rp.ID)
	if err != nil {
		return err
	}
	byID := map[int64][]vuln.Hit{}
	for _, h := range hits {
		byID[h.ArtifactID] = append(byID[h.ArtifactID], h)
	}
	for _, a := range arts {
		if _, ok := vuln.Identify(rp.Type, a.Filename); !ok {
			continue
		}
		status, summary, detail := vuln.FormatHits(byID[a.ID])
		id := a.ID
		if err := s.store.SaveScan(ctx, &store.ScanResult{
			RepositoryID: rp.ID, ArtifactID: &id, Scanner: "list",
			Status: status, Summary: summary, Detail: detail,
		}); err != nil {
			return err
		}
	}
	return nil
}

// saveArtifactTrivy enregistre le résultat Trivy de chaque artefact visé.
func (s *Server) saveArtifactTrivy(ctx context.Context, rp store.Repository, findings []vuln.TrivyFinding) error {
	arts, err := s.store.ListAllArtifacts(ctx, rp.ID)
	if err != nil {
		return err
	}
	byPath := map[string][]vuln.TrivyFinding{}
	for _, f := range findings {
		target := strings.ReplaceAll(f.Target, "\\", "/")
		for _, a := range arts {
			rel := a.RelPath()
			if target == rel || strings.HasSuffix(target, "/"+rel) || strings.HasSuffix(target, "/"+a.Filename) {
				byPath[rel] = append(byPath[rel], f)
				break
			}
		}
	}
	for _, a := range arts {
		hits := byPath[a.RelPath()]
		status, summary, detail := "clean", "Trivy : aucune vulnérabilité", ""
		if len(hits) > 0 {
			var lines []string
			for _, h := range hits {
				lines = append(lines, fmt.Sprintf("%s %s %s %s — %s", h.Severity, h.ID, h.Pkg, h.Version, h.Title))
			}
			status = "findings"
			summary = fmt.Sprintf("Trivy : %d vulnérabilité(s)", len(hits))
			detail = strings.Join(lines, "\n")
		}
		id := a.ID
		if err := s.store.SaveScan(ctx, &store.ScanResult{
			RepositoryID: rp.ID, ArtifactID: &id, Scanner: "trivy",
			Status: status, Summary: summary, Detail: detail,
		}); err != nil {
			return err
		}
	}
	return nil
}

func cleanListName(name, filename string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = filepath.Base(filename)
	}
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") || len(name) > 120 {
		return ""
	}
	return name
}

func trivyCacheReady(dir string) bool {
	entries, err := os.ReadDir(dir)
	return err == nil && len(entries) > 0
}
