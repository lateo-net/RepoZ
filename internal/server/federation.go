package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/repoz/repoz/internal/config"
	"github.com/repoz/repoz/internal/index"
	"github.com/repoz/repoz/internal/peer"
	"github.com/repoz/repoz/internal/repo"
	"github.com/repoz/repoz/internal/scan"
	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

func (s *Server) internalOK(w http.ResponseWriter, r *http.Request) bool {
	secret := s.cfg.Internal.SharedSecret
	if secret == "" {
		writeErr(w, http.StatusForbidden, "secret interne non configuré")
		return false
	}
	got := r.Header.Get(peer.HeaderSecret)
	if subtle.ConstantTimeCompare([]byte(got), []byte(secret)) != 1 {
		writeErr(w, http.StatusUnauthorized, "secret interne refusé")
		return false
	}
	return true
}

func (s *Server) handleInternalStatus(w http.ResponseWriter, r *http.Request) {
	if !s.internalOK(w, r) {
		return
	}
	repos, err := s.store.ListRepositories(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	n := 0
	for _, rp := range repos {
		_, total, err := s.store.ListArtifacts(r.Context(), rp.ID, store.ArtifactListOptions{Limit: 1})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "erreur interne")
			return
		}
		n += total
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"instance":  s.cfg.Name,
		"repos":     len(repos),
		"artifacts": n,
	})
}

func (s *Server) handleInternalCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.internalOK(w, r) {
		return
	}
	repos, err := s.store.ListRepositories(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	items := make([]peer.Item, 0)
	for _, rp := range repos {
		arts, err := s.store.ListAllArtifacts(r.Context(), rp.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "erreur interne")
			return
		}
		for _, a := range arts {
			items = append(items, peer.Item{
				Repo:       rp.Name,
				Type:       rp.Type,
				Path:       a.RelPath(),
				Size:       a.Size,
				SHA256:     a.SHA256,
				UploadedAt: a.UploadedAt,
			})
		}
	}
	writeJSON(w, http.StatusOK, peer.Catalog{Instance: s.cfg.Name, Items: items})
}

func (s *Server) handleInternalGet(w http.ResponseWriter, r *http.Request) {
	if !s.internalOK(w, r) {
		return
	}
	rp, err := s.store.GetRepositoryByName(r.Context(), r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "dépôt introuvable")
		return
	}
	rc, art, err := s.openRel(r.Context(), *rp, r.PathValue("path"))
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "artefact introuvable")
			return
		}
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Checksum-SHA256", art.SHA256)
	_, _ = io.Copy(w, rc)
}

func (s *Server) handleInternalPut(w http.ResponseWriter, r *http.Request) {
	if !s.internalOK(w, r) {
		return
	}
	rp, err := s.store.GetRepositoryByName(r.Context(), r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "dépôt introuvable")
		return
	}
	rel := r.PathValue("path")
	art, err := s.storeLocal(r.Context(), *rp, rel, "peer:"+s.cfg.Name, r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), "peer", "artifact.receive", rp.Name+"/"+rel)
	s.notifyPeers(rp.Name, art.RelPath(), "upload")
	writeJSON(w, http.StatusCreated, map[string]any{"path": art.RelPath(), "sha256": art.SHA256, "size": art.Size})
}

func (s *Server) handleInternalDelete(w http.ResponseWriter, r *http.Request) {
	if !s.internalOK(w, r) {
		return
	}
	rp, err := s.store.GetRepositoryByName(r.Context(), r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "dépôt introuvable")
		return
	}
	// L'en-tête forwarded est déjà posé par le pair : on supprime localement.
	r.Header.Set(peer.HeaderForwarded, "1")
	if err := s.removeArtifact(r, *rp, r.PathValue("path")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleInternalNotify oublie le cache du catalogue et, si la réplication est active,
// rapatrie l'artefact annoncé par le pair.
func (s *Server) handleInternalNotify(w http.ResponseWriter, r *http.Request) {
	if !s.internalOK(w, r) {
		return
	}
	var notice peer.Notice
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&notice); err != nil {
		writeErr(w, http.StatusBadRequest, "notification invalide")
		return
	}
	notice.Repo = strings.TrimSpace(notice.Repo)
	notice.Path = strings.TrimSpace(notice.Path)
	notice.Instance = strings.TrimSpace(notice.Instance)
	if notice.Repo == "" || notice.Path == "" {
		writeErr(w, http.StatusBadRequest, "notification invalide")
		return
	}
	if _, _, err := storage.SplitPath(notice.Path); err != nil {
		writeErr(w, http.StatusBadRequest, "chemin invalide")
		return
	}
	s.invalidateCatalog()
	if s.cfg.Replication.Enabled && s.cfg.ReplicatesRepo(notice.Repo) && (notice.Action == "upload" || notice.Action == "restore") {
		if base := s.peerURL(notice.Instance); base != "" {
			go s.pullNotified(notice.Instance, base, notice)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) openRel(ctx context.Context, rp store.Repository, rel string) (io.ReadCloser, *store.Artifact, error) {
	rel = strings.TrimSuffix(strings.TrimSpace(rel), "/")
	h := s.repos.Get(rp.Type)
	rc, art, err := h.Open(ctx, rp, rel)
	if err == nil || !errors.Is(err, repo.ErrNotFound) || rel == "" {
		return rc, art, err
	}
	// Un paquet conda déposé à la racine est annoncé sous noarch/.
	if rp.Type == "conda" && strings.HasPrefix(rel, "noarch/") {
		if rc, art, err2 := h.Open(ctx, rp, strings.TrimPrefix(rel, "noarch/")); err2 == nil {
			return rc, art, nil
		}
	}
	return h.Open(ctx, rp, rel+"/index.html")
}

func (s *Server) storeLocal(ctx context.Context, rp store.Repository, rel, uploader string, body io.Reader) (*store.Artifact, error) {
	if _, _, err := storage.SplitPath(rel); err != nil {
		return nil, err
	}
	h := s.repos.Get(rp.Type)
	art, err := h.Upload(ctx, rp, rel, uploader, body)
	if err != nil {
		return nil, err
	}
	if rp.AntivirusEnabled && s.av != nil && !index.IsGenerated(rp.Type, rel) {
		p, err := s.files.AbsPath(rp.Name, art.RelPath())
		if err != nil {
			return nil, err
		}
		res, err := s.av.ScanFile(ctx, p, art.Size)
		if err != nil || !res.Clean {
			_ = h.Delete(ctx, rp, art.RelPath())
			if err != nil {
				return nil, fmt.Errorf("analyse antivirus: %w", err)
			}
			_ = s.store.AppendAudit(ctx, uploader, "scan.infected", rp.Name+"/"+art.RelPath()+": "+res.Threat)
			return nil, fmt.Errorf("fichier rejeté par l'antivirus: %s", res.Threat)
		}
	}
	if index.Supported(rp.Type) && rp.Type != "rpm" && !index.IsGenerated(rp.Type, rel) {
		if err := s.writeIndex(ctx, rp, uploader); err != nil {
			s.logger.Warn("génération d'index", "repo", rp.Name, "error", err)
		}
	}
	return art, nil
}

// upload stocke localement, ou transfère vers une instance spécialisée.
// Le second retour est le nom du pair destinataire quand le fichier n'est pas gardé ici.
func (s *Server) upload(r *http.Request, rp store.Repository, rel, uploader string, body io.Reader) (*store.Artifact, string, error) {
	if r.Header.Get(peer.HeaderForwarded) == "" && !s.cfg.HandlesType(rp.Type) {
		tmp, err := os.CreateTemp("", "repoz-fwd-*")
		if err != nil {
			return nil, "", err
		}
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}()
		if _, err := io.Copy(tmp, body); err != nil {
			return nil, "", err
		}
		name, err := s.forwardUpload(r.Context(), rp, rel, tmp)
		if err == nil {
			dir, file, splitErr := storage.SplitPath(rel)
			if splitErr != nil {
				return nil, name, splitErr
			}
			return &store.Artifact{RepositoryID: rp.ID, Path: dir, Filename: file}, name, nil
		}
		if !s.cfg.FallbackLocal() {
			return nil, "", fmt.Errorf("transfert vers une instance spécialisée: %w", err)
		}
		s.logger.Warn("spécialisation indisponible, stockage local", "repo", rp.Name, "error", err)
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return nil, "", err
		}
		body = tmp
	}
	art, err := s.storeLocal(r.Context(), rp, rel, uploader, body)
	if err == nil {
		s.notifyPeers(rp.Name, art.RelPath(), "upload")
	}
	return art, "", err
}

func (s *Server) forwardUpload(ctx context.Context, rp store.Repository, rel string, body io.ReadSeeker) (string, error) {
	targets := s.cfg.PeersFor(rp.Type)
	if len(targets) == 0 {
		return "", fmt.Errorf("aucun pair compétent pour le type %s", rp.Type)
	}
	var last error
	for _, target := range targets {
		if _, err := body.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		if err := s.peers.PutArtifact(ctx, target.URL, rp.Name, rel, body); err != nil {
			last = err
			s.logger.Warn("transfert refusé", "peer", target.Name, "error", err)
			continue
		}
		return target.Name, nil
	}
	if last == nil {
		last = fmt.Errorf("aucun pair")
	}
	return "", last
}

func (s *Server) removeArtifact(r *http.Request, rp store.Repository, rel string) error {
	if r.Header.Get(peer.HeaderForwarded) == "" && !s.cfg.HandlesType(rp.Type) {
		targets := s.cfg.PeersFor(rp.Type)
		var last error
		for _, target := range targets {
			if err := s.peers.DeleteArtifact(r.Context(), target.URL, rp.Name, rel); err != nil {
				last = err
				continue
			}
			return nil
		}
		if len(targets) > 0 && !s.cfg.FallbackLocal() {
			if last == nil {
				last = fmt.Errorf("aucun pair compétent")
			}
			return last
		}
	}
	if err := s.repos.Get(rp.Type).Delete(r.Context(), rp, rel); err != nil {
		return err
	}
	if index.Supported(rp.Type) && rp.Type != "rpm" && !index.IsGenerated(rp.Type, rel) {
		if err := s.writeIndex(r.Context(), rp, actorName(identityFrom(r))); err != nil {
			s.logger.Warn("génération d'index", "repo", rp.Name, "error", err)
		}
	}
	s.notifyPeers(rp.Name, rel, "delete")
	return nil
}

func (s *Server) writeIndex(ctx context.Context, rp store.Repository, actor string) error {
	if rp.Type == "rpm" {
		if err := s.files.EnsureRepo(rp.Name); err != nil {
			return err
		}
		if err := index.RebuildRPM(ctx, s.files.RepoDir(rp.Name)); err != nil {
			return err
		}
		_, err := scan.ScanRepository(ctx, s.store, s.files, nil, rp, actor)
		return err
	}
	arts, err := s.store.ListAllArtifacts(ctx, rp.ID)
	if err != nil {
		return err
	}
	var files map[string][]byte
	if rp.Type == "conda" {
		files, err = index.BuildConda(arts, func(rel string) (io.ReadCloser, error) {
			return s.files.Open(rp.Name, rel)
		})
	} else {
		files, err = index.Build(rp.Type, arts)
	}
	if err != nil {
		return err
	}
	h := s.repos.Get(rp.Type)
	for _, a := range arts {
		if index.IsGenerated(rp.Type, a.RelPath()) {
			if _, ok := files[a.RelPath()]; !ok {
				_ = h.Delete(ctx, rp, a.RelPath())
			}
		}
	}
	for rel, content := range files {
		if _, err := h.Upload(ctx, rp, rel, actor, bytes.NewReader(content)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) peerLocation(ctx context.Context, repoName, rel string) string {
	item, ok := s.remoteItem(ctx, repoName, rel)
	if !ok {
		return ""
	}
	return peer.PublicURL(item.BaseURL, repoName, item.Item.Path)
}

func (s *Server) remoteItem(ctx context.Context, repoName, rel string) (peer.Remote, bool) {
	rel = strings.TrimSuffix(rel, "/")
	for _, item := range s.remoteCatalog(ctx) {
		if item.Item.Repo != repoName {
			continue
		}
		if item.Item.Path == rel || item.Item.Path == rel+"/index.html" {
			return item, true
		}
	}
	return peer.Remote{}, false
}

// pullMissing rapatrie un artefact absent lorsque la réplication est active.
// Le second retour indique que le fichier est ensuite présent localement.
func (s *Server) pullMissing(ctx context.Context, repoName, rel string) bool {
	if !s.cfg.Replication.Enabled || !s.cfg.ReplicatesRepo(repoName) || s.cfg.Internal.SharedSecret == "" {
		return false
	}
	item, ok := s.remoteItem(ctx, repoName, rel)
	if !ok {
		return false
	}
	if err := s.pullItem(ctx, item.BaseURL, item.PeerName, item.Item); err != nil {
		s.logger.Warn("tirage d'artefact", "repo", repoName, "path", rel, "error", err)
		return false
	}
	rp, err := s.store.GetRepositoryByName(ctx, repoName)
	if err != nil {
		return false
	}
	dir, filename, err := storage.SplitPath(item.Item.Path)
	if err != nil {
		return false
	}
	art, err := s.store.GetArtifact(ctx, rp.ID, dir, filename)
	return err == nil && !art.Deleted()
}

func (s *Server) invalidateCatalog() {
	s.catalog.mu.Lock()
	s.catalog.at = time.Time{}
	s.catalog.items = nil
	s.catalog.mu.Unlock()
}

func (s *Server) peerURL(instance string) string {
	for _, p := range s.cfg.Peers {
		if p.Name == instance {
			return p.URL
		}
	}
	return ""
}

// notifyPeers prévient les autres instances sans retarder la réponse au client.
func (s *Server) notifyPeers(repoName, rel, action string) {
	if len(s.cfg.Peers) == 0 || s.cfg.Internal.SharedSecret == "" || repoName == "" || rel == "" {
		return
	}
	notice := peer.Notice{Instance: s.cfg.Name, Repo: repoName, Path: rel, Action: action}
	peers := append([]config.Peer(nil), s.cfg.Peers...)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		for _, p := range peers {
			if err := s.peers.Notify(ctx, p.URL, notice); err != nil {
				s.logger.Warn("notification pair", "peer", p.Name, "error", err)
			}
		}
	}()
}

func (s *Server) pullNotified(instance, base string, notice peer.Notice) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cat, err := s.peers.FetchCatalog(ctx, base)
	if err != nil {
		s.logger.Warn("catalogue après notification", "peer", instance, "error", err)
		return
	}
	for _, item := range cat.Items {
		if item.Repo == notice.Repo && item.Path == notice.Path {
			if err := s.pullItem(ctx, base, instance, item); err != nil {
				s.logger.Warn("tirage après notification", "repo", notice.Repo, "path", notice.Path, "error", err)
			}
			return
		}
	}
}

func (s *Server) remoteCatalog(ctx context.Context) []peer.Remote {
	s.catalog.mu.Lock()
	defer s.catalog.mu.Unlock()
	if time.Since(s.catalog.at) < 30*time.Second && !s.catalog.at.IsZero() {
		return s.catalog.items
	}
	var items []peer.Remote
	if s.cfg.Internal.SharedSecret != "" {
		for _, p := range s.cfg.Peers {
			cat, err := s.peers.FetchCatalog(ctx, p.URL)
			if err != nil {
				s.logger.Warn("catalogue pair", "peer", p.Name, "error", err)
				continue
			}
			for _, it := range cat.Items {
				items = append(items, peer.Remote{PeerName: p.Name, BaseURL: p.URL, Item: it})
			}
		}
	}
	s.catalog.at = time.Now()
	s.catalog.items = items
	return items
}

func (s *Server) replicateLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	s.runReplication(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.runReplication(ctx)
		}
	}
}

func (s *Server) runReplication(ctx context.Context) {
	if err := s.replicateOnce(ctx); err != nil {
		s.logger.Error("réplication", "error", err)
		return
	}
	s.logger.Info("réplication terminée")
}

// replicateOnce rapatrie les artefacts manquants ou plus récents depuis les pairs.
func (s *Server) replicateOnce(ctx context.Context) error {
	if s.cfg.Internal.SharedSecret == "" {
		return fmt.Errorf("secret interne absent")
	}
	var problems []string
	rpm := map[string]store.Repository{}
	for _, p := range s.cfg.Peers {
		cat, err := s.peers.FetchCatalog(ctx, p.URL)
		if err != nil {
			problems = append(problems, p.Name+": "+err.Error())
			continue
		}
		instance := cat.Instance
		if instance == "" {
			instance = p.Name
		}
		for _, item := range cat.Items {
			if !s.cfg.ReplicatesRepo(item.Repo) || index.IsGenerated(item.Type, item.Path) {
				continue
			}
			if err := s.pullItem(ctx, p.URL, instance, item); err != nil {
				problems = append(problems, item.Repo+"/"+item.Path+": "+err.Error())
				continue
			}
			if item.Type == "rpm" {
				if rp, err := s.store.GetRepositoryByName(ctx, item.Repo); err == nil {
					rpm[rp.Name] = *rp
				}
			}
		}
	}
	for _, rp := range rpm {
		if err := s.writeIndex(ctx, rp, "peer"); err != nil {
			problems = append(problems, rp.Name+": "+err.Error())
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

func (s *Server) pullItem(ctx context.Context, base, instance string, item peer.Item) error {
	rp, err := s.store.GetRepositoryByName(ctx, item.Repo)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if item.Type != "" && rp.Type != item.Type {
		return nil
	}
	dir, filename, err := storage.SplitPath(item.Path)
	if err != nil {
		return nil
	}
	existing, err := s.store.GetArtifact(ctx, rp.ID, dir, filename)
	if err == nil {
		if existing.Deleted() {
			if !item.UploadedAt.After(existing.DeletedAt) {
				return nil
			}
		} else if existing.SHA256 == item.SHA256 {
			return nil
		} else if !item.UploadedAt.After(existing.UploadedAt) {
			return nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	body, err := s.peers.GetArtifact(ctx, base, item.Repo, item.Path)
	if err != nil {
		return err
	}
	defer body.Close()
	art, err := s.storeLocal(ctx, *rp, item.Path, "peer:"+instance, body)
	if err != nil {
		return err
	}
	if !item.UploadedAt.IsZero() {
		art.UploadedAt = item.UploadedAt.UTC()
		if err := s.store.UpsertArtifact(ctx, art); err != nil {
			return err
		}
	}
	_ = s.store.AppendAudit(ctx, "peer:"+instance, "artifact.replicate", item.Repo+"/"+item.Path)
	return nil
}

func (s *Server) handleRegenIndex(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := s.requireRepo(w, r, "write")
	if !ok {
		return
	}
	if !index.Supported(rp.Type) {
		s.redirect(w, r, "/repos/"+rp.Name, "", "ce type de dépôt n'a pas d'index à générer")
		return
	}
	if err := s.writeIndex(r.Context(), *rp, actorName(identityFrom(r))); err != nil {
		s.redirect(w, r, "/repos/"+rp.Name, "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "index.generate", rp.Name)
	s.redirect(w, r, "/repos/"+rp.Name, "index régénéré", "")
}

type catalogRow struct {
	Instance string
	Repo     string
	Path     string
	Size     int64
	SHA256   string
	Href     string
	Remote   bool
}

func (s *Server) handleCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.requireUser(w, r) {
		return
	}
	visible, err := s.visibleRepos(r)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	allowed := map[string]struct{}{}
	for _, rv := range visible {
		allowed[rv.Repo.Name] = struct{}{}
	}
	var rows []catalogRow
	for _, rv := range visible {
		arts, err := s.store.ListAllArtifacts(r.Context(), rv.Repo.ID)
		if err != nil {
			http.Error(w, "erreur interne", http.StatusInternalServerError)
			return
		}
		for _, a := range arts {
			rows = append(rows, catalogRow{
				Instance: s.cfg.Name,
				Repo:     rv.Repo.Name,
				Path:     a.RelPath(),
				Size:     a.Size,
				SHA256:   a.SHA256,
				Href:     "/r/" + rv.Repo.Name + "/" + a.RelPath(),
			})
		}
	}
	id := identityFrom(r)
	for _, item := range s.remoteCatalog(r.Context()) {
		_, ok := allowed[item.Item.Repo]
		if !ok && (id == nil || !id.IsAdmin) {
			continue
		}
		rows = append(rows, catalogRow{
			Instance: item.PeerName,
			Repo:     item.Item.Repo,
			Path:     item.Item.Path,
			Size:     item.Item.Size,
			SHA256:   item.Item.SHA256,
			Href:     peer.PublicURL(item.BaseURL, item.Item.Repo, item.Item.Path),
			Remote:   true,
		})
	}
	s.render(w, r, "catalog", "Catalogue", map[string]any{"Rows": rows})
}
