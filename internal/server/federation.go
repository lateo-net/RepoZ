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
	"sort"
	"strconv"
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
	if secret != "" {
		got := r.Header.Get(peer.HeaderSecret)
		if subtle.ConstantTimeCompare([]byte(got), []byte(secret)) != 1 {
			writeErr(w, http.StatusUnauthorized, "secret interne refusé")
			return false
		}
		return true
	}
	// Sans secret, la CA et HTTPS suffisent, comme le prévoit l'architecture.
	if requestIsHTTPS(r, s) {
		return true
	}
	writeErr(w, http.StatusForbidden, "les appels internes exigent HTTPS ou un secret partagé")
	return false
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

// handleInternalAudit rend les dernières entrées du journal local à un pair authentifié.
func (s *Server) handleInternalAudit(w http.ResponseWriter, r *http.Request) {
	if !s.internalOK(w, r) {
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeErr(w, http.StatusBadRequest, "limite invalide")
			return
		}
		limit = n
	}
	if limit > 100 {
		limit = 100
	}
	entries, err := s.store.ListAudit(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	out := peer.AuditLog{Instance: s.cfg.Name, Entries: make([]peer.AuditEntry, 0, len(entries))}
	for _, e := range entries {
		out.Entries = append(out.Entries, peer.AuditEntry{
			ID: e.ID, At: e.At, Actor: e.Actor, Action: e.Action, Detail: e.Detail,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// auditView est une entrée du journal fédéré, identifiée par l'instance qui l'a écrite.
type auditView struct {
	Instance string
	At       time.Time
	Actor    string
	Action   string
	Detail   string
}

// federatedAudit lit le journal local et, à la demande, les journaux des pairs.
// Les entrées distantes ne sont pas recopiées en base. Un pair injoignable est signalé
// sans faire échouer la page : ses entrées récentes manquent alors.
func (s *Server) federatedAudit(ctx context.Context, limit int) ([]auditView, []string, error) {
	if limit <= 0 {
		limit = 50
	}
	local, err := s.store.ListAudit(ctx, limit)
	if err != nil {
		return nil, nil, err
	}
	out := make([]auditView, 0, len(local))
	for _, e := range local {
		out = append(out, auditView{
			Instance: s.cfg.Name, At: e.At, Actor: e.Actor, Action: e.Action, Detail: e.Detail,
		})
	}
	var problems []string
	for _, p := range s.cfg.Peers {
		peerCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		log, err := s.peers.FetchAudit(peerCtx, p.URL, limit)
		cancel()
		if err != nil {
			s.logger.Warn("journal pair", "peer", p.Name, "error", err)
			problems = append(problems, "Journal de "+p.Name+" indisponible.")
			continue
		}
		instance := p.Name
		if log.Instance != "" {
			instance = log.Instance
		}
		n := len(log.Entries)
		if n > limit {
			n = limit
		}
		for _, e := range log.Entries[:n] {
			out = append(out, auditView{
				Instance: instance, At: e.At, Actor: e.Actor, Action: e.Action, Detail: e.Detail,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].At.Equal(out[j].At) {
			if out[i].Instance == out[j].Instance {
				return out[i].Action < out[j].Action
			}
			return out[i].Instance < out[j].Instance
		}
		return out[i].At.After(out[j].At)
	})
	return out, problems, nil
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
	notice.Name = strings.TrimSpace(notice.Name)
	notice.Instance = strings.TrimSpace(notice.Instance)
	notice.Action = strings.TrimSpace(notice.Action)
	if notice.Action == "vuln.import" || notice.Action == "vuln.delete" {
		if cleanListName(notice.Name, "") == "" {
			writeErr(w, http.StatusBadRequest, "notification invalide")
			return
		}
		if base := s.peerURL(notice.Instance); base != "" {
			go s.pullVulnNotice(notice.Instance, base)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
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
	} else if rp, err := s.store.GetRepositoryByName(r.Context(), notice.Repo); err == nil && index.Supported(rp.Type) {
		go func() {
			if err := s.writeIndex(context.Background(), *rp, "peer"); err != nil {
				s.logger.Warn("index après notification", "repo", notice.Repo, "error", err)
			}
		}()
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
	if err := s.cacheDigests(ctx, rp, art); err != nil {
		s.logger.Warn("empreintes dérivées", "repo", rp.Name, "path", art.RelPath(), "error", err)
	}
	if index.Supported(rp.Type) && !index.IsGenerated(rp.Type, rel) {
		if err := s.writeIndex(ctx, rp, uploader); err != nil {
			s.logger.Warn("génération d'index", "repo", rp.Name, "error", err)
		}
	}
	return art, nil
}

// upload stocke localement, ou transfère vers une instance spécialisée.
// Le second retour est le nom du pair destinataire quand le fichier n'est pas gardé ici.
func (s *Server) upload(r *http.Request, rp store.Repository, rel, uploader string, body io.Reader) (*store.Artifact, string, error) {
	kind := config.TypeForPath(rp.Type, rel)
	pending := false
	if r.Header.Get(peer.HeaderForwarded) == "" && !s.cfg.HandlesType(kind) {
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
		name, err := s.forwardUpload(r.Context(), rp, kind, rel, tmp)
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
		pending = true
	}
	art, err := s.storeLocal(r.Context(), rp, rel, uploader, body)
	if err == nil {
		if pending {
			s.markPendingTransfer(r.Context(), art, kind)
		}
		s.notifyPeers(rp.Name, art.RelPath(), "upload")
	}
	return art, "", err
}

func (s *Server) forwardUpload(ctx context.Context, rp store.Repository, kind, rel string, body io.ReadSeeker) (string, error) {
	targets := s.cfg.PeersFor(kind)
	if len(targets) == 0 {
		return "", fmt.Errorf("aucun pair compétent pour le type %s", kind)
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
	kind := config.TypeForPath(rp.Type, rel)
	if r.Header.Get(peer.HeaderForwarded) == "" && !s.cfg.HandlesType(kind) {
		targets := s.cfg.PeersFor(kind)
		var last error
		for _, target := range targets {
			if err := s.peers.DeleteArtifact(r.Context(), target.URL, rp.Name, rel); err != nil {
				last = err
				continue
			}
			// Une copie locale issue d'un repli doit disparaître avec celle du pair.
			if err := s.repos.Get(rp.Type).Delete(r.Context(), rp, rel); err != nil && !errors.Is(err, repo.ErrNotFound) {
				return err
			}
			if index.Supported(rp.Type) && !index.IsGenerated(rp.Type, rel) {
				if err := s.writeIndex(r.Context(), rp, actorName(identityFrom(r))); err != nil {
					s.logger.Warn("génération d'index", "repo", rp.Name, "error", err)
				}
			}
			s.notifyPeers(rp.Name, rel, "delete")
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
	if index.Supported(rp.Type) && !index.IsGenerated(rp.Type, rel) {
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
	arts = s.withRemoteArtifacts(ctx, rp, arts)
	var files map[string][]byte
	if rp.Type == "conda" {
		files, err = index.BuildConda(arts, func(rel string) (io.ReadCloser, error) {
			return s.files.Open(rp.Name, rel)
		})
	} else if rp.Type == "deb" {
		files = index.BuildDeb(arts, time.Time{}, func(rel string) (io.ReadCloser, error) {
			return s.files.Open(rp.Name, rel)
		})
		if err := index.EnsureGPGHome(s.cfg.Signing.GPGHome); err != nil {
			return err
		}
		if err := index.SignDeb(files, s.cfg.Signing.GPGHome, s.cfg.Signing.GPGKey); err != nil {
			s.logger.Warn("signature Debian", "repo", rp.Name, "error", err)
		}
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

// withRemoteArtifacts ajoute les fichiers annoncés par les pairs et absents ici,
// pour que les index pip, Debian et conda présentent le catalogue fédéré.
func (s *Server) withRemoteArtifacts(ctx context.Context, rp store.Repository, arts []store.Artifact) []store.Artifact {
	seen := map[string]struct{}{}
	for _, a := range arts {
		seen[a.RelPath()] = struct{}{}
	}
	for _, item := range s.remoteCatalog(ctx) {
		if item.Item.Repo != rp.Name || index.IsGenerated(rp.Type, item.Item.Path) {
			continue
		}
		if _, ok := seen[item.Item.Path]; ok {
			continue
		}
		dir, file, err := storage.SplitPath(item.Item.Path)
		if err != nil {
			continue
		}
		arts = append(arts, store.Artifact{
			RepositoryID: rp.ID,
			Path:         dir,
			Filename:     file,
			Size:         item.Item.Size,
			SHA256:       item.Item.SHA256,
			UploadedAt:   item.Item.UploadedAt,
		})
		seen[item.Item.Path] = struct{}{}
	}
	return arts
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
	if !s.cfg.Replication.Enabled || !s.cfg.ReplicatesRepo(repoName) {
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
	if len(s.cfg.Peers) == 0 || repoName == "" || rel == "" {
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
	for _, p := range s.cfg.Peers {
		cat, err := s.peers.FetchCatalog(ctx, p.URL)
		if err != nil {
			s.logger.Warn("catalogue pair", "peer", p.Name, "error", err)
			_ = s.store.UpsertPeer(ctx, &store.PeerStatus{Name: p.Name, URL: p.URL, LastError: err.Error()})
			continue
		}
		_ = s.store.UpsertPeer(ctx, &store.PeerStatus{
			Name: p.Name, URL: p.URL, LastSeen: time.Now().UTC(), ArtifactCount: len(cat.Items),
		})
		for _, it := range cat.Items {
			items = append(items, peer.Remote{PeerName: p.Name, BaseURL: p.URL, Item: it})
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
	var problems []string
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
		}
	}
	repos, err := s.store.ListRepositories(ctx)
	if err != nil {
		return err
	}
	for _, rp := range repos {
		if !index.Supported(rp.Type) || !s.cfg.ReplicatesRepo(rp.Name) {
			continue
		}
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
			return fmt.Errorf("dépôt %s absent sur cette instance", item.Repo)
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
			_ = s.store.AppendAudit(ctx, "peer:"+instance, "replication.conflict",
				item.Repo+"/"+item.Path+" local="+existing.SHA256+" pair="+item.SHA256+" conservé")
			_ = s.store.UpsertReplication(ctx, &store.ReplicationStatus{
				PeerName: instance, Repo: item.Repo, Path: item.Path, SHA256: item.SHA256,
				Status: "conflict", Detail: "copie locale conservée",
			})
			return nil
		} else {
			_ = s.store.AppendAudit(ctx, "peer:"+instance, "replication.conflict",
				item.Repo+"/"+item.Path+" local="+existing.SHA256+" pair="+item.SHA256+" remplacé")
			_ = s.store.UpsertReplication(ctx, &store.ReplicationStatus{
				PeerName: instance, Repo: item.Repo, Path: item.Path, SHA256: item.SHA256,
				Status: "conflict", Detail: "copie du pair retenue",
			})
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
	if item.SHA256 != "" && art.SHA256 != item.SHA256 {
		_ = s.repos.Get(rp.Type).Delete(ctx, *rp, item.Path)
		return fmt.Errorf("empreinte reçue différente de celle du catalogue")
	}
	if !item.UploadedAt.IsZero() {
		art.UploadedAt = item.UploadedAt.UTC()
		if err := s.store.UpsertArtifact(ctx, art); err != nil {
			return err
		}
	}
	_ = s.store.AppendAudit(ctx, "peer:"+instance, "artifact.replicate", item.Repo+"/"+item.Path)
	_ = s.store.UpsertReplication(ctx, &store.ReplicationStatus{
		PeerName: instance, Repo: item.Repo, Path: item.Path, SHA256: art.SHA256, Status: "pulled",
	})
	return nil
}

func (s *Server) markPendingTransfer(ctx context.Context, art *store.Artifact, kind string) {
	if art == nil || art.ID == 0 {
		return
	}
	art.Metadata = `{"pending_transfer":true,"type":"` + kind + `"}`
	if err := s.store.UpsertArtifact(ctx, art); err != nil {
		s.logger.Warn("marquage de transfert", "path", art.RelPath(), "error", err)
	}
}

func pendingTransfer(meta string) bool {
	return strings.Contains(meta, `"pending_transfer":true`)
}

// retryPendingTransfers renvoie vers un pair compétent les fichiers gardés en repli local.
func (s *Server) retryPendingTransfers(ctx context.Context) {
	repos, err := s.store.ListRepositories(ctx)
	if err != nil {
		return
	}
	for _, rp := range repos {
		arts, err := s.store.ListAllArtifacts(ctx, rp.ID)
		if err != nil {
			continue
		}
		for _, art := range arts {
			if !pendingTransfer(art.Metadata) {
				continue
			}
			kind := config.TypeForPath(rp.Type, art.RelPath())
			if s.cfg.HandlesType(kind) {
				art.Metadata = "{}"
				_ = s.store.UpsertArtifact(ctx, &art)
				continue
			}
			rc, err := s.files.Open(rp.Name, art.RelPath())
			if err != nil {
				continue
			}
			tmp, err := os.CreateTemp("", "repoz-retry-*")
			if err != nil {
				_ = rc.Close()
				continue
			}
			_, copyErr := io.Copy(tmp, rc)
			_ = rc.Close()
			if copyErr != nil {
				_ = tmp.Close()
				_ = os.Remove(tmp.Name())
				continue
			}
			if _, err := tmp.Seek(0, io.SeekStart); err != nil {
				_ = tmp.Close()
				_ = os.Remove(tmp.Name())
				continue
			}
			name, err := s.forwardUpload(ctx, rp, kind, art.RelPath(), tmp)
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			if err != nil {
				s.logger.Warn("transfert différé", "repo", rp.Name, "path", art.RelPath(), "error", err)
				continue
			}
			if !s.cfg.Replication.Enabled {
				_ = s.repos.Get(rp.Type).Delete(ctx, rp, art.RelPath())
			} else {
				art.Metadata = "{}"
				_ = s.store.UpsertArtifact(ctx, &art)
			}
			s.notifyPeers(rp.Name, art.RelPath(), "upload")
			_ = s.store.AppendAudit(ctx, "system", "artifact.forward", rp.Name+"/"+art.RelPath()+" -> "+name)
		}
	}
}

func (s *Server) pendingLoop(ctx context.Context) {
	t := time.NewTicker(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.retryPendingTransfers(ctx)
		}
	}
}

// forwardScanned transfère les fichiers découverts sur le disque vers l'instance spécialisée.
func (s *Server) forwardScanned(ctx context.Context, found []string) {
	for _, item := range found {
		repoName, rel, ok := strings.Cut(item, "/")
		if !ok || rel == "" {
			continue
		}
		rp, err := s.store.GetRepositoryByName(ctx, repoName)
		if err != nil {
			continue
		}
		if index.IsGenerated(rp.Type, rel) {
			continue
		}
		kind := config.TypeForPath(rp.Type, rel)
		if s.cfg.HandlesType(kind) {
			continue
		}
		rc, err := s.files.Open(rp.Name, rel)
		if err != nil {
			continue
		}
		tmp, err := os.CreateTemp("", "repoz-scan-*")
		if err != nil {
			_ = rc.Close()
			continue
		}
		_, copyErr := io.Copy(tmp, rc)
		_ = rc.Close()
		if copyErr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			continue
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			continue
		}
		name, err := s.forwardUpload(ctx, *rp, kind, rel, tmp)
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		if err != nil {
			if s.cfg.FallbackLocal() {
				dir, file, splitErr := storage.SplitPath(rel)
				if splitErr == nil {
					if art, getErr := s.store.GetArtifact(ctx, rp.ID, dir, file); getErr == nil {
						s.markPendingTransfer(ctx, art, kind)
					}
				}
			}
			s.logger.Warn("transfert après scan", "repo", rp.Name, "path", rel, "error", err)
			continue
		}
		if !s.cfg.Replication.Enabled {
			_ = s.repos.Get(rp.Type).Delete(ctx, *rp, rel)
		}
		s.notifyPeers(rp.Name, rel, "upload")
		_ = s.store.AppendAudit(ctx, "system", "artifact.forward", rp.Name+"/"+rel+" -> "+name)
	}
}

// proxyFromPeer sert un artefact détenu par un pair, sans le conserver ici.
func (s *Server) proxyFromPeer(w http.ResponseWriter, r *http.Request, repoName, rel string) bool {
	item, ok := s.remoteItem(r.Context(), repoName, rel)
	if !ok {
		return false
	}
	body, err := s.peers.GetArtifact(r.Context(), item.BaseURL, repoName, item.Item.Path)
	if err != nil {
		s.logger.Warn("proxy pair", "repo", repoName, "path", rel, "error", err)
		return false
	}
	defer body.Close()
	w.Header().Set("Content-Type", contentTypeFor(item.Item.Path))
	if item.Item.Size > 0 {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", item.Item.Size))
	}
	if item.Item.SHA256 != "" {
		w.Header().Set("X-Checksum-SHA256", item.Item.SHA256)
	}
	_, _ = io.Copy(w, body)
	return true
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
		dup := false
		for _, row := range rows {
			if !row.Remote && row.Repo == item.Item.Repo && row.Path == item.Item.Path {
				dup = true
				break
			}
		}
		if dup {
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

func (s *Server) handleAPICatalog(w http.ResponseWriter, r *http.Request) {
	if identityFrom(r) == nil {
		writeErr(w, http.StatusUnauthorized, "authentification requise")
		return
	}
	visible, err := s.visibleRepos(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	allowed := map[string]struct{}{}
	for _, rv := range visible {
		allowed[rv.Repo.Name] = struct{}{}
	}
	type row struct {
		Instance string `json:"instance"`
		Repo     string `json:"repo"`
		Path     string `json:"path"`
		Size     int64  `json:"size"`
		SHA256   string `json:"sha256"`
		Remote   bool   `json:"remote"`
	}
	var rows []row
	seen := map[string]struct{}{}
	for _, rv := range visible {
		arts, err := s.store.ListAllArtifacts(r.Context(), rv.Repo.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "erreur interne")
			return
		}
		for _, a := range arts {
			rows = append(rows, row{Instance: s.cfg.Name, Repo: rv.Repo.Name, Path: a.RelPath(), Size: a.Size, SHA256: a.SHA256})
			seen[rv.Repo.Name+"/"+a.RelPath()] = struct{}{}
		}
	}
	id := identityFrom(r)
	for _, item := range s.remoteCatalog(r.Context()) {
		_, ok := allowed[item.Item.Repo]
		if !ok && (id == nil || !id.IsAdmin) {
			continue
		}
		if _, dup := seen[item.Item.Repo+"/"+item.Item.Path]; dup {
			continue
		}
		rows = append(rows, row{
			Instance: item.PeerName, Repo: item.Item.Repo, Path: item.Item.Path,
			Size: item.Item.Size, SHA256: item.Item.SHA256, Remote: true,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows})
}
