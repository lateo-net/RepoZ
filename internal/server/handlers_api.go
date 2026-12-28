package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/repoz/repoz/internal/authz"
	"github.com/repoz/repoz/internal/repo"
	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

func (s *Server) handleAPIMe(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	if id == nil {
		writeErr(w, http.StatusUnauthorized, "authentification requise")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":     id.Username,
		"display_name": id.DisplayName,
		"is_admin":     id.IsAdmin,
		"groups":       id.Groups,
		"source":       id.Source,
	})
}

func (s *Server) handleAPIListRepos(w http.ResponseWriter, r *http.Request) {
	if identityFrom(r) == nil {
		writeErr(w, http.StatusUnauthorized, "authentification requise")
		return
	}
	repos, err := s.visibleRepos(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	out := make([]map[string]any, 0, len(repos))
	for _, rv := range repos {
		out = append(out, map[string]any{
			"name":        rv.Repo.Name,
			"type":        rv.Repo.Type,
			"description": rv.Repo.Description,
			"public":      rv.Repo.IsPublic,
			"role":        rv.Role,
			"artifacts":   rv.Count,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"repositories": out})
}

func (s *Server) handleAPICreateRepo(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	if id == nil || !id.IsAdmin {
		writeErr(w, http.StatusForbidden, "réservé aux administrateurs")
		return
	}
	var body struct {
		Name        string `json:"name"`
		Type        string `json:"type"`
		Description string `json:"description"`
		Public      bool   `json:"public"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON invalide")
		return
	}
	if err := storage.ValidateRepoName(body.Name); err != nil || !repo.ValidType(body.Type) {
		writeErr(w, http.StatusBadRequest, "dépôt invalide")
		return
	}
	rp := &store.Repository{
		Name:             body.Name,
		Type:             body.Type,
		Description:      body.Description,
		IsPublic:         body.Public,
		AntivirusEnabled: true,
		CreatedBy:        id.Username,
	}
	if err := s.store.CreateRepository(r.Context(), rp); err != nil {
		writeErr(w, http.StatusConflict, "création impossible")
		return
	}
	if err := s.files.EnsureRepo(body.Name); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), id.Username, "repo.create", body.Name+" type="+body.Type)
	writeJSON(w, http.StatusCreated, map[string]any{"name": rp.Name, "type": rp.Type})
}

func (s *Server) handleAPIGetRepo(w http.ResponseWriter, r *http.Request) {
	rp, role, ok := s.requireRepo(w, r, authz.RoleRead)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":        rp.Name,
		"type":        rp.Type,
		"description": rp.Description,
		"public":      rp.IsPublic,
		"antivirus":   rp.AntivirusEnabled,
		"role":        role,
	})
}

func (s *Server) handleAPIDeleteRepo(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	if id == nil || !id.IsAdmin {
		writeErr(w, http.StatusForbidden, "réservé aux administrateurs")
		return
	}
	name := r.PathValue("name")
	rp, err := s.store.GetRepositoryByName(r.Context(), name)
	if err != nil {
		writeErr(w, http.StatusNotFound, "dépôt introuvable")
		return
	}
	if err := s.store.DeleteRepository(r.Context(), rp.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.files.RemoveRepo(name)
	_ = s.store.AppendAudit(r.Context(), id.Username, "repo.delete", name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAPIListArtifacts(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := s.requireRepo(w, r, authz.RoleRead)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	arts, total, err := s.store.ListArtifacts(r.Context(), rp.ID, store.ArtifactListOptions{
		Prefix: r.URL.Query().Get("prefix"),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "erreur interne")
		return
	}
	out := make([]map[string]any, 0, len(arts))
	for _, a := range arts {
		out = append(out, map[string]any{
			"path":        a.RelPath(),
			"size":        a.Size,
			"sha256":      a.SHA256,
			"uploader":    a.Uploader,
			"uploaded_at": a.UploadedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "artifacts": out})
}

func (s *Server) handleAPIPutArtifact(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := s.requireRepo(w, r, authz.RoleWrite)
	if !ok {
		return
	}
	rel := r.PathValue("path")
	id := identityFrom(r)
	art, forwarded, err := s.upload(r, *rp, rel, id.Username, r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if forwarded != "" {
		_ = s.store.AppendAudit(r.Context(), id.Username, "artifact.forward", rp.Name+"/"+rel+" -> "+forwarded)
		writeJSON(w, http.StatusCreated, map[string]any{"path": rel, "forwarded_to": forwarded})
		return
	}
	_ = s.store.AppendAudit(r.Context(), id.Username, "artifact.upload", rp.Name+"/"+rel)
	writeJSON(w, http.StatusCreated, map[string]any{
		"path":   art.RelPath(),
		"size":   art.Size,
		"sha256": art.SHA256,
	})
}

func (s *Server) handleAPIDeleteArtifact(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := s.requireRepo(w, r, authz.RoleWrite)
	if !ok {
		return
	}
	rel := r.PathValue("path")
	if err := s.removeArtifact(r, *rp, rel); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "artifact.delete", rp.Name+"/"+rel)
	w.WriteHeader(http.StatusNoContent)
}

func decodeJSON(r *http.Request, dest any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dest)
}
