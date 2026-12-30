package server

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/repoz/repoz/internal/auth"
	"github.com/repoz/repoz/internal/authz"
	"github.com/repoz/repoz/internal/index"
	"github.com/repoz/repoz/internal/repo"
	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

type repoView struct {
	Repo  store.Repository
	Role  string
	Count int
}

func (s *Server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	if identityFrom(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	csrf, err := s.issueLoginCSRF(w, r)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	v := view{Title: "Connexion", CSRF: csrf, Error: r.URL.Query().Get("err")}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, "login", v); err != nil {
		s.logger.Error("template", "error", err)
	}
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	if s.loginBlocked(r) {
		_ = s.store.AppendAudit(r.Context(), username, "auth.login_failed", "trop de tentatives")
		s.redirect(w, r, "/login", "", "trop de tentatives, réessayez plus tard")
		return
	}
	u, err := s.store.GetUserByUsername(r.Context(), username)
	if err != nil || u.Source != "local" || !auth.CheckPassword(u.PasswordHash, password) {
		s.loginFailed(r)
		_ = s.store.AppendAudit(r.Context(), username, "auth.login_failed", "identifiants invalides")
		s.redirect(w, r, "/login", "", "identifiants invalides")
		return
	}
	s.loginSucceeded(r)
	groups, err := s.store.UserGroupNames(r.Context(), u.ID)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	id := userIdentity(u, groups, false, nil)
	if err := s.setSession(w, r, id); err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	_ = s.store.AppendAudit(r.Context(), u.Username, "auth.login", "local")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if id := identityFrom(r); id != nil {
		_ = s.store.AppendAudit(r.Context(), id.Username, "auth.logout", "")
	}
	s.clearSession(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.requireUser(w, r) {
		return
	}
	repos, err := s.visibleRepos(r)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	s.render(w, r, "dashboard", "Tableau de bord", map[string]any{"Repos": repos})
}

func (s *Server) handleRepoList(w http.ResponseWriter, r *http.Request) {
	if !s.requireUser(w, r) {
		return
	}
	repos, err := s.visibleRepos(r)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	s.render(w, r, "repos", "Dépôts", map[string]any{"Repos": repos})
}

func (s *Server) handleRepo(w http.ResponseWriter, r *http.Request) {
	repo, role, ok := s.requireRepo(w, r, authz.RoleRead)
	if !ok {
		return
	}
	limit := 50
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	arts, total, err := s.store.ListArtifacts(r.Context(), repo.ID, store.ArtifactListOptions{Limit: limit, Offset: offset})
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	var perms []store.Permission
	if authz.Allows(role, authz.RoleAdmin) {
		perms, err = s.store.ListPermissions(r.Context(), repo.ID)
		if err != nil {
			http.Error(w, "erreur interne", http.StatusInternalServerError)
			return
		}
	}
	scans, err := s.store.ListScans(r.Context(), repo.ID, 20)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	artifactScans, err := s.store.LatestArtifactScans(r.Context(), repo.ID)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	var trash []store.Artifact
	if authz.Allows(role, authz.RoleWrite) {
		trash, err = s.store.ListDeletedArtifacts(r.Context(), repo.ID)
		if err != nil {
			http.Error(w, "erreur interne", http.StatusInternalServerError)
			return
		}
	}
	s.render(w, r, "repo", repo.Name, map[string]any{
		"Repo":          repo,
		"Artifacts":     arts,
		"Total":         total,
		"Offset":        offset,
		"Limit":         limit,
		"Role":          role,
		"Perms":         perms,
		"CanWrite":      authz.Allows(role, authz.RoleWrite),
		"CanAdmin":      authz.Allows(role, authz.RoleAdmin),
		"Indexable":     index.Supported(repo.Type),
		"DebSigned":     repo.Type == "deb" && s.cfg.Signing.GPGKey != "",
		"Scans":         scans,
		"ArtifactScans": artifactScans,
		"Trash":         trash,
	})
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	repo, _, ok := s.requireRepo(w, r, authz.RoleWrite)
	if !ok {
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		s.redirect(w, r, "/repos/"+repo.Name, "", "envoi invalide")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		s.redirect(w, r, "/repos/"+repo.Name, "", "fichier manquant")
		return
	}
	defer file.Close()

	rel := strings.TrimSpace(r.FormValue("path"))
	if rel == "" || strings.HasSuffix(rel, "/") {
		rel += sanitizeFilename(hdr.Filename)
	}
	id := identityFrom(r)
	_, forwarded, err := s.upload(r, *repo, rel, id.Username, file)
	if err != nil {
		s.redirect(w, r, "/repos/"+repo.Name, "", err.Error())
		return
	}
	if forwarded != "" {
		_ = s.store.AppendAudit(r.Context(), id.Username, "artifact.forward", repo.Name+"/"+rel+" -> "+forwarded)
		s.redirect(w, r, "/repos/"+repo.Name, "fichier transféré vers "+forwarded, "")
		return
	}
	_ = s.store.AppendAudit(r.Context(), id.Username, "artifact.upload", repo.Name+"/"+rel)
	s.redirect(w, r, "/repos/"+repo.Name, "fichier déposé", "")
}

func (s *Server) handleDeleteArtifact(w http.ResponseWriter, r *http.Request) {
	repo, _, ok := s.requireRepo(w, r, authz.RoleWrite)
	if !ok {
		return
	}
	rel := r.FormValue("path")
	if err := s.removeArtifact(r, *repo, rel); err != nil {
		s.redirect(w, r, "/repos/"+repo.Name, "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "artifact.delete", repo.Name+"/"+rel)
	s.redirect(w, r, "/repos/"+repo.Name, "fichier placé dans la corbeille", "")
}

func (s *Server) handleRestoreArtifact(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := s.requireRepo(w, r, authz.RoleWrite)
	if !ok {
		return
	}
	rel := r.FormValue("path")
	dir, filename, err := storage.SplitPath(rel)
	if err != nil {
		s.redirect(w, r, "/repos/"+rp.Name, "", err.Error())
		return
	}
	art, err := s.store.GetArtifact(r.Context(), rp.ID, dir, filename)
	if err != nil || !art.Deleted() {
		s.redirect(w, r, "/repos/"+rp.Name, "", "artefact absent de la corbeille")
		return
	}
	if err := s.files.RestoreFromTrash(rp.Name, art.RelPath(), art.ID); err != nil {
		s.redirect(w, r, "/repos/"+rp.Name, "", err.Error())
		return
	}
	if err := s.store.RestoreArtifact(r.Context(), rp.ID, dir, filename); err != nil {
		s.redirect(w, r, "/repos/"+rp.Name, "", err.Error())
		return
	}
	if index.Supported(rp.Type) && !index.IsGenerated(rp.Type, rel) {
		if err := s.writeIndex(r.Context(), *rp, actorName(identityFrom(r))); err != nil {
			s.logger.Warn("génération d'index", "repo", rp.Name, "error", err)
		}
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "artifact.restore", rp.Name+"/"+rel)
	s.notifyPeers(rp.Name, rel, "restore")
	s.redirect(w, r, "/repos/"+rp.Name, "fichier restauré", "")
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := s.requireRepo(w, r, authz.RoleRead)
	if !ok {
		return
	}
	rel := r.PathValue("path")
	if s.servePackageMeta(w, r, rp, rel) {
		return
	}
	rc, art, err := s.openRel(r.Context(), *rp, rel)
	if err != nil && errors.Is(err, repo.ErrNotFound) && s.pullMissing(r.Context(), rp.Name, rel) {
		rc, art, err = s.openRel(r.Context(), *rp, rel)
	}
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			if s.proxyFromPeer(w, r, rp.Name, rel) {
				return
			}
			if loc := s.peerLocation(r.Context(), rp.Name, rel); loc != "" {
				http.Redirect(w, r, loc, http.StatusFound)
				return
			}
			http.NotFound(w, r)
			return
		}
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	defer rc.Close()
	ct := contentTypeFor(art.Filename)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.FormatInt(art.Size, 10))
	w.Header().Set("X-Checksum-SHA256", art.SHA256)
	if strings.HasPrefix(ct, "text/") {
		w.Header().Set("Content-Disposition", "inline")
	} else {
		w.Header().Set("Content-Disposition", "attachment; filename=\""+art.Filename+"\"")
	}
	_, _ = io.Copy(w, rc)
}

func (s *Server) handleACLAdd(w http.ResponseWriter, r *http.Request) {
	repo, _, ok := s.requireRepo(w, r, authz.RoleAdmin)
	if !ok {
		return
	}
	p := &store.Permission{
		RepositoryID:  repo.ID,
		PrincipalType: r.FormValue("principal_type"),
		PrincipalName: strings.TrimSpace(r.FormValue("principal_name")),
		Role:          r.FormValue("role"),
	}
	if (p.PrincipalType != "user" && p.PrincipalType != "group") || p.PrincipalName == "" || !validRole(p.Role) {
		s.redirect(w, r, "/repos/"+repo.Name, "", "ACL invalide")
		return
	}
	if err := s.store.UpsertPermission(r.Context(), p); err != nil {
		s.redirect(w, r, "/repos/"+repo.Name, "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "acl.upsert", repo.Name+" "+p.PrincipalType+":"+p.PrincipalName+"="+p.Role)
	s.redirect(w, r, "/repos/"+repo.Name, "droit enregistré", "")
}

func (s *Server) handleACLDelete(w http.ResponseWriter, r *http.Request) {
	repo, _, ok := s.requireRepo(w, r, authz.RoleAdmin)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	perms, err := s.store.ListPermissions(r.Context(), repo.ID)
	if err != nil {
		s.redirect(w, r, "/repos/"+repo.Name, "", err.Error())
		return
	}
	owned := false
	for _, p := range perms {
		if p.ID == id {
			owned = true
			break
		}
	}
	if !owned {
		s.redirect(w, r, "/repos/"+repo.Name, "", "droit introuvable sur ce dépôt")
		return
	}
	if err := s.store.DeletePermission(r.Context(), id); err != nil {
		s.redirect(w, r, "/repos/"+repo.Name, "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "acl.delete", repo.Name+"#"+strconv.FormatInt(id, 10))
	s.redirect(w, r, "/repos/"+repo.Name, "droit retiré", "")
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	if !s.requireUser(w, r) {
		return
	}
	id := identityFrom(r)
	tokens, err := s.store.ListTokensByUser(r.Context(), id.UserID)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	s.render(w, r, "account", "Compte", map[string]any{"Tokens": tokens})
}

func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	if !s.requireUser(w, r) {
		return
	}
	id := identityFrom(r)
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		s.redirect(w, r, "/account", "", "nom de jeton requis")
		return
	}
	var repoID *int64
	if rn := strings.TrimSpace(r.FormValue("repository")); rn != "" {
		rp, err := s.store.GetRepositoryByName(r.Context(), rn)
		if err != nil {
			s.redirect(w, r, "/account", "", "dépôt inconnu")
			return
		}
		role, err := s.authz.Role(r.Context(), id, rp)
		if err != nil || !authz.Allows(role, authz.RoleRead) {
			s.redirect(w, r, "/account", "", "dépôt inaccessible")
			return
		}
		repoID = &rp.ID
	}
	var expires *time.Time
	if raw := strings.TrimSpace(r.FormValue("expires")); raw != "" {
		when, err := time.Parse("2006-01-02", raw)
		if err != nil {
			s.redirect(w, r, "/account", "", "date d'expiration invalide")
			return
		}
		// La date saisie reste valable jusqu'à la fin de ce jour, en UTC.
		end := when.UTC().Add(24*time.Hour - time.Second)
		if !end.After(time.Now()) {
			s.redirect(w, r, "/account", "", "la date d'expiration est déjà passée")
			return
		}
		expires = &end
	}
	plain, hash, err := auth.NewToken()
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	tok := &store.Token{UserID: id.UserID, Name: name, TokenHash: hash, RepositoryID: repoID, ExpiresAt: expires}
	if err := s.store.CreateToken(r.Context(), tok); err != nil {
		s.redirect(w, r, "/account", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), id.Username, "token.create", name)
	tokens, err := s.store.ListTokensByUser(r.Context(), id.UserID)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	// Le secret n'est rendu que dans cette réponse, jamais dans l'URL.
	s.renderView(w, r, "account", "Compte", map[string]any{"Tokens": tokens}, "jeton (copiez-le maintenant) : "+plain, "")
}

func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	if !s.requireUser(w, r) {
		return
	}
	id := identityFrom(r)
	if id.Source != "local" {
		s.redirect(w, r, "/account", "", "le mot de passe d'un compte SSO se change dans l'annuaire")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), id.UserID)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	current := r.FormValue("current")
	next := r.FormValue("password")
	confirm := r.FormValue("confirm")
	if !auth.CheckPassword(u.PasswordHash, current) {
		s.redirect(w, r, "/account", "", "mot de passe actuel incorrect")
		return
	}
	if len(next) < 8 {
		s.redirect(w, r, "/account", "", "le nouveau mot de passe doit contenir au moins 8 caractères")
		return
	}
	if next != confirm {
		s.redirect(w, r, "/account", "", "la confirmation ne correspond pas")
		return
	}
	hash, err := auth.HashPassword(next)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	u.PasswordHash = hash
	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		s.redirect(w, r, "/account", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), id.Username, "auth.password", "")
	s.redirect(w, r, "/account", "mot de passe modifié", "")
}

func (s *Server) handleTokenDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireUser(w, r) {
		return
	}
	id := identityFrom(r)
	tid, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	if err := s.store.DeleteToken(r.Context(), tid, id.UserID); err != nil {
		s.redirect(w, r, "/account", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), id.Username, "token.delete", strconv.FormatInt(tid, 10))
	s.redirect(w, r, "/account", "jeton révoqué", "")
}

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	repos, err := s.store.ListRepositories(r.Context())
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	audit, auditErrors, err := s.federatedAudit(r.Context(), 50)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	lists, err := s.store.ListVulnLists(r.Context())
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	jobs, err := s.store.ListJobs(r.Context(), 20)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	groups, err := s.store.ListGroups(r.Context())
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	var detections []store.AuditEntry
	if s.cfg.Antivirus.NotifyAdmin {
		detections, err = s.store.ListAuditByAction(r.Context(), "scan.infected", 10)
		if err != nil {
			http.Error(w, "erreur interne", http.StatusInternalServerError)
			return
		}
	}
	conflicts, err := s.store.ListAuditByAction(r.Context(), "replication.conflict", 10)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	peerStatus, err := s.store.ListPeers(r.Context())
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	replStatus, err := s.store.ListReplication(r.Context(), 20)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	running := false
	for _, job := range jobs {
		if job.Status == "queued" || job.Status == "running" {
			running = true
			break
		}
	}
	s.render(w, r, "admin", "Administration", map[string]any{
		"Repos":       repos,
		"Users":       users,
		"Audit":       audit,
		"AuditErrors": auditErrors,
		"Types":       repo.KnownTypes,
		"VulnLists":   lists,
		"Jobs":        jobs,
		"JobRunning":  running,
		"Refresh":     running,
		"Groups":      groups,
		"Peers":       s.cfg.Peers,
		"PeerStatus":  peerStatus,
		"Replication": replStatus,
		"Config":      s.cfg.RedactedCopy(),
		"NotifyAdmin": s.cfg.Antivirus.NotifyAdmin,
		"Detections":  detections,
		"Conflicts":   conflicts,
	})
}

func (s *Server) handleAdminCreateRepo(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	typ := r.FormValue("type")
	if err := storage.ValidateRepoName(name); err != nil || !repo.ValidType(typ) {
		s.redirect(w, r, "/admin", "", "dépôt invalide")
		return
	}
	rp := &store.Repository{
		Name:             name,
		Type:             typ,
		Description:      strings.TrimSpace(r.FormValue("description")),
		IsPublic:         r.FormValue("public") == "1",
		AntivirusEnabled: true,
		CreatedBy:        actorName(identityFrom(r)),
	}
	if err := s.store.CreateRepository(r.Context(), rp); err != nil {
		s.redirect(w, r, "/admin", "", "création impossible (nom déjà utilisé ?)")
		return
	}
	if err := s.files.EnsureRepo(name); err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), rp.CreatedBy, "repo.create", name+" type="+typ)
	s.redirect(w, r, "/admin", "dépôt créé", "")
}

func (s *Server) handleAdminUpdateRepo(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	name := r.FormValue("name")
	rp, err := s.store.GetRepositoryByName(r.Context(), name)
	if err != nil {
		s.redirect(w, r, "/admin", "", "dépôt introuvable")
		return
	}
	rp.Description = r.FormValue("description")
	if t := r.FormValue("type"); repo.ValidType(t) {
		rp.Type = t
	}
	rp.IsPublic = r.FormValue("public") == "1"
	rp.AntivirusEnabled = r.FormValue("antivirus") == "1"
	if err := s.store.UpdateRepository(r.Context(), rp); err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "repo.update", name)
	s.redirect(w, r, "/admin", "dépôt mis à jour", "")
}

func (s *Server) handleAdminDeleteRepo(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	name := r.FormValue("name")
	rp, err := s.store.GetRepositoryByName(r.Context(), name)
	if err != nil {
		s.redirect(w, r, "/admin", "", "dépôt introuvable")
		return
	}
	if err := s.store.DeleteRepository(r.Context(), rp.ID); err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	_ = s.files.RemoveRepo(name)
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "repo.delete", name)
	s.redirect(w, r, "/admin", "dépôt supprimé", "")
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	if username == "" || len(password) < 8 {
		s.redirect(w, r, "/admin", "", "nom requis et mot de passe d'au moins 8 caractères")
		return
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	u := &store.User{
		Username:     username,
		DisplayName:  strings.TrimSpace(r.FormValue("display_name")),
		IsAdmin:      r.FormValue("is_admin") == "1",
		Source:       "local",
		PasswordHash: hash,
	}
	if u.DisplayName == "" {
		u.DisplayName = username
	}
	if err := s.store.CreateUser(r.Context(), u); err != nil {
		s.redirect(w, r, "/admin", "", "création impossible")
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "user.create", username)
	s.redirect(w, r, "/admin", "compte créé", "")
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		s.redirect(w, r, "/admin", "", "compte introuvable")
		return
	}
	if identityFrom(r).UserID == u.ID {
		s.redirect(w, r, "/admin", "", "vous ne pouvez pas supprimer votre propre compte")
		return
	}
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		s.redirect(w, r, "/admin", "", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "user.delete", u.Username)
	s.redirect(w, r, "/admin", "compte supprimé", "")
}

func (s *Server) requireUser(w http.ResponseWriter, r *http.Request) bool {
	if identityFrom(r) == nil {
		if wantsJSON(r) {
			writeErr(w, http.StatusUnauthorized, "authentification requise")
			return false
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return false
	}
	return true
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	id := identityFrom(r)
	if id == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return false
	}
	if !id.IsAdmin {
		http.Error(w, "réservé aux administrateurs", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) requireRepo(w http.ResponseWriter, r *http.Request, need string) (*store.Repository, string, bool) {
	name := r.PathValue("name")
	rp, err := s.store.GetRepositoryByName(r.Context(), name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return nil, "", false
		}
		if wantsJSON(r) {
			writeErr(w, http.StatusInternalServerError, "erreur interne")
		} else {
			http.Error(w, "erreur interne", http.StatusInternalServerError)
		}
		return nil, "", false
	}
	role, err := s.authz.Role(r.Context(), identityFrom(r), rp)
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return nil, "", false
	}
	if !authz.Allows(role, need) {
		if identityFrom(r) == nil && need != "" {
			// Les clients de paquets et l'API attendent 401, pas la page de connexion.
			if wantsJSON(r) || strings.HasPrefix(r.URL.Path, "/r/") {
				w.Header().Set("WWW-Authenticate", `Basic realm="RepoZ"`)
				if wantsJSON(r) {
					writeErr(w, http.StatusUnauthorized, "authentification requise")
				} else {
					http.Error(w, "authentification requise", http.StatusUnauthorized)
				}
				return nil, "", false
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return nil, "", false
		}
		if wantsJSON(r) {
			writeErr(w, http.StatusForbidden, "accès refusé")
		} else {
			http.Error(w, "accès refusé", http.StatusForbidden)
		}
		return nil, "", false
	}
	return rp, role, true
}

func (s *Server) visibleRepos(r *http.Request) ([]repoView, error) {
	all, err := s.store.ListRepositories(r.Context())
	if err != nil {
		return nil, err
	}
	id := identityFrom(r)
	var out []repoView
	for _, rp := range all {
		role, err := s.authz.Role(r.Context(), id, &rp)
		if err != nil {
			return nil, err
		}
		if role == "" {
			continue
		}
		_, total, err := s.store.ListArtifacts(r.Context(), rp.ID, store.ArtifactListOptions{Limit: 1})
		if err != nil {
			return nil, err
		}
		out = append(out, repoView{Repo: rp, Role: role, Count: total})
	}
	return out, nil
}

func validRole(role string) bool {
	return role == authz.RoleRead || role == authz.RoleWrite || role == authz.RoleAdmin
}

func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		return "fichier"
	}
	return name
}
