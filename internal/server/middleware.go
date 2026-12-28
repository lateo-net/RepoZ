package server

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/repoz/repoz/internal/auth"
	"github.com/repoz/repoz/internal/s3"
	"github.com/repoz/repoz/internal/store"
)

type ctxKey struct{}

func withIdentity(ctx context.Context, id *auth.Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

func identityFrom(r *http.Request) *auth.Identity {
	id, _ := r.Context().Value(ctxKey{}).(*auth.Identity)
	return id
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(ww, r)
		s.logger.LogAttrs(r.Context(), slog.LevelInfo, "http",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", ww.status),
			slog.Duration("dur", time.Since(start)),
		)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// authenticate charge l'identité : jeton Bearer, cookie de session, puis en-têtes SSO.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := s.identityFromBearer(r)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "jeton invalide")
			return
		}
		if id == nil {
			id, err = s.identityFromBasic(r)
			if err != nil {
				w.Header().Set("WWW-Authenticate", `Basic realm="RepoZ"`)
				http.Error(w, "authentification refusée", http.StatusUnauthorized)
				return
			}
		}
		if id == nil && strings.HasPrefix(r.URL.Path, "/s3") && s3.Signed(r) {
			id, err = s.identityFromS3(r)
			if err != nil {
				s3AuthError(w, err)
				return
			}
		}
		if id == nil {
			id = s.identityFromCookie(r)
		}
		if id == nil {
			id, err = s.identityFromHeaders(r)
			if err != nil {
				s.logger.Warn("provisionnement SSO", "error", err)
			}
			if id != nil {
				if err := s.setSession(w, id); err != nil {
					s.logger.Error("session SSO", "error", err)
				}
			}
		}
		if id != nil {
			r = r.WithContext(withIdentity(r.Context(), id))
		}

		if needsCSRF(r) && !s.validCSRF(r) {
			if wantsJSON(r) {
				writeErr(w, http.StatusForbidden, "jeton CSRF invalide")
				return
			}
			http.Error(w, "jeton CSRF invalide", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func needsCSRF(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") || strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/s3") {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/internal/") {
		return false
	}
	// Les appels API sans cookie de session (non authentifiés) sont rejetés plus loin.
	if strings.HasPrefix(r.URL.Path, "/api/") && identityFrom(r) == nil {
		return false
	}
	return true
}

func (s *Server) validCSRF(r *http.Request) bool {
	// Ne pas lire le corps si ce n'est pas un formulaire : un PUT brut ou un JSON
	// serait sinon consommé avant le handler.
	got := r.Header.Get("X-CSRF-Token")
	ct := r.Header.Get("Content-Type")
	if got == "" && strings.HasPrefix(ct, "multipart/") {
		// ParseForm ne lit pas le corps multipart ; il faut ParseMultipartForm.
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			return false
		}
		got = r.FormValue("csrf")
	} else if got == "" && strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			return false
		}
		got = r.FormValue("csrf")
	}
	id := identityFrom(r)
	if id != nil && id.CSRF != "" {
		return subtle.ConstantTimeCompare([]byte(id.CSRF), []byte(got)) == 1
	}
	c, err := r.Cookie("repoz_csrf")
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(got)) == 1
}

func (s *Server) identityFromCookie(r *http.Request) *auth.Identity {
	c, err := r.Cookie(auth.CookieName)
	if err != nil {
		return nil
	}
	id, err := s.sessions.Verify(c.Value)
	if err != nil {
		return nil
	}
	return id
}

func (s *Server) identityFromBearer(r *http.Request) (*auth.Identity, error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return nil, nil
	}
	raw := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	if raw == "" {
		return nil, errors.New("vide")
	}
	tok, err := s.store.GetTokenByHash(r.Context(), auth.HashToken(raw))
	if err != nil {
		return nil, err
	}
	if tok.ExpiresAt != nil && time.Now().After(*tok.ExpiresAt) {
		return nil, errors.New("expiré")
	}
	u, err := s.store.GetUserByID(r.Context(), tok.UserID)
	if err != nil {
		return nil, err
	}
	groups, err := s.store.UserGroupNames(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}
	return userIdentity(u, groups, true, tok.RepositoryID), nil
}

// identityFromBasic accepte un compte local, ou un jeton d'API comme mot de passe.
// Les clients de paquets (pip, npm, conda, cargo, nuget) envoient souvent cet en-tête.
func (s *Server) identityFromBasic(r *http.Request) (*auth.Identity, error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Basic ") {
		return nil, nil
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		return nil, errors.New("basic invalide")
	}
	if u, err := s.store.GetUserByUsername(r.Context(), user); err == nil && u.Source == "local" && auth.CheckPassword(u.PasswordHash, pass) {
		groups, err := s.store.UserGroupNames(r.Context(), u.ID)
		if err != nil {
			return nil, err
		}
		return userIdentity(u, groups, false, nil), nil
	}
	secret := pass
	if secret == "" {
		secret = user
	}
	if secret == "" {
		return nil, errors.New("identifiants invalides")
	}
	tok, err := s.store.GetTokenByHash(r.Context(), auth.HashToken(secret))
	if err != nil {
		return nil, errors.New("identifiants invalides")
	}
	if tok.ExpiresAt != nil && time.Now().After(*tok.ExpiresAt) {
		return nil, errors.New("jeton expiré")
	}
	u, err := s.store.GetUserByID(r.Context(), tok.UserID)
	if err != nil {
		return nil, err
	}
	groups, err := s.store.UserGroupNames(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}
	return userIdentity(u, groups, true, tok.RepositoryID), nil
}

// identityFromS3 vérifie la signature v4 et charge l'utilisateur associé à la clé.
func (s *Server) identityFromS3(r *http.Request) (*auth.Identity, error) {
	if err := s3.Verify(r, s.cfg.S3.AccessKey, s.cfg.S3.SecretKey, time.Now()); err != nil {
		return nil, err
	}
	user := s.cfg.S3.User
	if user == "" {
		user = s.cfg.Bootstrap.Username
	}
	u, err := s.store.GetUserByUsername(r.Context(), user)
	if err != nil {
		return nil, &s3.Error{Status: http.StatusForbidden, Code: "InvalidAccessKeyId", Message: "utilisateur S3 inconnu"}
	}
	groups, err := s.store.UserGroupNames(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}
	return userIdentity(u, groups, false, nil), nil
}

// identityFromHeaders provisionne (ou retrouve) un utilisateur à partir des en-têtes du reverse proxy.
func (s *Server) identityFromHeaders(r *http.Request) (*auth.Identity, error) {
	if !s.cfg.Auth.TrustHeaders {
		return nil, nil
	}
	username := strings.TrimSpace(r.Header.Get(s.cfg.Auth.HeaderUser))
	if username == "" {
		return nil, nil
	}
	// Principal Kerberos user@REALM → nom court, aligné sur sAMAccountName.
	if i := strings.IndexByte(username, '@'); i > 0 {
		username = username[:i]
	}
	groups := auth.ParseGroups(r.Header.Get(s.cfg.Auth.HeaderGroups))

	u, err := s.store.GetUserByUsername(r.Context(), username)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if u != nil && u.Source == "local" {
		// Les comptes locaux ne sont pas ouverts par un simple en-tête.
		return nil, nil
	}

	isAdmin := auth.InGroups(groups, s.cfg.Auth.ADAdminGroups)
	allowed := isAdmin || len(s.cfg.Auth.ADUserGroups) == 0 || auth.InGroups(groups, s.cfg.Auth.ADUserGroups)
	if !allowed {
		return nil, nil
	}

	if u == nil {
		if !s.cfg.Auth.AutoProvision {
			return nil, nil
		}
		u = &store.User{
			Username:    username,
			DisplayName: username,
			IsAdmin:     isAdmin,
			Source:      "ad",
		}
		if err := s.store.CreateUser(r.Context(), u); err != nil {
			return nil, err
		}
		_ = s.store.AppendAudit(r.Context(), username, "user.provision", "source=ad")
	} else if u.IsAdmin != isAdmin {
		u.IsAdmin = isAdmin
		if err := s.store.UpdateUser(r.Context(), u); err != nil {
			return nil, err
		}
	}
	if err := s.store.SetUserGroups(r.Context(), u.ID, groups, "ad"); err != nil {
		return nil, err
	}
	return userIdentity(u, groups, false, nil), nil
}

func userIdentity(u *store.User, groups []string, viaToken bool, repoID *int64) *auth.Identity {
	csrf, _ := auth.NewCSRF()
	return &auth.Identity{
		UserID:      u.ID,
		Username:    u.Username,
		DisplayName: u.DisplayName,
		IsAdmin:     u.IsAdmin,
		Groups:      groups,
		Source:      u.Source,
		ViaToken:    viaToken,
		TokenRepoID: repoID,
		CSRF:        csrf,
	}
}

func (s *Server) setSession(w http.ResponseWriter, id *auth.Identity) error {
	if id.CSRF == "" {
		csrf, err := auth.NewCSRF()
		if err != nil {
			return err
		}
		id.CSRF = csrf
	}
	id.ExpiresAt = 0
	val, err := s.sessions.Sign(*id)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.CookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.sessions.TTL().Seconds()),
	})
	return nil
}

func (s *Server) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
}

func (s *Server) issueLoginCSRF(w http.ResponseWriter) (string, error) {
	tok, err := auth.NewCSRF()
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "repoz_csrf",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   3600,
	})
	return tok, nil
}
