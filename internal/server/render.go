package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/repoz/repoz/internal/auth"
	"github.com/repoz/repoz/internal/web"
)

type view struct {
	Title   string
	User    *auth.Identity
	CSRF    string
	Message string
	Error   string
	Refresh bool
	Data    any
}

func loadTemplates() (*template.Template, error) {
	funcs := template.FuncMap{
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.Local().Format("2006-01-02 15:04")
		},
		"fmtSize": humanSize,
		"add":     func(a, b int) int { return a + b },
		"sub": func(a, b int) int {
			if a-b < 0 {
				return 0
			}
			return a - b
		},
		"pct": func(done, total int) int {
			if total <= 0 {
				return 0
			}
			if done > total {
				return 100
			}
			return done * 100 / total
		},
		"jobLabel":  jobLabel,
		"jobStatus": jobStatus,
		"deref": func(p *int64) int64 {
			if p == nil {
				return 0
			}
			return *p
		},
		"derefTime": func(p *time.Time) time.Time {
			if p == nil {
				return time.Time{}
			}
			return *p
		},
	}
	return template.New("repoz").Funcs(funcs).ParseFS(web.FS, "templates/*.html")
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title string, data any) {
	s.renderView(w, r, name, title, data, r.URL.Query().Get("msg"), r.URL.Query().Get("err"))
}

func (s *Server) renderView(w http.ResponseWriter, r *http.Request, name, title string, data any, msg, errMsg string) {
	id := identityFrom(r)
	csrf := ""
	if id != nil {
		csrf = id.CSRF
	}
	v := view{
		Title:   title,
		User:    id,
		CSRF:    csrf,
		Message: msg,
		Error:   errMsg,
		Data:    data,
	}
	if m, ok := data.(map[string]any); ok {
		if refresh, ok := m["Refresh"].(bool); ok {
			v.Refresh = refresh
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, v); err != nil {
		s.logger.Error("template", "name", name, "error", err)
		http.Error(w, "erreur d'affichage", http.StatusInternalServerError)
	}
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, path, msg, errMsg string) {
	if msg != "" {
		path += sep(path) + "msg=" + urlQuery(msg)
	}
	if errMsg != "" {
		path += sep(path) + "err=" + urlQuery(errMsg)
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func sep(path string) string {
	if strings.Contains(path, "?") {
		return "&"
	}
	return "?"
}

func urlQuery(s string) string {
	return url.QueryEscape(s)
}

func wantsJSON(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(r.Header.Get("Accept"), "application/json")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d o", n)
	}
	div, exp := int64(unit), 0
	for n/div >= unit && exp < 4 {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %co", float64(n)/float64(div), "KMGTp"[exp])
}

func contentTypeFor(name string) string {
	ct := mime.TypeByExtension(filepath.Ext(name))
	if ct == "" {
		return "application/octet-stream"
	}
	return ct
}

func actorName(id *auth.Identity) string {
	if id == nil {
		return "anonymous"
	}
	return id.Username
}

func jobLabel(kind string) string {
	switch kind {
	case "fs.scan":
		return "Rescan du filesystem"
	case "maintain.checksums":
		return "Recalcul des empreintes"
	case "maintain.integrity":
		return "Vérification d'intégrité"
	case "maintain.indexes":
		return "Régénération des index"
	case "maintain.purge":
		return "Purge de la corbeille"
	case "scan.antivirus":
		return "Analyse antivirus"
	case "scan.trivy":
		return "Analyse de vulnérabilités"
	case "backup.export":
		return "Export"
	case "backup.import":
		return "Import"
	default:
		return kind
	}
}

func jobStatus(status string) string {
	switch status {
	case "queued":
		return "en file"
	case "running":
		return "en cours"
	case "done":
		return "terminée"
	case "failed":
		return "échouée"
	default:
		return status
	}
}
