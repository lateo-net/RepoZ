package server

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/repoz/repoz/internal/authz"
	"github.com/repoz/repoz/internal/index"
	"github.com/repoz/repoz/internal/storage"
)

const maxPublishBytes = 512 << 20

// handlePublish accepte la publication native des clients pip, npm, cargo et NuGet.
func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := s.requireRepo(w, r, authz.RoleWrite)
	if !ok {
		return
	}
	rel := strings.Trim(r.PathValue("path"), "/")
	switch rp.Type {
	case "pip":
		s.publishPip(w, r, rp.Name)
	case "npm":
		s.publishNPM(w, r, rp.Name, rel)
	case "cargo":
		s.publishCargo(w, r, rp.Name, rel)
	case "nuget":
		s.publishNuGet(w, r, rp.Name)
	default:
		http.Error(w, "ce type de dépôt se publie par l'interface ou l'API", http.StatusMethodNotAllowed)
	}
}

func (s *Server) publishPip(w http.ResponseWriter, r *http.Request, repo string) {
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, "envoi pip invalide", http.StatusBadRequest)
		return
	}
	file, hdr, err := r.FormFile("content")
	if err != nil {
		http.Error(w, "fichier content manquant", http.StatusBadRequest)
		return
	}
	defer file.Close()
	name := path.Base(hdr.Filename)
	if name == "." || name == "/" || name == "" {
		http.Error(w, "nom de fichier invalide", http.StatusBadRequest)
		return
	}
	if err := s.storePublished(r, repo, name, file); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) publishNPM(w http.ResponseWriter, r *http.Request, repo, rel string) {
	if r.Method != http.MethodPut {
		http.Error(w, "npm publish attend PUT", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxPublishBytes))
	if err != nil {
		http.Error(w, "corps illisible", http.StatusBadRequest)
		return
	}
	var doc struct {
		Attachments map[string]struct {
			Data string `json:"data"`
		} `json:"_attachments"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Attachments) == 0 {
		http.Error(w, "document npm sans archive", http.StatusBadRequest)
		return
	}
	pkg := rel
	if pkg == "" {
		http.Error(w, "nom de paquet manquant", http.StatusBadRequest)
		return
	}
	for filename, att := range doc.Attachments {
		filename = path.Base(filename)
		body, err := base64.StdEncoding.DecodeString(att.Data)
		if err != nil {
			http.Error(w, "archive npm illisible", http.StatusBadRequest)
			return
		}
		dest := filename
		if strings.HasPrefix(pkg, "@") {
			dest = pkg + "/-/" + filename
		}
		if err := s.storePublished(r, repo, dest, strings.NewReader(string(body))); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	writeRawJSON(w, http.StatusCreated, map[string]any{"ok": true, "id": pkg})
}

func (s *Server) publishCargo(w http.ResponseWriter, r *http.Request, repo, rel string) {
	if rel != "api/v1/crates/new" || r.Method != http.MethodPut {
		http.NotFound(w, r)
		return
	}
	var jsonLen uint32
	if err := binary.Read(r.Body, binary.LittleEndian, &jsonLen); err != nil || jsonLen == 0 || jsonLen > 1<<20 {
		http.Error(w, "métadonnées cargo invalides", http.StatusBadRequest)
		return
	}
	meta := make([]byte, jsonLen)
	if _, err := io.ReadFull(r.Body, meta); err != nil {
		http.Error(w, "métadonnées cargo tronquées", http.StatusBadRequest)
		return
	}
	var info struct {
		Name string `json:"name"`
		Vers string `json:"vers"`
	}
	if err := json.Unmarshal(meta, &info); err != nil || info.Name == "" || info.Vers == "" {
		http.Error(w, "nom ou version cargo manquant", http.StatusBadRequest)
		return
	}
	var crateLen uint32
	if err := binary.Read(r.Body, binary.LittleEndian, &crateLen); err != nil || crateLen == 0 || crateLen > maxPublishBytes {
		http.Error(w, "crate cargo invalide", http.StatusBadRequest)
		return
	}
	crate, err := io.ReadAll(io.LimitReader(r.Body, int64(crateLen)))
	if err != nil || len(crate) != int(crateLen) {
		http.Error(w, "crate cargo tronqué", http.StatusBadRequest)
		return
	}
	filename := info.Name + "-" + info.Vers + ".crate"
	if err := s.storePublished(r, repo, filename, strings.NewReader(string(crate))); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeRawJSON(w, http.StatusOK, map[string]any{
		"warnings": map[string]any{"invalid_categories": []string{}, "invalid_badges": []string{}, "other": []string{}},
	})
}

func (s *Server) publishNuGet(w http.ResponseWriter, r *http.Request, repo string) {
	var body io.Reader = r.Body
	filename := "package.nupkg"
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/") {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			http.Error(w, "envoi nuget invalide", http.StatusBadRequest)
			return
		}
		file, hdr, err := r.FormFile("package")
		if err != nil {
			http.Error(w, "paquet nuget manquant", http.StatusBadRequest)
			return
		}
		defer file.Close()
		body = file
		if hdr.Filename != "" {
			filename = path.Base(hdr.Filename)
		}
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxPublishBytes))
	if err != nil {
		http.Error(w, "paquet nuget illisible", http.StatusBadRequest)
		return
	}
	if _, ok := index.NuGetNuspec(raw); !ok {
		http.Error(w, "le fichier n'est pas un .nupkg lisible", http.StatusBadRequest)
		return
	}
	if !strings.HasSuffix(strings.ToLower(filename), ".nupkg") {
		filename += ".nupkg"
	}
	if err := s.storePublished(r, repo, filename, strings.NewReader(string(raw))); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) storePublished(r *http.Request, repo, rel string, body io.Reader) error {
	if _, err := storage.CleanRelPath(rel); err != nil {
		return err
	}
	rp, err := s.store.GetRepositoryByName(r.Context(), repo)
	if err != nil {
		return err
	}
	id := identityFrom(r)
	_, forwarded, err := s.upload(r, *rp, rel, id.Username, body)
	if err != nil {
		return err
	}
	action := "artifact.upload"
	detail := repo + "/" + rel
	if forwarded != "" {
		action = "artifact.forward"
		detail += " -> " + forwarded
	}
	_ = s.store.AppendAudit(r.Context(), id.Username, action, detail)
	return nil
}
