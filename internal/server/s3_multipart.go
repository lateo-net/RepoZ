package server

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/repoz/repoz/internal/authz"
	"github.com/repoz/repoz/internal/storage"
)

const (
	maxMultipartParts = 10000
	maxPartBytes      = 5 << 30
	multipartTTL      = 7 * 24 * time.Hour
)

type multipartMeta struct {
	Bucket    string    `json:"bucket"`
	Key       string    `json:"key"`
	Initiator string    `json:"initiator"`
	Initiated time.Time `json:"initiated"`
}

func (s *Server) multipartRoot() string {
	return filepath.Join(s.cfg.DataDir, "s3-multipart")
}

func (s *Server) multipartDir(uploadID string) string {
	return filepath.Join(s.multipartRoot(), uploadID)
}

func validUploadID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func newUploadID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *Server) readMultipartMeta(uploadID string) (multipartMeta, error) {
	var meta multipartMeta
	raw, err := os.ReadFile(filepath.Join(s.multipartDir(uploadID), "meta.json"))
	if err != nil {
		return meta, err
	}
	err = json.Unmarshal(raw, &meta)
	return meta, err
}

func (s *Server) s3InitiateMultipart(w http.ResponseWriter, r *http.Request, bucket, key string) {
	rp, ok := s.s3Repo(w, r, bucket, authz.RoleWrite)
	if !ok {
		return
	}
	if _, _, err := storage.SplitPath(key); err != nil {
		s3Fail(w, http.StatusBadRequest, "InvalidArgument", err.Error())
		return
	}
	s.multipartMu.Lock()
	defer s.multipartMu.Unlock()
	s.expireMultipartLocked()
	id, err := newUploadID()
	if err != nil {
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return
	}
	dir := s.multipartDir(id)
	if err := os.MkdirAll(dir, 0750); err != nil {
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return
	}
	meta := multipartMeta{Bucket: rp.Name, Key: key, Initiator: actorName(identityFrom(r)), Initiated: time.Now().UTC()}
	raw, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), raw, 0640); err != nil {
		_ = os.RemoveAll(dir)
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return
	}
	writeS3XML(w, http.StatusOK, struct {
		XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
		Bucket   string   `xml:"Bucket"`
		Key      string   `xml:"Key"`
		UploadID string   `xml:"UploadId"`
	}{Bucket: bucket, Key: key, UploadID: id})
}

func (s *Server) s3UploadPart(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if _, ok := s.s3Repo(w, r, bucket, authz.RoleWrite); !ok {
		return
	}
	uploadID := r.URL.Query().Get("uploadId")
	part, err := strconv.Atoi(r.URL.Query().Get("partNumber"))
	if !validUploadID(uploadID) || err != nil || part < 1 || part > maxMultipartParts {
		s3Fail(w, http.StatusBadRequest, "InvalidArgument", "partie invalide")
		return
	}
	s.multipartMu.Lock()
	defer s.multipartMu.Unlock()
	meta, err := s.readMultipartMeta(uploadID)
	if err != nil || meta.Bucket != bucket || meta.Key != key {
		s3Fail(w, http.StatusNotFound, "NoSuchUpload", "envoi multipart introuvable")
		return
	}
	dir := s.multipartDir(uploadID)
	tmp, err := os.CreateTemp(dir, "part-*")
	if err != nil {
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return
	}
	tmpName := tmp.Name()
	h := md5.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r.Body, maxPartBytes+1))
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil || n > maxPartBytes {
		_ = os.Remove(tmpName)
		s3Fail(w, http.StatusBadRequest, "InvalidArgument", "partie trop volumineuse ou illisible")
		return
	}
	final := filepath.Join(dir, strconv.Itoa(part))
	if err := os.Rename(tmpName, final); err != nil {
		_ = os.Remove(tmpName)
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if err := os.WriteFile(final+".sha256", []byte(sum), 0640); err != nil {
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return
	}
	w.Header().Set("ETag", `"`+sum+`"`)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) s3CompleteMultipart(w http.ResponseWriter, r *http.Request, bucket, key string) {
	rp, ok := s.s3Repo(w, r, bucket, authz.RoleWrite)
	if !ok {
		return
	}
	uploadID := r.URL.Query().Get("uploadId")
	if !validUploadID(uploadID) {
		s3Fail(w, http.StatusNotFound, "NoSuchUpload", "envoi multipart introuvable")
		return
	}
	var reqBody struct {
		Parts []struct {
			PartNumber int    `xml:"PartNumber"`
			ETag       string `xml:"ETag"`
		} `xml:"Part"`
	}
	if err := xml.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&reqBody); err != nil || len(reqBody.Parts) == 0 {
		s3Fail(w, http.StatusBadRequest, "MalformedXML", "liste de parties invalide")
		return
	}
	s.multipartMu.Lock()
	meta, err := s.readMultipartMeta(uploadID)
	if err != nil || meta.Bucket != bucket || meta.Key != key {
		s.multipartMu.Unlock()
		s3Fail(w, http.StatusNotFound, "NoSuchUpload", "envoi multipart introuvable")
		return
	}
	dir := s.multipartDir(uploadID)
	prev := 0
	var files []string
	for _, p := range reqBody.Parts {
		if p.PartNumber <= prev || p.PartNumber > maxMultipartParts {
			s.multipartMu.Unlock()
			s3Fail(w, http.StatusBadRequest, "InvalidPartOrder", "les parties doivent être en ordre croissant")
			return
		}
		prev = p.PartNumber
		path := filepath.Join(dir, strconv.Itoa(p.PartNumber))
		sum, err := os.ReadFile(path + ".sha256")
		if err != nil {
			s.multipartMu.Unlock()
			s3Fail(w, http.StatusBadRequest, "InvalidPart", "partie absente")
			return
		}
		want := strings.Trim(strings.TrimSpace(p.ETag), `"`)
		if want != "" && !strings.EqualFold(want, string(sum)) {
			s.multipartMu.Unlock()
			s3Fail(w, http.StatusBadRequest, "InvalidPart", "empreinte de partie incorrecte")
			return
		}
		files = append(files, path)
	}
	s.multipartMu.Unlock()

	pr, pw := io.Pipe()
	go func() {
		var err error
		for _, path := range files {
			f, openErr := os.Open(path)
			if openErr != nil {
				err = openErr
				break
			}
			_, err = io.Copy(pw, f)
			_ = f.Close()
			if err != nil {
				break
			}
		}
		_ = pw.CloseWithError(err)
	}()
	art, forwarded, err := s.upload(r, *rp, key, actorName(identityFrom(r)), pr)
	_ = pr.Close()
	if err != nil {
		s3Fail(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}
	etag := ""
	if art != nil && forwarded == "" {
		etag = s.multipartETag(files)
		if etag != "" {
			d := parseDigests(art.Metadata)
			d.S3ETag = etag
			art.Metadata = mergeDigests(art.Metadata, d)
			_ = s.store.UpsertArtifact(r.Context(), art)
		} else {
			etag = s.artifactETag(art)
		}
	}
	s.multipartMu.Lock()
	_ = os.RemoveAll(dir)
	s.multipartMu.Unlock()
	if forwarded != "" {
		_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "artifact.forward", bucket+"/"+key+" -> "+forwarded)
	} else {
		_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "artifact.upload", bucket+"/"+key)
	}
	writeS3XML(w, http.StatusOK, struct {
		XMLName  xml.Name `xml:"CompleteMultipartUploadResult"`
		Location string   `xml:"Location"`
		Bucket   string   `xml:"Bucket"`
		Key      string   `xml:"Key"`
		ETag     string   `xml:"ETag"`
	}{Location: "/s3/" + bucket + "/" + key, Bucket: bucket, Key: key, ETag: `"` + etag + `"`})
}

// multipartETag suit la forme S3 : MD5 des MD5 binaires des parties, puis "-N".
func (s *Server) multipartETag(files []string) string {
	h := md5.New()
	for _, path := range files {
		sum, err := os.ReadFile(path + ".sha256")
		if err != nil {
			return ""
		}
		raw, err := hex.DecodeString(strings.TrimSpace(string(sum)))
		if err != nil {
			return ""
		}
		_, _ = h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil)) + "-" + strconv.Itoa(len(files))
}

func (s *Server) s3AbortMultipart(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if _, ok := s.s3Repo(w, r, bucket, authz.RoleWrite); !ok {
		return
	}
	uploadID := r.URL.Query().Get("uploadId")
	if !validUploadID(uploadID) {
		s3Fail(w, http.StatusNotFound, "NoSuchUpload", "envoi multipart introuvable")
		return
	}
	s.multipartMu.Lock()
	defer s.multipartMu.Unlock()
	meta, err := s.readMultipartMeta(uploadID)
	if err != nil || meta.Bucket != bucket || meta.Key != key {
		s3Fail(w, http.StatusNotFound, "NoSuchUpload", "envoi multipart introuvable")
		return
	}
	_ = os.RemoveAll(s.multipartDir(uploadID))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) s3ListParts(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if _, ok := s.s3Repo(w, r, bucket, authz.RoleRead); !ok {
		return
	}
	uploadID := r.URL.Query().Get("uploadId")
	if !validUploadID(uploadID) {
		s3Fail(w, http.StatusNotFound, "NoSuchUpload", "envoi multipart introuvable")
		return
	}
	s.multipartMu.Lock()
	defer s.multipartMu.Unlock()
	meta, err := s.readMultipartMeta(uploadID)
	if err != nil || meta.Bucket != bucket || meta.Key != key {
		s3Fail(w, http.StatusNotFound, "NoSuchUpload", "envoi multipart introuvable")
		return
	}
	type partXML struct {
		PartNumber int    `xml:"PartNumber"`
		ETag       string `xml:"ETag"`
		Size       int64  `xml:"Size"`
	}
	entries, _ := os.ReadDir(s.multipartDir(uploadID))
	var parts []partXML
	for _, e := range entries {
		n, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		sum, _ := os.ReadFile(filepath.Join(s.multipartDir(uploadID), e.Name()+".sha256"))
		parts = append(parts, partXML{PartNumber: n, ETag: `"` + string(sum) + `"`, Size: info.Size()})
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].PartNumber < parts[j].PartNumber })
	writeS3XML(w, http.StatusOK, struct {
		XMLName  xml.Name  `xml:"ListPartsResult"`
		Bucket   string    `xml:"Bucket"`
		Key      string    `xml:"Key"`
		UploadID string    `xml:"UploadId"`
		Parts    []partXML `xml:"Part"`
	}{Bucket: bucket, Key: key, UploadID: uploadID, Parts: parts})
}

func (s *Server) s3ListMultipart(w http.ResponseWriter, r *http.Request, bucket string) {
	if _, ok := s.s3Repo(w, r, bucket, authz.RoleRead); !ok {
		return
	}
	s.multipartMu.Lock()
	defer s.multipartMu.Unlock()
	s.expireMultipartLocked()
	type uploadXML struct {
		Key       string `xml:"Key"`
		UploadID  string `xml:"UploadId"`
		Initiated string `xml:"Initiated"`
	}
	var uploads []uploadXML
	entries, _ := os.ReadDir(s.multipartRoot())
	for _, e := range entries {
		if !e.IsDir() || !validUploadID(e.Name()) {
			continue
		}
		meta, err := s.readMultipartMeta(e.Name())
		if err != nil || meta.Bucket != bucket {
			continue
		}
		uploads = append(uploads, uploadXML{Key: meta.Key, UploadID: e.Name(), Initiated: s3Time(meta.Initiated)})
	}
	sort.Slice(uploads, func(i, j int) bool {
		if uploads[i].Key == uploads[j].Key {
			return uploads[i].UploadID < uploads[j].UploadID
		}
		return uploads[i].Key < uploads[j].Key
	})
	writeS3XML(w, http.StatusOK, struct {
		XMLName xml.Name    `xml:"ListMultipartUploadsResult"`
		Bucket  string      `xml:"Bucket"`
		Uploads []uploadXML `xml:"Upload"`
	}{Bucket: bucket, Uploads: uploads})
}

func (s *Server) expireMultipartLocked() {
	entries, err := os.ReadDir(s.multipartRoot())
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-multipartTTL)
	for _, e := range entries {
		if !e.IsDir() || !validUploadID(e.Name()) {
			continue
		}
		meta, err := s.readMultipartMeta(e.Name())
		if err != nil || meta.Initiated.Before(cutoff) {
			_ = os.RemoveAll(s.multipartDir(e.Name()))
		}
	}
}
