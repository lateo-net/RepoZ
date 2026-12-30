package server

import (
	"database/sql"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/repoz/repoz/internal/authz"
	"github.com/repoz/repoz/internal/repo"
	"github.com/repoz/repoz/internal/s3"
	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

func (s *Server) handleS3(w http.ResponseWriter, r *http.Request) {
	bucket := r.PathValue("bucket")
	key := r.PathValue("key")
	if bucket == "" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s3Fail(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "méthode refusée")
			return
		}
		s.s3ListBuckets(w, r)
		return
	}
	if key == "" {
		switch r.Method {
		case http.MethodGet:
			if r.URL.Query().Has("location") {
				s.s3Location(w, r, bucket)
				return
			}
			if r.URL.Query().Has("uploads") {
				s.s3ListMultipart(w, r, bucket)
				return
			}
			s.s3ListObjects(w, r, bucket)
		case http.MethodHead:
			s.s3HeadBucket(w, r, bucket)
		case http.MethodPut:
			s.s3CreateBucket(w, r, bucket)
		case http.MethodDelete:
			s.s3DeleteBucket(w, r, bucket)
		default:
			s3Fail(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "méthode refusée")
		}
		return
	}
	q := r.URL.Query()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if r.Method == http.MethodGet && q.Get("uploadId") != "" {
			s.s3ListParts(w, r, bucket, key)
			return
		}
		s.s3GetObject(w, r, bucket, key)
	case http.MethodPost:
		if q.Has("uploads") && q.Get("uploadId") == "" {
			s.s3InitiateMultipart(w, r, bucket, key)
			return
		}
		if q.Get("uploadId") != "" {
			s.s3CompleteMultipart(w, r, bucket, key)
			return
		}
		s3Fail(w, http.StatusBadRequest, "InvalidRequest", "requête multipart incomplète")
	case http.MethodPut:
		if q.Get("uploadId") != "" {
			s.s3UploadPart(w, r, bucket, key)
			return
		}
		if r.Header.Get("X-Amz-Copy-Source") != "" {
			s.s3CopyObject(w, r, bucket, key)
			return
		}
		s.s3PutObject(w, r, bucket, key)
	case http.MethodDelete:
		if q.Get("uploadId") != "" {
			s.s3AbortMultipart(w, r, bucket, key)
			return
		}
		s.s3DeleteObject(w, r, bucket, key)
	default:
		s3Fail(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "méthode refusée")
	}
}

func (s *Server) s3ListBuckets(w http.ResponseWriter, r *http.Request) {
	if identityFrom(r) == nil {
		s3Fail(w, http.StatusForbidden, "AccessDenied", "authentification requise")
		return
	}
	repos, err := s.store.ListRepositories(r.Context())
	if err != nil {
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return
	}
	type bucket struct {
		Name         string `xml:"Name"`
		CreationDate string `xml:"CreationDate"`
	}
	var out []bucket
	for _, rp := range repos {
		if rp.Type != "s3" {
			continue
		}
		role, err := s.authz.Role(r.Context(), identityFrom(r), &rp)
		if err != nil || !authz.Allows(role, authz.RoleRead) {
			continue
		}
		out = append(out, bucket{Name: rp.Name, CreationDate: s3Time(rp.CreatedAt)})
	}
	writeS3XML(w, http.StatusOK, struct {
		XMLName xml.Name `xml:"ListAllMyBucketsResult"`
		Buckets []bucket `xml:"Buckets>Bucket"`
	}{Buckets: out})
}

func (s *Server) s3CreateBucket(w http.ResponseWriter, r *http.Request, name string) {
	id := identityFrom(r)
	if id == nil || !id.IsAdmin {
		s3Fail(w, http.StatusForbidden, "AccessDenied", "création réservée aux administrateurs")
		return
	}
	if err := storage.ValidateRepoName(name); err != nil {
		s3Fail(w, http.StatusBadRequest, "InvalidBucketName", err.Error())
		return
	}
	if _, err := s.store.GetRepositoryByName(r.Context(), name); err == nil {
		s3Fail(w, http.StatusConflict, "BucketAlreadyOwnedByYou", "dépôt déjà présent")
		return
	}
	rp := &store.Repository{Name: name, Type: "s3", CreatedBy: id.Username, AntivirusEnabled: true}
	if err := s.store.CreateRepository(r.Context(), rp); err != nil {
		s3Fail(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_ = s.files.EnsureRepo(name)
	_ = s.store.AppendAudit(r.Context(), id.Username, "repo.create", name+" (s3)")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) s3DeleteBucket(w http.ResponseWriter, r *http.Request, name string) {
	rp, ok := s.s3Repo(w, r, name, authz.RoleAdmin)
	if !ok {
		return
	}
	arts, err := s.store.ListAllArtifacts(r.Context(), rp.ID)
	if err != nil {
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return
	}
	if len(arts) > 0 {
		s3Fail(w, http.StatusConflict, "BucketNotEmpty", "le dépôt n'est pas vide")
		return
	}
	if err := s.store.DeleteRepository(r.Context(), rp.ID); err != nil {
		s3Fail(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_ = s.files.RemoveRepo(name)
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "repo.delete", name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) s3HeadBucket(w http.ResponseWriter, r *http.Request, name string) {
	if _, ok := s.s3Repo(w, r, name, authz.RoleRead); !ok {
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) s3Location(w http.ResponseWriter, r *http.Request, name string) {
	if _, ok := s.s3Repo(w, r, name, authz.RoleRead); !ok {
		return
	}
	region := s.cfg.S3.Region
	if region == "" || region == "us-east-1" {
		region = ""
	}
	writeS3XML(w, http.StatusOK, struct {
		XMLName xml.Name `xml:"LocationConstraint"`
		Value   string   `xml:",chardata"`
	}{Value: region})
}

func (s *Server) s3ListObjects(w http.ResponseWriter, r *http.Request, name string) {
	rp, ok := s.s3Repo(w, r, name, authz.RoleRead)
	if !ok {
		return
	}
	arts, err := s.store.ListAllArtifacts(r.Context(), rp.ID)
	if err != nil {
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return
	}
	q := r.URL.Query()
	prefix := q.Get("prefix")
	delimiter := q.Get("delimiter")
	maxKeys := 1000
	if v := q.Get("max-keys"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < maxKeys {
			maxKeys = n
		}
	}
	start := q.Get("continuation-token")
	if start == "" {
		start = q.Get("marker")
	}
	if start == "" {
		start = q.Get("start-after")
	}
	sort.Slice(arts, func(i, j int) bool { return arts[i].RelPath() < arts[j].RelPath() })

	type object struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int64  `xml:"Size"`
		StorageClass string `xml:"StorageClass"`
	}
	type prefixXML struct {
		Prefix string `xml:"Prefix"`
	}
	var contents []object
	var commons []prefixXML
	seen := map[string]struct{}{}
	truncated := false
	var last string
	for _, a := range arts {
		key := a.RelPath()
		if !strings.HasPrefix(key, prefix) || (start != "" && key <= start) {
			continue
		}
		if delimiter != "" {
			rest := strings.TrimPrefix(key, prefix)
			if i := strings.Index(rest, delimiter); i >= 0 {
				cp := prefix + rest[:i+len(delimiter)]
				if _, ok := seen[cp]; ok {
					last = key
					continue
				}
				if len(contents)+len(commons) >= maxKeys {
					truncated = true
					break
				}
				seen[cp] = struct{}{}
				commons = append(commons, prefixXML{Prefix: cp})
				last = key
				continue
			}
		}
		if len(contents)+len(commons) >= maxKeys {
			truncated = true
			break
		}
		contents = append(contents, object{
			Key: key, LastModified: s3Time(a.UploadedAt), ETag: `"` + s.artifactETag(&a) + `"`,
			Size: a.Size, StorageClass: "STANDARD",
		})
		last = key
	}
	next := ""
	if truncated {
		next = last
	}
	v2 := q.Get("list-type") == "2"
	root := struct {
		XMLName               xml.Name    `xml:"ListBucketResult"`
		Name                  string      `xml:"Name"`
		Prefix                string      `xml:"Prefix"`
		KeyCount              int         `xml:"KeyCount,omitempty"`
		MaxKeys               int         `xml:"MaxKeys"`
		Delimiter             string      `xml:"Delimiter,omitempty"`
		IsTruncated           bool        `xml:"IsTruncated"`
		Contents              []object    `xml:"Contents"`
		CommonPrefixes        []prefixXML `xml:"CommonPrefixes"`
		NextContinuationToken string      `xml:"NextContinuationToken,omitempty"`
		NextMarker            string      `xml:"NextMarker,omitempty"`
	}{
		Name: name, Prefix: prefix, MaxKeys: maxKeys, Delimiter: delimiter,
		IsTruncated: truncated, Contents: contents, CommonPrefixes: commons,
	}
	if v2 {
		root.KeyCount = len(contents) + len(commons)
		if truncated {
			root.NextContinuationToken = next
		}
	} else if truncated {
		root.NextMarker = next
	}
	writeS3XML(w, http.StatusOK, root)
}

func (s *Server) s3GetObject(w http.ResponseWriter, r *http.Request, name, key string) {
	rp, ok := s.s3Repo(w, r, name, authz.RoleRead)
	if !ok {
		return
	}
	rc, art, err := s.repos.Get(rp.Type).Open(r.Context(), *rp, key)
	if err != nil && errors.Is(err, repo.ErrNotFound) && s.pullMissing(r.Context(), rp.Name, key) {
		rc, art, err = s.repos.Get(rp.Type).Open(r.Context(), *rp, key)
	}
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			if s.proxyFromPeer(w, r, rp.Name, key) {
				return
			}
			if loc := s.peerLocation(r.Context(), rp.Name, key); loc != "" {
				http.Redirect(w, r, loc, http.StatusFound)
				return
			}
			s3Fail(w, http.StatusNotFound, "NoSuchKey", "objet introuvable")
			return
		}
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("ETag", `"`+s.artifactETag(art)+`"`)
	w.Header().Set("Last-Modified", art.UploadedAt.UTC().Format(http.TimeFormat))
	start, end, partial, ok := parseByteRange(r.Header.Get("Range"), art.Size)
	if !ok {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", art.Size))
		s3Fail(w, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "plage invalide")
		return
	}
	if partial {
		if _, err := rc.(io.Seeker).Seek(start, io.SeekStart); err != nil {
			s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, art.Size))
		w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
		w.WriteHeader(http.StatusPartialContent)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = io.CopyN(w, rc, end-start+1)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(art.Size, 10))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, rc)
}

func parseByteRange(h string, size int64) (start, end int64, partial, ok bool) {
	if h == "" {
		return 0, size - 1, false, true
	}
	if !strings.HasPrefix(h, "bytes=") || strings.Contains(h, ",") {
		return 0, 0, false, false
	}
	spec := strings.TrimPrefix(h, "bytes=")
	left, right, cut := strings.Cut(spec, "-")
	if !cut {
		return 0, 0, false, false
	}
	if left == "" {
		n, err := strconv.ParseInt(right, 10, 64)
		if err != nil || n <= 0 {
			return 0, 0, false, false
		}
		if n > size {
			n = size
		}
		return size - n, size - 1, true, size > 0
	}
	start, err := strconv.ParseInt(left, 10, 64)
	if err != nil || start < 0 || start >= size {
		return 0, 0, false, false
	}
	end = size - 1
	if right != "" {
		end, err = strconv.ParseInt(right, 10, 64)
		if err != nil || end < start {
			return 0, 0, false, false
		}
		if end >= size {
			end = size - 1
		}
	}
	return start, end, true, true
}

func (s *Server) s3PutObject(w http.ResponseWriter, r *http.Request, name, key string) {
	rp, ok := s.s3Repo(w, r, name, authz.RoleWrite)
	if !ok {
		return
	}
	if _, _, err := storage.SplitPath(key); err != nil {
		s3Fail(w, http.StatusBadRequest, "InvalidArgument", err.Error())
		return
	}
	art, forwarded, err := s.upload(r, *rp, key, actorName(identityFrom(r)), r.Body)
	if err != nil {
		s3Fail(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}
	if forwarded != "" {
		_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "artifact.forward", name+"/"+key+" -> "+forwarded)
		w.WriteHeader(http.StatusOK)
		return
	}
	if art != nil {
		w.Header().Set("ETag", `"`+s.artifactETag(art)+`"`)
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "artifact.upload", name+"/"+key)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) s3CopyObject(w http.ResponseWriter, r *http.Request, name, key string) {
	src := r.Header.Get("X-Amz-Copy-Source")
	if u, err := url.PathUnescape(src); err == nil {
		src = u
	}
	src = strings.TrimPrefix(src, "/")
	srcBucket, srcKey, ok := strings.Cut(src, "/")
	if !ok || srcKey == "" {
		s3Fail(w, http.StatusBadRequest, "InvalidArgument", "source de copie invalide")
		return
	}
	srcRepo, ok := s.s3Repo(w, r, srcBucket, authz.RoleRead)
	if !ok {
		return
	}
	dst, ok := s.s3Repo(w, r, name, authz.RoleWrite)
	if !ok {
		return
	}
	rc, _, err := s.repos.Get(srcRepo.Type).Open(r.Context(), *srcRepo, srcKey)
	if err != nil {
		s3Fail(w, http.StatusNotFound, "NoSuchKey", "objet source introuvable")
		return
	}
	defer rc.Close()
	art, forwarded, err := s.upload(r, *dst, key, actorName(identityFrom(r)), rc)
	if err != nil {
		s3Fail(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}
	etag := ""
	modified := time.Now().UTC()
	if art != nil {
		etag = s.artifactETag(art)
		if !art.UploadedAt.IsZero() {
			modified = art.UploadedAt
		}
	}
	if forwarded != "" {
		_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "artifact.forward", name+"/"+key+" -> "+forwarded)
	}
	writeS3XML(w, http.StatusOK, struct {
		XMLName      xml.Name `xml:"CopyObjectResult"`
		LastModified string   `xml:"LastModified"`
		ETag         string   `xml:"ETag"`
	}{LastModified: s3Time(modified), ETag: `"` + etag + `"`})
}

func (s *Server) s3DeleteObject(w http.ResponseWriter, r *http.Request, name, key string) {
	rp, ok := s.s3Repo(w, r, name, authz.RoleWrite)
	if !ok {
		return
	}
	if err := s.removeArtifact(r, *rp, key); err != nil && !errors.Is(err, repo.ErrNotFound) {
		s3Fail(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}
	_ = s.store.AppendAudit(r.Context(), actorName(identityFrom(r)), "artifact.delete", name+"/"+key)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) s3Repo(w http.ResponseWriter, r *http.Request, name, need string) (*store.Repository, bool) {
	rp, err := s.store.GetRepositoryByName(r.Context(), name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s3Fail(w, http.StatusNotFound, "NoSuchBucket", "dépôt introuvable")
			return nil, false
		}
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return nil, false
	}
	if rp.Type != "s3" {
		s3Fail(w, http.StatusNotFound, "NoSuchBucket", "ce dépôt n'est pas de type s3")
		return nil, false
	}
	role, err := s.authz.Role(r.Context(), identityFrom(r), rp)
	if err != nil {
		s3Fail(w, http.StatusInternalServerError, "InternalError", "erreur interne")
		return nil, false
	}
	if !authz.Allows(role, need) {
		s3Fail(w, http.StatusForbidden, "AccessDenied", "accès refusé")
		return nil, false
	}
	return rp, true
}

func s3Time(t time.Time) string {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func writeS3XML(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(v)
}

func s3Fail(w http.ResponseWriter, status int, code, msg string) {
	writeS3XML(w, status, struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}{Code: code, Message: msg})
}

func s3AuthError(w http.ResponseWriter, err error) {
	var se *s3.Error
	if errors.As(err, &se) {
		s3Fail(w, se.Status, se.Code, se.Message)
		return
	}
	s3Fail(w, http.StatusForbidden, "AccessDenied", err.Error())
}
