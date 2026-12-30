package server

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"

	"github.com/repoz/repoz/internal/store"
)

// artifactDigests conserve les empreintes dérivées, pour ne pas relire l'archive à chaque requête.
type artifactDigests struct {
	SHA1   string `json:"sha1,omitempty"`
	SHA512 string `json:"sha512,omitempty"`
	MD5    string `json:"md5,omitempty"`
	S3ETag string `json:"s3_etag,omitempty"`
	Source string `json:"source,omitempty"`
}

func parseDigests(meta string) artifactDigests {
	var d artifactDigests
	if meta == "" || meta == "{}" {
		return d
	}
	_ = json.Unmarshal([]byte(meta), &d)
	return d
}

func mergeDigests(meta string, d artifactDigests) string {
	cur := map[string]any{}
	if meta != "" && meta != "{}" {
		_ = json.Unmarshal([]byte(meta), &cur)
	}
	if d.SHA1 != "" {
		cur["sha1"] = d.SHA1
	}
	if d.SHA512 != "" {
		cur["sha512"] = d.SHA512
	}
	if d.MD5 != "" {
		cur["md5"] = d.MD5
	}
	if d.S3ETag != "" {
		cur["s3_etag"] = d.S3ETag
	}
	if d.Source != "" {
		cur["source"] = d.Source
	}
	raw, err := json.Marshal(cur)
	if err != nil {
		return meta
	}
	return string(raw)
}

// cacheDigests calcule SHA-1, SHA-512 et MD5 une fois et les range dans les métadonnées.
func (s *Server) cacheDigests(ctx context.Context, rp store.Repository, art *store.Artifact) error {
	if art == nil {
		return nil
	}
	d := parseDigests(art.Metadata)
	if d.SHA1 != "" && d.SHA512 != "" && d.MD5 != "" {
		return nil
	}
	rc, err := s.files.Open(rp.Name, art.RelPath())
	if err != nil {
		return err
	}
	defer rc.Close()
	h1 := sha1.New()
	h512 := sha512.New()
	hmd5 := md5.New()
	if _, err := io.Copy(io.MultiWriter(h1, h512, hmd5), rc); err != nil {
		return err
	}
	d.SHA1 = hex.EncodeToString(h1.Sum(nil))
	d.SHA512 = base64.StdEncoding.EncodeToString(h512.Sum(nil))
	d.MD5 = hex.EncodeToString(hmd5.Sum(nil))
	if d.S3ETag == "" {
		d.S3ETag = d.MD5
	}
	art.Metadata = mergeDigests(art.Metadata, d)
	return s.store.UpsertArtifact(ctx, art)
}

func (s *Server) artifactETag(art *store.Artifact) string {
	if art == nil {
		return ""
	}
	d := parseDigests(art.Metadata)
	if d.S3ETag != "" {
		return d.S3ETag
	}
	if d.MD5 != "" {
		return d.MD5
	}
	return art.SHA256
}
