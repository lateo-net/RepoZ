// Package s3 vérifie les requêtes signées AWS Signature Version 4.
package s3

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	algorithm     = "AWS4-HMAC-SHA256"
	emptySHA256   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	unsigned      = "UNSIGNED-PAYLOAD"
	streaming     = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	maxSkew       = 15 * time.Minute
	maxChunkBytes = 16 << 20
)

// Error est une erreur S3 avec le code XML attendu par les clients.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func fail(status int, code, msg string) *Error {
	return &Error{Status: status, Code: code, Message: msg}
}

// Signed indique si la requête porte une signature v4, dans l'en-tête ou l'URL.
func Signed(r *http.Request) bool {
	if strings.HasPrefix(r.Header.Get("Authorization"), algorithm+" ") {
		return true
	}
	return r.URL.Query().Get("X-Amz-Algorithm") == algorithm
}

// Verify contrôle la signature et, si besoin, remplace le corps par le contenu décodé.
// access et secret sont la clé configurée sur le serveur.
func Verify(r *http.Request, access, secret string, now time.Time) error {
	if access == "" || secret == "" {
		return fail(http.StatusForbidden, "InvalidAccessKeyId", "clé S3 non configurée")
	}
	auth, err := parseAuth(r)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(auth.access), []byte(access)) != 1 {
		return fail(http.StatusForbidden, "InvalidAccessKeyId", "clé d'accès inconnue")
	}
	if now.Sub(auth.date) > maxSkew || auth.date.Sub(now) > maxSkew {
		return fail(http.StatusForbidden, "RequestTimeTooSkewed", "horodatage hors délai")
	}
	if auth.presigned {
		exp := r.URL.Query().Get("X-Amz-Expires")
		var seconds int
		if _, err := fmt.Sscanf(exp, "%d", &seconds); err != nil || seconds <= 0 {
			return fail(http.StatusForbidden, "AccessDenied", "expiration absente")
		}
		if now.After(auth.date.Add(time.Duration(seconds) * time.Second)) {
			return fail(http.StatusForbidden, "AccessDenied", "URL pré-signée expirée")
		}
	}

	payload := r.Header.Get("X-Amz-Content-Sha256")
	if payload == "" && auth.presigned {
		payload = unsigned
	}
	if payload == "" {
		payload = emptySHA256
		if r.Body != nil && r.ContentLength != 0 {
			sum, err := spoolBody(r)
			if err != nil {
				return err
			}
			payload = sum
		}
	}

	switch payload {
	case unsigned, streaming:
	default:
		if len(payload) != 64 {
			return fail(http.StatusBadRequest, "InvalidDigest", "empreinte de contenu invalide")
		}
		if r.Body != nil && (r.Method == http.MethodPut || r.Method == http.MethodPost || r.ContentLength > 0) {
			sum, err := spoolBody(r)
			if err != nil {
				return err
			}
			if subtle.ConstantTimeCompare([]byte(sum), []byte(payload)) != 1 {
				return fail(http.StatusBadRequest, "XAmzContentSHA256Mismatch", "le corps ne correspond pas à l'empreinte")
			}
		}
	}

	got := signature(r, secret, auth, payload)
	if subtle.ConstantTimeCompare([]byte(got), []byte(auth.signature)) != 1 {
		return fail(http.StatusForbidden, "SignatureDoesNotMatch", "signature refusée")
	}
	if payload == streaming {
		if err := decodeChunks(r, secret, auth); err != nil {
			return err
		}
	}
	return nil
}

type authInfo struct {
	access    string
	date      time.Time
	scopeDate string
	region    string
	signed    []string
	signature string
	presigned bool
}

func parseAuth(r *http.Request) (authInfo, error) {
	var cred, signed, sig, amzDate string
	presigned := r.URL.Query().Get("X-Amz-Algorithm") == algorithm
	if presigned {
		q := r.URL.Query()
		cred = q.Get("X-Amz-Credential")
		signed = q.Get("X-Amz-SignedHeaders")
		sig = q.Get("X-Amz-Signature")
		amzDate = q.Get("X-Amz-Date")
	} else {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, algorithm+" ") {
			return authInfo{}, fail(http.StatusForbidden, "AccessDenied", "signature absente")
		}
		for _, part := range strings.Split(strings.TrimPrefix(h, algorithm+" "), ",") {
			part = strings.TrimSpace(part)
			key, val, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			switch key {
			case "Credential":
				cred = val
			case "SignedHeaders":
				signed = val
			case "Signature":
				sig = val
			}
		}
		amzDate = r.Header.Get("X-Amz-Date")
		if amzDate == "" {
			amzDate = r.Header.Get("Date")
		}
	}
	parts := strings.Split(cred, "/")
	if len(parts) != 5 || parts[3] != "s3" || parts[4] != "aws4_request" {
		return authInfo{}, fail(http.StatusForbidden, "AuthorizationHeaderMalformed", "portée de signature invalide")
	}
	date, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return authInfo{}, fail(http.StatusForbidden, "AccessDenied", "date de signature invalide")
	}
	if parts[1] != date.UTC().Format("20060102") {
		return authInfo{}, fail(http.StatusForbidden, "AuthorizationHeaderMalformed", "date et portée incohérentes")
	}
	headers := strings.Split(signed, ";")
	if len(headers) == 0 || signed == "" {
		return authInfo{}, fail(http.StatusForbidden, "AccessDenied", "en-têtes signés absents")
	}
	return authInfo{
		access: parts[0], date: date.UTC(), scopeDate: parts[1], region: parts[2],
		signed: headers, signature: strings.ToLower(sig), presigned: presigned,
	}, nil
}

func signature(r *http.Request, secret string, auth authInfo, payload string) string {
	canonical := canonicalRequest(r, auth, payload)
	sum := sha256.Sum256([]byte(canonical))
	scope := auth.scopeDate + "/" + auth.region + "/s3/aws4_request"
	stringToSign := strings.Join([]string{
		algorithm,
		auth.date.Format("20060102T150405Z"),
		scope,
		hex.EncodeToString(sum[:]),
	}, "\n")
	key := signingKey(secret, auth.scopeDate, auth.region)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(stringToSign))
	return hex.EncodeToString(mac.Sum(nil))
}

func signingKey(secret, date, region string) []byte {
	kDate := hmacSHA([]byte("AWS4"+secret), date)
	kRegion := hmacSHA(kDate, region)
	kService := hmacSHA(kRegion, "s3")
	return hmacSHA(kService, "aws4_request")
}

func hmacSHA(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func canonicalRequest(r *http.Request, auth authInfo, payload string) string {
	var b strings.Builder
	b.WriteString(r.Method)
	b.WriteByte('\n')
	b.WriteString(canonicalURI(r))
	b.WriteByte('\n')
	b.WriteString(canonicalQuery(r, auth.presigned))
	b.WriteByte('\n')
	for _, name := range auth.signed {
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(canonicalHeader(r, name))
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	b.WriteString(strings.Join(auth.signed, ";"))
	b.WriteByte('\n')
	b.WriteString(payload)
	return b.String()
}

func canonicalURI(r *http.Request) string {
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	return awsEncode(path, false)
}

func canonicalQuery(r *http.Request, presigned bool) string {
	q := r.URL.Query()
	type pair struct{ k, v string }
	var pairs []pair
	for key, vals := range q {
		if presigned && key == "X-Amz-Signature" {
			continue
		}
		ek := awsEncode(key, true)
		if len(vals) == 0 {
			pairs = append(pairs, pair{ek, ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, pair{ek, awsEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k == pairs[j].k {
			return pairs[i].v < pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

func canonicalHeader(r *http.Request, name string) string {
	if name == "host" {
		return collapse(r.Host)
	}
	vals := r.Header.Values(http.CanonicalHeaderKey(name))
	for i, v := range vals {
		vals[i] = collapse(v)
	}
	return strings.Join(vals, ",")
}

func collapse(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func awsEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		if c == '/' && !encodeSlash {
			b.WriteByte('/')
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

type tempBody struct {
	*os.File
}

func (t *tempBody) Close() error {
	name := t.Name()
	err := t.File.Close()
	_ = os.Remove(name)
	return err
}

func spoolBody(r *http.Request) (string, error) {
	tmp, err := os.CreateTemp("", "repoz-s3-*")
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r.Body)
	_ = r.Body.Close()
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	r.Body = &tempBody{tmp}
	r.ContentLength = n
	return hex.EncodeToString(h.Sum(nil)), nil
}

func decodeChunks(r *http.Request, secret string, auth authInfo) error {
	if r.Body == nil {
		return fail(http.StatusBadRequest, "IncompleteBody", "corps chunké absent")
	}
	tmp, err := os.CreateTemp("", "repoz-s3-*")
	if err != nil {
		return err
	}
	prev := auth.signature
	key := signingKey(secret, auth.scopeDate, auth.region)
	var decoded int64
	br := newChunkReader(r.Body)
	for {
		line, err := br.readLine()
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			_ = r.Body.Close()
			return fail(http.StatusBadRequest, "IncompleteBody", "chunk illisible")
		}
		sizeHex, sig, ok := strings.Cut(line, ";chunk-signature=")
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			_ = r.Body.Close()
			return fail(http.StatusBadRequest, "IncompleteBody", "signature de chunk absente")
		}
		var size int64
		if _, err := fmt.Sscanf(sizeHex, "%x", &size); err != nil || size < 0 || size > maxChunkBytes {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			_ = r.Body.Close()
			return fail(http.StatusBadRequest, "IncompleteBody", "taille de chunk invalide")
		}
		var data []byte
		if size > 0 {
			data = make([]byte, size)
			if _, err := io.ReadFull(br, data); err != nil {
				_ = tmp.Close()
				_ = os.Remove(tmp.Name())
				_ = r.Body.Close()
				return fail(http.StatusBadRequest, "IncompleteBody", "chunk tronqué")
			}
			if err := br.expectCRLF(); err != nil {
				_ = tmp.Close()
				_ = os.Remove(tmp.Name())
				_ = r.Body.Close()
				return err
			}
		}
		chunkSum := sha256.Sum256(data)
		want := chunkSignature(key, auth, prev, hex.EncodeToString(chunkSum[:]))
		if subtle.ConstantTimeCompare([]byte(want), []byte(strings.ToLower(sig))) != 1 {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			_ = r.Body.Close()
			return fail(http.StatusForbidden, "SignatureDoesNotMatch", "signature de chunk refusée")
		}
		prev = want
		if size == 0 {
			break
		}
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			_ = r.Body.Close()
			return err
		}
		decoded += size
	}
	_ = r.Body.Close()
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	r.Body = &tempBody{tmp}
	r.ContentLength = decoded
	r.Header.Del("Content-Encoding")
	return nil
}

func chunkSignature(key []byte, auth authInfo, prev, chunkHash string) string {
	scope := auth.scopeDate + "/" + auth.region + "/s3/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256-PAYLOAD",
		auth.date.Format("20060102T150405Z"),
		scope,
		prev,
		emptySHA256,
		chunkHash,
	}, "\n")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(stringToSign))
	return hex.EncodeToString(mac.Sum(nil))
}

type chunkReader struct {
	r   io.Reader
	buf []byte
}

func newChunkReader(r io.Reader) *chunkReader { return &chunkReader{r: r} }

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.r.Read(p)
}

func (c *chunkReader) readLine() (string, error) {
	var line []byte
	for {
		var b [1]byte
		n, err := c.Read(b[:])
		if n == 0 {
			if err != nil {
				return "", err
			}
			continue
		}
		if b[0] == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		line = append(line, b[0])
		if len(line) > 200 {
			return "", errors.New("ligne trop longue")
		}
	}
}

func (c *chunkReader) expectCRLF() error {
	var b [2]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return fail(http.StatusBadRequest, "IncompleteBody", "fin de chunk absente")
	}
	if b[0] != '\r' || b[1] != '\n' {
		return fail(http.StatusBadRequest, "IncompleteBody", "séparateur de chunk invalide")
	}
	return nil
}

// Sign pose les en-têtes d'une requête signée. Réservé aux tests et aux outils internes.
func Sign(r *http.Request, body []byte, access, secret, region string, now time.Time) {
	now = now.UTC()
	sum := sha256.Sum256(body)
	payload := hex.EncodeToString(sum[:])
	r.Header.Set("X-Amz-Date", now.Format("20060102T150405Z"))
	r.Header.Set("X-Amz-Content-Sha256", payload)
	if r.Host == "" {
		r.Host = r.URL.Host
	}
	signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	auth := authInfo{
		access: access, date: now, scopeDate: now.Format("20060102"), region: region,
		signed: signed,
	}
	sig := signature(r, secret, auth, payload)
	scope := auth.scopeDate + "/" + region + "/s3/aws4_request"
	r.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		algorithm, access, scope, strings.Join(signed, ";"), sig))
}

// Presign ajoute une signature dans l'URL. La requête est ensuite vérifiable sans en-tête.
func Presign(r *http.Request, access, secret, region string, now time.Time, ttl time.Duration) {
	now = now.UTC()
	q := r.URL.Query()
	q.Set("X-Amz-Algorithm", algorithm)
	q.Set("X-Amz-Credential", access+"/"+now.Format("20060102")+"/"+region+"/s3/aws4_request")
	q.Set("X-Amz-Date", now.Format("20060102T150405Z"))
	q.Set("X-Amz-Expires", fmt.Sprintf("%d", int(ttl.Seconds())))
	q.Set("X-Amz-SignedHeaders", "host")
	r.URL.RawQuery = q.Encode()
	if r.Host == "" {
		r.Host = r.URL.Host
	}
	auth := authInfo{
		access: access, date: now, scopeDate: now.Format("20060102"), region: region,
		signed: []string{"host"}, presigned: true,
	}
	sig := signature(r, secret, auth, unsigned)
	q.Set("X-Amz-Signature", sig)
	r.URL.RawQuery = q.Encode()
}
