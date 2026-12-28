package s3

import (
	"bytes"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestAWSExampleSignature(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "examplebucket.s3.amazonaws.com"
	req.Header.Set("Range", "bytes=0-9")
	req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
	req.Header.Set("X-Amz-Date", "20130524T000000Z")
	auth := authInfo{
		access:    "AKIAIOSFODNN7EXAMPLE",
		date:      time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC),
		scopeDate: "20130524",
		region:    "us-east-1",
		signed:    []string{"host", "range", "x-amz-content-sha256", "x-amz-date"},
	}
	got := signature(req, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", auth, emptySHA256)
	const want = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got != want {
		t.Fatalf("signature %s", got)
	}
}

func TestSignAndPresign(t *testing.T) {
	now := time.Now().UTC()
	body := []byte("bonjour")
	req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1/s3/bucket/a.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1"
	req.Body = http.NoBody
	Sign(req, body, "AKIA", "secret", "us-east-1", now)
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	if err := Verify(req, "AKIA", "secret", now); err != nil {
		t.Fatal(err)
	}

	get, err := http.NewRequest(http.MethodGet, "http://127.0.0.1/s3/bucket/a.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	get.Host = "127.0.0.1"
	Presign(get, "AKIA", "secret", "us-east-1", now, time.Minute)
	if err := Verify(get, "AKIA", "secret", now); err != nil {
		t.Fatal(err)
	}
}
