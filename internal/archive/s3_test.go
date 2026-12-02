package archive

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestS3PutSignsRequest(t *testing.T) {
	var auth, path string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		path = r.URL.Path
		w.WriteHeader(200)
	}))
	defer ts.Close()
	s := S3{Endpoint: ts.URL, Bucket: "bucket", Prefix: "prefix", Region: "us-east-1", AccessKey: "AKID", SecretKey: "secret"}
	if err := s.Put("transactions/abc.pgr", []byte("payload")); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKID/") {
		t.Fatalf("auth=%q", auth)
	}
	if path != "/bucket/prefix/transactions/abc.pgr" {
		t.Fatalf("path=%q", path)
	}
}

// SigV4's canonical URI must be the absolute request path (leading "/").
// path.Join silently drops it when the endpoint has no path component - the
// normal http://host:port case - which signs a different string than the one
// actually sent on the wire (every real HTTP request path is absolute), and
// every real, signature-verifying S3-compatible server rejects the result
// with SignatureDoesNotMatch. Verified directly against MinIO; the fake
// server in this file's other tests only checks the Authorization header's
// prefix and cannot catch this class of bug, so this test checks the
// unexported path-building helpers directly instead.
func TestS3PathsToSignAreAbsolute(t *testing.T) {
	s := S3{Endpoint: "http://minio:9000", Bucket: "bucket", Prefix: "prefix", Region: "us-east-1", AccessKey: "AKID", SecretKey: "secret"}
	u, err := s.objectURL("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/bucket/prefix/manifest.json" {
		t.Fatalf("objectURL path must be absolute, got %q", u.Path)
	}
	if got := canonicalURI("bucket/prefix/manifest.json"); got != "/bucket/prefix/manifest.json" {
		t.Fatalf("canonicalURI must prepend a leading slash to an unprefixed path, got %q", got)
	}
}

func TestS3GetAndList(t *testing.T) {
	objects := map[string][]byte{"/bucket/prefix/manifest.json": []byte(`{"ok":true}`)}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKID/") {
			t.Fatalf("request was not signed: %s", r.Header.Get("Authorization"))
		}
		if r.URL.Query().Get("list-type") == "2" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<?xml version="1.0"?><ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>prefix/transactions/0001.pgr</Key></Contents><Contents><Key>prefix/transactions/0002.pgr</Key></Contents></ListBucketResult>`))
			return
		}
		if b, ok := objects[r.URL.Path]; ok {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()
	s := S3{Endpoint: ts.URL, Bucket: "bucket", Prefix: "prefix", Region: "us-east-1", AccessKey: "AKID", SecretKey: "secret"}
	b, err := s.Get("manifest.json")
	if err != nil || string(b) != `{"ok":true}` {
		t.Fatalf("get=%q err=%v", b, err)
	}
	keys, err := s.List("transactions/")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0] != "transactions/0001.pgr" || keys[1] != "transactions/0002.pgr" {
		t.Fatalf("keys=%v", keys)
	}
}
