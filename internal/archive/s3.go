package archive

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"
)

type S3 struct {
	Endpoint     string
	Bucket       string
	Prefix       string
	Region       string
	AccessKey    string
	SecretKey    string
	SessionToken string
	Client       *http.Client
}

func (s S3) validate() error {
	if s.Bucket == "" || s.Region == "" || s.AccessKey == "" || s.SecretKey == "" {
		return fmt.Errorf("incomplete S3 mirror configuration")
	}
	return nil
}

func (s S3) endpointURL() (*url.URL, error) {
	endpoint := strings.TrimRight(s.Endpoint, "/")
	if endpoint == "" {
		endpoint = "https://s3." + s.Region + ".amazonaws.com"
	}
	return url.Parse(endpoint)
}

func (s S3) objectKey(key string) string {
	return strings.TrimLeft(path.Join(s.Prefix, key), "/")
}

func (s S3) objectURL(key string) (*url.URL, error) {
	u, err := s.endpointURL()
	if err != nil {
		return nil, err
	}
	u.Path = joinAbsolutePath(u.Path, s.Bucket, s.objectKey(key))
	return u, nil
}

// joinAbsolutePath joins path segments and guarantees a leading "/". SigV4
// signs the canonical URI as the absolute request path, and path.Join drops a
// leading slash whenever the first segment is empty - which it always is for
// an endpoint URL with no path component (http://host:port, the normal case).
// The actual outgoing request always carries a leading "/" regardless, so an
// unprefixed signed path silently signs the wrong string: every write to a
// real, signature-verifying S3-compatible server fails with
// SignatureDoesNotMatch. The existing unit tests never caught this because
// they assert against a fake server that echoes canned responses rather than
// validating the signature.
func joinAbsolutePath(elem ...string) string {
	return "/" + strings.TrimLeft(path.Join(elem...), "/")
}

func (s S3) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (s S3) signedRequest(method string, u *url.URL, body []byte) (*http.Request, error) {
	payloadHash := sha256.Sum256(body)
	payloadHex := hex.EncodeToString(payloadHash[:])
	now := time.Now().UTC()
	amz := now.Format("20060102T150405Z")
	date := now.Format("20060102")

	var r io.Reader
	if len(body) != 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, u.String(), r)
	if err != nil {
		return nil, err
	}
	req.Host = u.Host
	req.Header.Set("x-amz-content-sha256", payloadHex)
	req.Header.Set("x-amz-date", amz)
	if s.SessionToken != "" {
		req.Header.Set("x-amz-security-token", s.SessionToken)
	}

	headers := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	if s.SessionToken != "" {
		headers = append(headers, "x-amz-security-token")
	}
	canonicalHeaders := ""
	for _, h := range headers {
		v := req.Header.Get(h)
		if h == "host" {
			v = u.Host
		}
		canonicalHeaders += h + ":" + strings.TrimSpace(v) + "\n"
	}
	signed := strings.Join(headers, ";")
	canonicalQuery := canonicalQueryString(u.Query())
	canonicalRequest := method + "\n" + canonicalURI(u.Path) + "\n" + canonicalQuery + "\n" + canonicalHeaders + "\n" + signed + "\n" + payloadHex
	crh := sha256.Sum256([]byte(canonicalRequest))
	scope := date + "/" + s.Region + "/s3/aws4_request"
	sts := "AWS4-HMAC-SHA256\n" + amz + "\n" + scope + "\n" + hex.EncodeToString(crh[:])
	kDate := hm([]byte("AWS4"+s.SecretKey), date)
	kRegion := hm(kDate, s.Region)
	kService := hm(kRegion, "s3")
	kSigning := hm(kService, "aws4_request")
	sig := hex.EncodeToString(hm(kSigning, sts))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+s.AccessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
	return req, nil
}

func (s S3) do(method string, u *url.URL, body []byte) (*http.Response, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	req, err := s.signedRequest(method, u, body)
	if err != nil {
		return nil, err
	}
	return s.client().Do(req)
}

func (s S3) Put(key string, data []byte) error {
	u, err := s.objectURL(key)
	if err != nil {
		return err
	}
	resp, err := s.do(http.MethodPut, u, data)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("S3 PutObject %s: %s %s", key, resp.Status, string(b))
	}
	return nil
}

func (s S3) Get(key string) ([]byte, error) {
	u, err := s.objectURL(key)
	if err != nil {
		return nil, err
	}
	resp, err := s.do(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("S3 GetObject %s: %s %s", key, resp.Status, string(b))
	}
	return io.ReadAll(resp.Body)
}

type listBucketResult struct {
	Contents []struct {
		Key string `xml:"Key"`
	} `xml:"Contents"`
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
}

func (s S3) List(prefix string) ([]string, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	base, err := s.endpointURL()
	if err != nil {
		return nil, err
	}
	base.Path = joinAbsolutePath(base.Path, s.Bucket)
	fullPrefix := strings.TrimLeft(path.Join(s.Prefix, prefix), "/")
	var token string
	var out []string
	for {
		u := *base
		q := url.Values{}
		q.Set("list-type", "2")
		if fullPrefix != "" {
			q.Set("prefix", fullPrefix)
		}
		if token != "" {
			q.Set("continuation-token", token)
		}
		u.RawQuery = canonicalQueryString(q)
		resp, err := s.do(http.MethodGet, &u, nil)
		if err != nil {
			return nil, err
		}
		b, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("S3 ListObjectsV2 %s: %s %s", prefix, resp.Status, string(b))
		}
		var result listBucketResult
		if err := xml.Unmarshal(b, &result); err != nil {
			return nil, fmt.Errorf("decode S3 ListObjectsV2: %w", err)
		}
		root := strings.Trim(strings.TrimSpace(s.Prefix), "/")
		for _, c := range result.Contents {
			k := strings.TrimLeft(c.Key, "/")
			if root != "" {
				rootPrefix := root + "/"
				if !strings.HasPrefix(k, rootPrefix) {
					continue
				}
				k = strings.TrimPrefix(k, rootPrefix)
			}
			out = append(out, k)
		}
		if !result.IsTruncated {
			break
		}
		if result.NextContinuationToken == "" {
			return nil, fmt.Errorf("S3 truncated list response omitted continuation token")
		}
		token = result.NextContinuationToken
	}
	sort.Strings(out)
	return out, nil
}

func hm(k []byte, s string) []byte {
	h := hmac.New(sha256.New, k)
	_, _ = h.Write([]byte(s))
	return h.Sum(nil)
}

func canonicalURI(p string) string { // AWS SigV4 path escaping while preserving '/'.
	if !strings.HasPrefix(p, "/") {
		// The canonical URI is always the absolute request path. Every real
		// request carries a leading "/" regardless of what produced p, so
		// signing an unprefixed path here would sign a different string than
		// the one actually sent and the server would reject it outright.
		p = "/" + p
	}
	parts := strings.Split(p, "/")
	for i, v := range parts {
		parts[i] = url.PathEscape(v)
	}
	return strings.Join(parts, "/")
}

func canonicalQueryString(v url.Values) string {
	// url.Values.Encode sorts keys. AWS requires RFC3986 spaces (%20), not '+'.
	return strings.ReplaceAll(v.Encode(), "+", "%20")
}
