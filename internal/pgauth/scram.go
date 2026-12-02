package pgauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

const Mechanism = "SCRAM-SHA-256"

func nonce(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(b), nil
}

func hmac256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	hLen := 32
	blocks := (keyLen + hLen - 1) / hLen
	out := make([]byte, 0, blocks*hLen)
	for block := 1; block <= blocks; block++ {
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			mac = hmac.New(sha256.New, password)
			_, _ = mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func attrs(s string) map[string]string {
	m := map[string]string{}
	for _, p := range strings.Split(s, ",") {
		if len(p) >= 3 && p[1] == '=' {
			m[p[:1]] = p[2:]
		}
	}
	return m
}

func escapeUser(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "=", "=3D"), ",", "=2C")
}

// Client is a SCRAM-SHA-256 client state machine for PostgreSQL SASL auth.
type Client struct {
	User, Password                                            string
	clientNonce, clientFirstBare, serverFirst, expectedServer string
}

func (c *Client) Initial() (string, error) {
	n, err := nonce(18)
	if err != nil {
		return "", err
	}
	c.clientNonce = n
	c.clientFirstBare = "n=" + escapeUser(c.User) + ",r=" + n
	return "n,," + c.clientFirstBare, nil
}

func (c *Client) Continue(serverFirst string) (string, error) {
	a := attrs(serverFirst)
	rn := a["r"]
	if rn == "" || !strings.HasPrefix(rn, c.clientNonce) || len(rn) <= len(c.clientNonce) {
		return "", fmt.Errorf("invalid SCRAM server nonce")
	}
	salt, err := base64.StdEncoding.DecodeString(a["s"])
	if err != nil {
		return "", fmt.Errorf("invalid SCRAM salt: %w", err)
	}
	iter, err := strconv.Atoi(a["i"])
	if err != nil || iter < 4096 {
		return "", fmt.Errorf("invalid SCRAM iterations")
	}
	c.serverFirst = serverFirst
	withoutProof := "c=biws,r=" + rn
	auth := c.clientFirstBare + "," + serverFirst + "," + withoutProof
	salted := pbkdf2SHA256([]byte(c.Password), salt, iter, 32)
	clientKey := hmac256(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	sig := hmac256(stored[:], auth)
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	serverKey := hmac256(salted, "Server Key")
	c.expectedServer = base64.StdEncoding.EncodeToString(hmac256(serverKey, auth))
	return withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

func (c *Client) Final(serverFinal string) error {
	a := attrs(serverFinal)
	if e := a["e"]; e != "" {
		return fmt.Errorf("SCRAM server error: %s", e)
	}
	if subtle.ConstantTimeCompare([]byte(a["v"]), []byte(c.expectedServer)) != 1 {
		return fmt.Errorf("SCRAM server signature mismatch")
	}
	return nil
}

// Server verifies one PostgreSQL SCRAM-SHA-256 exchange. It stores only the
// password supplied by product configuration; deployments should source these
// values from environment/secret managers, never command-line arguments.
type Server struct {
	User, Password                              string
	Iterations                                  int
	clientFirstBare, serverFirst, combinedNonce string
	gs2Header                                   string
	salt                                        []byte
}

func (s *Server) Begin(initial string) (string, error) {
	if s.Iterations == 0 {
		s.Iterations = 4096
	}
	// RFC 5802 GS2 header. "n,," is a client without channel-binding support;
	// "y,," is a client that supports it but saw no -PLUS mechanism advertised,
	// which is what libpq sends by default (channel_binding=prefer) over TLS.
	// Rejecting "y,," breaks TLS+SCRAM for every libpq-based client. "p=..."
	// means binding is in use and requires a -PLUS mechanism we do not offer.
	switch {
	case strings.HasPrefix(initial, "n,,"):
		s.gs2Header = "n,,"
	case strings.HasPrefix(initial, "y,,"):
		s.gs2Header = "y,,"
	default:
		return "", fmt.Errorf("unsupported SCRAM channel binding")
	}
	s.clientFirstBare = initial[len(s.gs2Header):]
	a := attrs(s.clientFirstBare)
	if a["r"] == "" {
		return "", fmt.Errorf("missing SCRAM nonce")
	}
	extra, err := nonce(18)
	if err != nil {
		return "", err
	}
	s.combinedNonce = a["r"] + extra
	s.salt = make([]byte, 16)
	if _, err := rand.Read(s.salt); err != nil {
		return "", err
	}
	s.serverFirst = fmt.Sprintf("r=%s,s=%s,i=%d", s.combinedNonce, base64.StdEncoding.EncodeToString(s.salt), s.Iterations)
	return s.serverFirst, nil
}

func (s *Server) Finish(clientFinal string) (string, error) {
	idx := strings.LastIndex(clientFinal, ",p=")
	if idx < 0 {
		return "", fmt.Errorf("missing SCRAM proof")
	}
	withoutProof := clientFinal[:idx]
	a := attrs(clientFinal)
	if a["r"] != s.combinedNonce {
		return "", fmt.Errorf("SCRAM nonce mismatch")
	}
	// RFC 5802: c= must be the base64 of the GS2 header the client sent in
	// client-first. Verifying it is what makes a channel-binding downgrade
	// detectable rather than silently accepted.
	if a["c"] != base64.StdEncoding.EncodeToString([]byte(s.gs2Header)) {
		return "", fmt.Errorf("SCRAM channel binding mismatch")
	}
	proof, err := base64.StdEncoding.DecodeString(a["p"])
	if err != nil {
		return "", fmt.Errorf("invalid SCRAM proof")
	}
	auth := s.clientFirstBare + "," + s.serverFirst + "," + withoutProof
	salted := pbkdf2SHA256([]byte(s.Password), s.salt, s.Iterations, 32)
	clientKey := hmac256(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	sig := hmac256(stored[:], auth)
	if len(proof) != len(sig) {
		return "", fmt.Errorf("invalid SCRAM proof length")
	}
	recovered := make([]byte, len(proof))
	for i := range proof {
		recovered[i] = proof[i] ^ sig[i]
	}
	recoveredStored := sha256.Sum256(recovered)
	if subtle.ConstantTimeCompare(recoveredStored[:], stored[:]) != 1 {
		return "", fmt.Errorf("invalid password")
	}
	serverKey := hmac256(salted, "Server Key")
	serverSig := hmac256(serverKey, auth)
	return "v=" + base64.StdEncoding.EncodeToString(serverSig), nil
}
