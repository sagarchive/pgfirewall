package pgauth

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

// runExchange drives a full SCRAM exchange with an explicit GS2 header and an
// explicit c= echo, which the production Client cannot express (it always sends
// "n,," / "c=biws").
func runExchange(t *testing.T, gs2Header, cEcho, password string) error {
	t.Helper()
	s := &Server{User: "postgres", Password: "postgres"}
	clientFirstBare := "n=postgres,r=clientnonce0123456789"
	serverFirst, err := s.Begin(gs2Header + clientFirstBare)
	if err != nil {
		return err
	}
	a := attrs(serverFirst)
	salt, err := base64.StdEncoding.DecodeString(a["s"])
	if err != nil {
		t.Fatal(err)
	}
	withoutProof := "c=" + cEcho + ",r=" + a["r"]
	auth := clientFirstBare + "," + serverFirst + "," + withoutProof
	salted := pbkdf2SHA256([]byte(password), salt, 4096, 32)
	clientKey := hmac256(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	sig := hmac256(stored[:], auth)
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	_, err = s.Finish(withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof))
	return err
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// Clients without channel-binding support send "n,," (base64 "biws").
func TestSCRAMServerAcceptsNoChannelBindingHeader(t *testing.T) {
	if err := runExchange(t, "n,,", b64("n,,"), "postgres"); err != nil {
		t.Fatalf("n,, exchange must succeed: %v", err)
	}
}

// libpq defaults to channel_binding=prefer. Over TLS it supports binding, sees
// that we advertise only SCRAM-SHA-256 (no -PLUS), and therefore sends "y,,".
// Rejecting it broke TLS+SCRAM for psql and every libpq-based driver.
func TestSCRAMServerAcceptsChannelBindingSupportedHeader(t *testing.T) {
	if err := runExchange(t, "y,,", b64("y,,"), "postgres"); err != nil {
		t.Fatalf("y,, exchange must succeed (libpq default over TLS): %v", err)
	}
}

// "p=..." means channel binding is actually in use, which requires a -PLUS
// mechanism we deliberately do not advertise.
func TestSCRAMServerRejectsChannelBindingInUse(t *testing.T) {
	err := runExchange(t, "p=tls-server-end-point,,", b64("p=tls-server-end-point,,"), "postgres")
	if err == nil {
		t.Fatal("channel binding in use must be rejected while no -PLUS mechanism is offered")
	}
}

// The c= echo must match the GS2 header from client-first; a mismatch is how a
// channel-binding downgrade would show up.
func TestSCRAMServerRejectsMismatchedChannelBindingEcho(t *testing.T) {
	err := runExchange(t, "y,,", b64("n,,"), "postgres")
	if err == nil {
		t.Fatal("mismatched c= echo must be rejected")
	}
	if !strings.Contains(err.Error(), "channel binding") {
		t.Fatalf("expected a channel binding error, got: %v", err)
	}
}

// Wrong password must still fail with the y,, header in play.
func TestSCRAMServerRejectsWrongPasswordWithChannelBindingHeader(t *testing.T) {
	if err := runExchange(t, "y,,", b64("y,,"), "wrong-password"); err == nil {
		t.Fatal("wrong password must be rejected")
	}
}
