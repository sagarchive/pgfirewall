package pgproto

import (
	"bufio"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// startRequireTLSServer exposes a Server that demands TLS from clients.
func startRequireTLSServer(t *testing.T, require bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &Server{DBName: "postgres", RequireClientTLS: require}
	go func() { _ = s.Serve(ln) }()
	return ln.Addr().String()
}

// plaintextStartup sends a bare StartupMessage with no preceding SSLRequest and
// returns the first backend message type, which is how a client discovers that
// cleartext was refused.
func plaintextStartup(t *testing.T, addr string) (byte, error) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, protocol30)
	for _, kv := range [][2]string{{"user", "postgres"}, {"database", "postgres"}} {
		body = append(body, []byte(kv[0])...)
		body = append(body, 0)
		body = append(body, []byte(kv[1])...)
		body = append(body, 0)
	}
	body = append(body, 0)
	p := make([]byte, 4)
	binary.BigEndian.PutUint32(p, uint32(len(body)+4))
	if _, err := c.Write(append(p, body...)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	typ, _, err := readMessage(br)
	return typ, err
}

// TLS that is offered but never required lets any client opt back into
// cleartext and ship credentials and CDC row data unencrypted.
func TestRequireClientTLSRejectsPlaintextConnection(t *testing.T) {
	addr := startRequireTLSServer(t, true)
	typ, err := plaintextStartup(t, addr)
	if err != nil {
		t.Fatalf("expected an ErrorResponse, got transport error: %v", err)
	}
	if typ != 'E' {
		t.Fatalf("expected ErrorResponse 'E', got %q", string(typ))
	}
}

func TestRequireClientTLSDisabledAllowsPlaintext(t *testing.T) {
	addr := startRequireTLSServer(t, false)
	typ, err := plaintextStartup(t, addr)
	if err != nil {
		t.Fatalf("plaintext should proceed when TLS is not required: %v", err)
	}
	if typ == 'E' {
		t.Fatal("plaintext was rejected even though RequireClientTLS is false")
	}
}
