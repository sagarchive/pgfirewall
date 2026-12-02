package pgproto

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeUpstream is a minimal PostgreSQL server that speaks just enough of the
// wire protocol to stand in for the real upstream: trust startup, then the
// simple query path and the extended query path (Parse/Bind/Describe/Execute/
// Sync). It exists because the SQL passthrough had no coverage at all: only the
// replication-side harness was faked, so a broken extended-query relay was
// invisible to the test suite.
type fakeUpstream struct {
	ln net.Listener

	mu       sync.Mutex
	received []string

	txMu          sync.Mutex
	inTransaction bool
}

func startFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpstream{ln: ln}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeUpstream) addr() string { return f.ln.Addr().String() }

func (f *fakeUpstream) note(s string) {
	f.mu.Lock()
	f.received = append(f.received, s)
	f.mu.Unlock()
}

func (f *fakeUpstream) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.received...)
}

func (f *fakeUpstream) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeUpstream) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	var l uint32
	if err := binary.Read(br, binary.BigEndian, &l); err != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, br, int64(l)-4); err != nil {
		return
	}
	_ = writeMessage(c, 'R', []byte{0, 0, 0, 0}) // AuthenticationOk
	_ = writeMessage(c, 'S', append(append([]byte("server_version"), 0), append([]byte("16.15"), 0)...))
	_ = writeMessage(c, 'K', []byte{0, 0, 0, 1, 0, 0, 0, 2}) // BackendKeyData
	_ = writeMessage(c, 'Z', []byte{'I'})                    // ReadyForQuery

	for {
		typ, payload, err := readMessage(br)
		if err != nil {
			return
		}
		f.note(string(typ))
		switch typ {
		case 'Q':
			if strings.EqualFold(queryText(payload), "BEGIN") {
				f.setInTransaction(true)
				_ = writeMessage(c, 'C', append([]byte("BEGIN"), 0))
				_ = writeMessage(c, 'Z', []byte{'T'})
			} else {
				_ = writeMessage(c, 'T', fakeRowDescription("version"))
				_ = writeMessage(c, 'D', fakeDataRow("PostgreSQL 16.15"))
				_ = writeMessage(c, 'C', append([]byte("SELECT 1"), 0))
				_ = writeMessage(c, 'Z', []byte{'I'})
			}
		case 'P':
			_ = writeMessage(c, '1', nil) // ParseComplete
		case 'B':
			_ = writeMessage(c, '2', nil) // BindComplete
		case 'D':
			// Describe answers a statement with ParameterDescription first, and
			// always finishes with RowDescription (or NoData).
			if len(payload) > 0 && payload[0] == 'S' {
				_ = writeMessage(c, 't', []byte{0, 0})
			}
			_ = writeMessage(c, 'T', fakeRowDescription("version"))
		case 'E':
			_ = writeMessage(c, 'D', fakeDataRow("PostgreSQL 16.15")) // DataRow
			_ = writeMessage(c, 'C', append([]byte("SELECT 1"), 0))
		case 'S':
			_ = writeMessage(c, 'Z', []byte{f.readyStatus()}) // ReadyForQuery
		case 'X':
			return
		}
	}
}

func fakeRowDescription(name string) []byte {
	b := []byte{0, 1} // one field
	b = append(b, []byte(name)...)
	b = append(b, 0)
	b = append(b, 0, 0, 0, 0)             // table OID
	b = append(b, 0, 0)                   // column number
	b = append(b, 0, 0, 0, 25)            // type OID 25 = text
	b = append(b, 0xff, 0xff)             // type size -1
	b = append(b, 0xff, 0xff, 0xff, 0xff) // type modifier -1
	b = append(b, 0, 0)                   // text format
	return b
}

func fakeDataRow(value string) []byte {
	b := []byte{0, 1}
	n := uint32(len(value))
	b = append(b, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	return append(b, []byte(value)...)
}

// startSQLProxyServer exposes a Server that owns only the plain-SQL listener,
// with its passthrough pointed at the fake upstream.
func startSQLProxyServer(t *testing.T, upstreamAddr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &Server{DBName: "postgres", UpstreamSQLAddr: upstreamAddr}
	go func() { _ = s.Serve(ln) }()
	return ln.Addr().String()
}

// sqlStartup performs a non-replication startup so the connection lands in
// handleSQL rather than the replication handler.
func sqlStartup(t *testing.T, c net.Conn) *bufio.Reader {
	t.Helper()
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
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		typ, _, err := readMessage(br)
		if err != nil {
			t.Fatalf("startup handshake: %v", err)
		}
		if typ == 'Z' {
			return br
		}
	}
}

// sendExtendedQuery mirrors what pgjdbc and libpq's PQexecParams emit for a
// one-shot query: Parse, Bind, Describe(portal), Execute, Sync in one batch.
func sendExtendedQuery(t *testing.T, c net.Conn, sql string) {
	t.Helper()
	parse := append([]byte{0}, []byte(sql)...)
	parse = append(parse, 0, 0, 0)
	if err := writeMessage(c, 'P', parse); err != nil {
		t.Fatal(err)
	}
	bind := []byte{0, 0, 0, 0, 0, 0, 0, 0}
	if err := writeMessage(c, 'B', bind); err != nil {
		t.Fatal(err)
	}
	if err := writeMessage(c, 'D', []byte{'P', 0}); err != nil {
		t.Fatal(err)
	}
	if err := writeMessage(c, 'E', []byte{0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if err := writeMessage(c, 'S', nil); err != nil {
		t.Fatal(err)
	}
}

func readTypesUntilReady(t *testing.T, c net.Conn, br *bufio.Reader, timeout time.Duration) []byte {
	t.Helper()
	var got []byte
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	for {
		typ, _, err := readMessage(br)
		if err != nil {
			t.Fatalf("relayed %q then failed: %v", string(got), err)
		}
		got = append(got, typ)
		if typ == 'Z' {
			return got
		}
	}
}

func queryText(payload []byte) string {
	return string(strings.TrimSuffix(string(payload), "\x00"))
}

func (f *fakeUpstream) setInTransaction(v bool) {
	f.txMu.Lock()
	defer f.txMu.Unlock()
	f.inTransaction = v
}

func (f *fakeUpstream) readyStatus() byte {
	f.txMu.Lock()
	defer f.txMu.Unlock()
	if f.inTransaction {
		return 'T'
	}
	return 'I'
}

// readUntilReadyWithStatus is like readTypesUntilReady but also returns the
// transaction-status byte carried by the final ReadyForQuery message.
func readUntilReadyWithStatus(t *testing.T, c net.Conn, br *bufio.Reader, timeout time.Duration) ([]byte, byte) {
	t.Helper()
	var types []byte
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	for {
		typ, payload, err := readMessage(br)
		if err != nil {
			t.Fatalf("relayed %q then failed: %v", string(types), err)
		}
		types = append(types, typ)
		if typ == 'Z' {
			if len(payload) > 0 {
				return types, payload[0]
			}
			return types, 'I'
		}
	}
}

func TestReadyForQueryReflectsRealTransactionStatus(t *testing.T) {
	up := startFakeUpstream(t)
	addr := startSQLProxyServer(t, up.addr())
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := sqlStartup(t, c)

	// 1. Open a real transaction on the upstream via the simple-query path.
	if err := query(c, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	types, status := readUntilReadyWithStatus(t, c, br, 3*time.Second)
	wantTypes := []byte{'C', 'Z'}
	if string(types) != string(wantTypes) {
		t.Fatalf("BEGIN relayed %q want %q", string(types), string(wantTypes))
	}
	if status != 'T' {
		t.Fatalf("BEGIN ReadyForQuery status = %q want 'T'", status)
	}

	// 2. A virtualized extended query must not reach the fake upstream at all,
	// and its ReadyForQuery must mirror the real upstream's open transaction.
	before := len(up.seen())
	sendExtendedQuery(t, c, "SELECT current_database()")
	types, status = readUntilReadyWithStatus(t, c, br, 3*time.Second)
	wantTypes = []byte{'1', '2', 'T', 'D', 'C', 'Z'}
	if string(types) != string(wantTypes) {
		t.Fatalf("virtual query relayed %q want %q (upstream saw %v)", string(types), string(wantTypes), up.seen())
	}
	if status != 'T' {
		t.Fatalf("virtual query ReadyForQuery status = %q want 'T' (real upstream is still in a transaction)", status)
	}
	if len(up.seen()) != before {
		t.Fatalf("virtual query reached fake upstream: saw %v before %d messages", up.seen(), before)
	}
}

func TestSQLPassthroughRelaysExtendedQueryProtocol(t *testing.T) {
	up := startFakeUpstream(t)
	addr := startSQLProxyServer(t, up.addr())
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := sqlStartup(t, c)

	sendExtendedQuery(t, c, "SELECT version()")
	got := readTypesUntilReady(t, c, br, 3*time.Second)

	want := []byte{'1', '2', 'T', 'D', 'C', 'Z'}
	if string(got) != string(want) {
		t.Fatalf("extended query relayed %q want %q (upstream saw %v)", string(got), string(want), up.seen())
	}
}

func TestSQLPassthroughRelaysSimpleQueryProtocol(t *testing.T) {
	up := startFakeUpstream(t)
	addr := startSQLProxyServer(t, up.addr())
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := sqlStartup(t, c)

	if err := query(c, "SELECT version()"); err != nil {
		t.Fatal(err)
	}
	got := readTypesUntilReady(t, c, br, 3*time.Second)

	want := []byte{'T', 'D', 'C', 'Z'}
	if string(got) != string(want) {
		t.Fatalf("simple query relayed %q want %q (upstream saw %v)", string(got), string(want), up.seen())
	}
}
