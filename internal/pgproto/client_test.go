package pgproto

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"pgfirewall/internal/pgoutput"
	"pgfirewall/internal/relay"
	"pgfirewall/internal/upstream"
)

func startup(c net.Conn) (*bufio.Reader, error) {
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, protocol30)
	for _, kv := range [][2]string{{"user", "test"}, {"database", "postgres"}, {"replication", "database"}} {
		body = append(body, []byte(kv[0])...)
		body = append(body, 0)
		body = append(body, []byte(kv[1])...)
		body = append(body, 0)
	}
	body = append(body, 0)
	p := make([]byte, 4)
	binary.BigEndian.PutUint32(p, uint32(len(body)+4))
	p = append(p, body...)
	if _, e := c.Write(p); e != nil {
		return nil, e
	}
	br := bufio.NewReader(c)
	for {
		typ, _, e := readMessage(br)
		if e != nil {
			return nil, e
		}
		if typ == 'Z' {
			return br, nil
		}
	}
}
func query(c net.Conn, q string) error { return writeMessage(c, 'Q', append([]byte(q), 0)) }
func drainReady(br *bufio.Reader) error {
	for {
		t, _, e := readMessage(br)
		if e != nil {
			return e
		}
		if t == 'Z' {
			return nil
		}
	}
}

func TestWireVirtualSlotReplay(t *testing.T) {
	s, e := relay.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	srv := &Server{Store: s, DBName: "postgres"}
	go srv.Serve(l)

	c, e := net.Dial("tcp", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	br, e := startup(c)
	if e != nil {
		t.Fatal(e)
	}
	if e = query(c, "IDENTIFY_SYSTEM"); e != nil {
		t.Fatal(e)
	}
	if e = drainReady(br); e != nil {
		t.Fatal(e)
	}
	if e = query(c, "CREATE_REPLICATION_SLOT wire LOGICAL pgoutput NOEXPORT_SNAPSHOT"); e != nil {
		t.Fatal(e)
	}
	if e = drainReady(br); e != nil {
		t.Fatal(e)
	}

	var last uint64
	for i := 0; i < 3; i++ {
		start := last
		last += 100
		payload := relay.DemoPGOutputTxn(uint32(i+1), last-10, last, fmt.Sprint(i), "hello")
		if e = s.Append(relay.Record{LSN: start, EndLSN: last, Payload: payload}); e != nil {
			t.Fatal(e)
		}
	}
	if e = query(c, "START_REPLICATION SLOT wire LOGICAL 0/0 (proto_version '1', publication_names 'relay_pub')"); e != nil {
		t.Fatal(e)
	}
	typ, _, e := readMessage(br)
	if e != nil {
		t.Fatal(e)
	}
	if typ != 'W' {
		t.Fatalf("want CopyBoth W got %q", typ)
	}
	var gotEnd uint64
	for i := 0; i < 3; i++ {
		typ, p, e := readMessage(br)
		if e != nil {
			t.Fatal(e)
		}
		if typ != 'd' || len(p) < 25 || p[0] != 'w' {
			t.Fatalf("bad xlogdata")
		}
		gotEnd = binary.BigEndian.Uint64(p[9:17])
	}
	status := make([]byte, 1+8*4+1)
	status[0] = 'r'
	binary.BigEndian.PutUint64(status[1:9], gotEnd)
	binary.BigEndian.PutUint64(status[9:17], gotEnd)
	binary.BigEndian.PutUint64(status[17:25], gotEnd)
	binary.BigEndian.PutUint64(status[25:33], uint64(pgMicros(time.Now())))
	status[33] = 0
	if e = writeMessage(c, 'd', status); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if v, _ := s.SlotLSN("wire"); v == gotEnd {
			_ = writeMessage(c, 'c', nil)
			c.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	v, _ := s.SlotLSN("wire")
	t.Fatalf("wire slot ack=%d want=%d", v, gotEnd)
}

func TestFormatLSN(t *testing.T) {
	for _, v := range []uint64{0, 1, 0x123456789abcdef0} {
		s := FormatLSN(v)
		got, e := parseLSN(s)
		if e != nil || got != v {
			t.Fatalf("%x -> %s -> %x %v", v, s, got, e)
		}
	}
}

func startupSQL(c net.Conn) (*bufio.Reader, error) {
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, protocol30)
	for _, kv := range [][2]string{{"user", "test"}, {"database", "postgres"}, {"application_name", "debezium-like-harness"}} {
		body = append(body, []byte(kv[0])...)
		body = append(body, 0)
		body = append(body, []byte(kv[1])...)
		body = append(body, 0)
	}
	body = append(body, 0)
	p := make([]byte, 4)
	binary.BigEndian.PutUint32(p, uint32(len(body)+4))
	p = append(p, body...)
	if _, e := c.Write(p); e != nil {
		return nil, e
	}
	br := bufio.NewReader(c)
	for {
		typ, _, e := readMessage(br)
		if e != nil {
			return nil, e
		}
		if typ == 'Z' {
			return br, nil
		}
	}
}

func putCString(p []byte, s string) []byte { return append(append(p, []byte(s)...), 0) }

func sendPrepared(c net.Conn, stmt, portal, sql string, params []string) error {
	p := putCString(nil, stmt)
	p = putCString(p, sql)
	p = appendU16(p, uint16(len(params)))
	for range params {
		p = appendU32(p, 25) // TEXT/VARCHAR-compatible input for this harness.
	}
	if err := writeMessage(c, 'P', p); err != nil {
		return err
	}

	b := putCString(nil, portal)
	b = putCString(b, stmt)
	b = appendU16(b, 0) // all parameters text format
	b = appendU16(b, uint16(len(params)))
	for _, v := range params {
		b = appendU32(b, uint32(len(v)))
		b = append(b, []byte(v)...)
	}
	b = appendU16(b, 0) // all result columns text format
	if err := writeMessage(c, 'B', b); err != nil {
		return err
	}
	if err := writeMessage(c, 'D', putCString([]byte{'P'}, portal)); err != nil {
		return err
	}
	e := putCString(nil, portal)
	e = appendU32(e, 0)
	if err := writeMessage(c, 'E', e); err != nil {
		return err
	}
	return writeMessage(c, 'S', nil)
}

func parseRowDescriptionForTest(p []byte) ([]string, error) {
	if len(p) < 2 {
		return nil, fmt.Errorf("short RowDescription")
	}
	n := int(binary.BigEndian.Uint16(p[:2]))
	pos := 2
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		start := pos
		for pos < len(p) && p[pos] != 0 {
			pos++
		}
		if pos >= len(p) {
			return nil, fmt.Errorf("bad RowDescription")
		}
		out = append(out, string(p[start:pos]))
		pos++
		if pos+18 > len(p) {
			return nil, fmt.Errorf("short RowDescription metadata")
		}
		pos += 18
	}
	return out, nil
}

func parseTextDataRowForTest(p []byte) ([]*string, error) {
	if len(p) < 2 {
		return nil, fmt.Errorf("short DataRow")
	}
	n := int(binary.BigEndian.Uint16(p[:2]))
	pos := 2
	out := make([]*string, n)
	for i := 0; i < n; i++ {
		if pos+4 > len(p) {
			return nil, fmt.Errorf("short DataRow len")
		}
		ln := int32(binary.BigEndian.Uint32(p[pos : pos+4]))
		pos += 4
		if ln == -1 {
			continue
		}
		if ln < 0 || pos+int(ln) > len(p) {
			return nil, fmt.Errorf("bad DataRow len")
		}
		v := string(p[pos : pos+int(ln)])
		pos += int(ln)
		out[i] = &v
	}
	return out, nil
}

func readSQLCycle(br *bufio.Reader) (cols []string, rows [][]*string, err error) {
	for {
		typ, p, e := readMessage(br)
		if e != nil {
			return nil, nil, e
		}
		switch typ {
		case 'T':
			cols, err = parseRowDescriptionForTest(p)
			if err != nil {
				return nil, nil, err
			}
		case 'D':
			r, e := parseTextDataRowForTest(p)
			if e != nil {
				return nil, nil, e
			}
			rows = append(rows, r)
		case 'E':
			return cols, rows, fmt.Errorf("server returned SQL error")
		case 'Z':
			return cols, rows, nil
		}
	}
}

func valueByName(cols []string, row []*string, name string) string {
	for i, c := range cols {
		if c == name && i < len(row) && row[i] != nil {
			return *row[i]
		}
	}
	return ""
}

func TestDebeziumControlPlaneSeesVirtualLSNNotSourceSafeHead(t *testing.T) {
	s, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateSlot("debezium", 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if err := s.Append(relay.Record{LSN: uint64(i * 100), EndLSN: uint64((i + 1) * 100), Payload: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Ack("debezium", 400); err != nil {
		t.Fatal(err)
	}
	if s.SourceSafeLSN() != 1000 {
		t.Fatalf("source-safe=%d want=1000", s.SourceSafeLSN())
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go (&Server{Store: s, DBName: "postgres"}).Serve(l)

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br, err := startupSQL(c)
	if err != nil {
		t.Fatal(err)
	}

	// Exact query shape used by Debezium's current PostgresConnection.queryForSlot().
	q := "select * from pg_replication_slots where slot_name = $1 and database = $2 and plugin = $3"
	if err := sendPrepared(c, "dbz_slot_lookup", "p1", q, []string{"debezium", "postgres", "pgoutput"}); err != nil {
		t.Fatal(err)
	}
	cols, rows, err := readSQLCycle(br)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%d want=1", len(rows))
	}
	if got := valueByName(cols, rows[0], "confirmed_flush_lsn"); got != FormatLSN(400) {
		t.Fatalf("Debezium-visible confirmed_flush_lsn=%s want=%s (source-safe head is %s)", got, FormatLSN(400), FormatLSN(1000))
	}
	if got := valueByName(cols, rows[0], "restart_lsn"); got != FormatLSN(400) {
		t.Fatalf("restart_lsn=%s want=%s", got, FormatLSN(400))
	}

	// Debezium's explicit seek must affect only the virtual cursor.
	if err := query(c, "SELECT pg_replication_slot_advance('debezium', '0/00000320')"); err != nil { // 800
		t.Fatal(err)
	}
	if _, _, err := readSQLCycle(br); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.SlotLSN("debezium"); got != 800 {
		t.Fatalf("virtual slot=%d want=800", got)
	}
	if got := s.SourceSafeLSN(); got != 1000 {
		t.Fatalf("source-safe head changed by virtual slot advance: %d", got)
	}
}

func TestStartReplicationRequestDoesNotImplicitlyAckVirtualSlot(t *testing.T) {
	s, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateSlot("dbz", 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := s.Append(relay.Record{LSN: uint64(i * 100), EndLSN: uint64((i + 1) * 100), Payload: relay.DemoPGOutputTxn(uint32(i+1), uint64(i*100+90), uint64((i+1)*100), fmt.Sprint(i), "v")}); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go (&Server{Store: s, DBName: "postgres"}).Serve(l)

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	br, err := startup(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := query(c, "START_REPLICATION SLOT dbz LOGICAL 0/0000012C (proto_version '1', publication_names 'dbz_pub')"); err != nil { // request 300
		t.Fatal(err)
	}
	if typ, _, err := readMessage(br); err != nil || typ != 'W' {
		t.Fatalf("CopyBoth typ=%q err=%v", typ, err)
	}
	// Receive at least one XLogData message but do not send StandbyStatusUpdate.
	if typ, _, err := readMessage(br); err != nil || typ != 'd' {
		t.Fatalf("XLogData typ=%q err=%v", typ, err)
	}
	if got, _ := s.SlotLSN("dbz"); got != 0 {
		t.Fatalf("START_REPLICATION incorrectly persisted requested LSN as ACK: got=%d want=0", got)
	}
	_ = writeMessage(c, 'c', nil)
	_ = c.Close()
}

func TestDebeziumStyleQuotedSlotCreationExportsSnapshotToken(t *testing.T) {
	s, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	srv := &Server{Store: s, DBName: "postgres"}
	go srv.Serve(l)

	rc, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rbr, err := startup(rc)
	if err != nil {
		t.Fatal(err)
	}
	if err := query(rc, `CREATE_REPLICATION_SLOT "debezium" LOGICAL pgoutput (FAILOVER true)`); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	for {
		typ, p, err := readMessage(rbr)
		if err != nil {
			t.Fatal(err)
		}
		if typ == 'D' {
			vals, err := parseTextDataRowForTest(p)
			if err != nil {
				t.Fatal(err)
			}
			if len(vals) >= 3 && vals[2] != nil {
				snapshot = *vals[2]
			}
		}
		if typ == 'Z' {
			break
		}
	}
	if snapshot == "" {
		t.Fatal("expected exported snapshot token")
	}

	// This test validates the control-plane bridge token. With a real upstream
	// PostgreSQL, this token must be the actual exported snapshot from upstream,
	// not a synthetic token.
	sc, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	sbr, err := startupSQL(sc)
	if err != nil {
		t.Fatal(err)
	}
	if err := query(sc, "SET TRANSACTION SNAPSHOT '"+snapshot+"'"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSQLCycle(sbr); err != nil {
		t.Fatal(err)
	}
	_ = rc.Close()
}

type pipelineSource struct {
	ln      net.Listener
	frames  []relay.Record
	mu      sync.Mutex
	flushes []uint64
	query   string
}

func newPipelineSource(t *testing.T, frames []relay.Record) *pipelineSource {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &pipelineSource{ln: ln, frames: frames}
	go p.serve()
	return p
}

func (p *pipelineSource) serve() {
	c, err := p.ln.Accept()
	if err != nil {
		return
	}
	defer closeGracefully(c)
	br := bufio.NewReader(c)
	var n uint32
	if binary.Read(br, binary.BigEndian, &n) != nil || n < 8 {
		return
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(br, body); err != nil {
		return
	}
	// AuthenticationOk + ReadyForQuery.
	_ = writeMessage(c, 'R', []byte{0, 0, 0, 0})
	_ = writeMessage(c, 'Z', []byte{'I'})

	// Production pgfirewall pins the upstream PostgreSQL system identifier
	// before starting logical replication. Mirror real PostgreSQL here so
	// this integration harness exercises that reconnect-safety path.
	typ, q, err := readMessage(br)
	if err != nil || typ != 'Q' || strings.TrimSpace(strings.ToUpper(strings.TrimSuffix(string(q), "\x00"))) != "IDENTIFY_SYSTEM" {
		return
	}
	systemID, timeline, xlogpos, dbname := "7350000000000000001", "1", "0/00000000", "postgres"
	_ = writeMessage(c, 'D', makeTextDataRowForLifecycle(&systemID, &timeline, &xlogpos, &dbname))
	_ = writeMessage(c, 'C', append([]byte("IDENTIFY_SYSTEM"), 0))
	_ = writeMessage(c, 'Z', []byte{'I'})

	typ, q, err = readMessage(br)
	if err != nil || typ != 'Q' {
		return
	}
	p.mu.Lock()
	p.query = strings.TrimSuffix(string(q), "\x00")
	p.mu.Unlock()
	_ = writeMessage(c, 'W', []byte{0, 0, 0})
	for _, f := range p.frames {
		msg := make([]byte, 25+len(f.Payload))
		msg[0] = 'w'
		binary.BigEndian.PutUint64(msg[1:9], f.LSN)
		binary.BigEndian.PutUint64(msg[9:17], f.EndLSN)
		binary.BigEndian.PutUint64(msg[17:25], uint64(pgMicros(time.Now())))
		copy(msg[25:], f.Payload)
		if writeMessage(c, 'd', msg) != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		typ, status, err := readMessage(br)
		if err != nil || typ != 'd' || len(status) < 17 || status[0] != 'r' {
			return
		}
		flush := binary.BigEndian.Uint64(status[9:17])
		p.mu.Lock()
		p.flushes = append(p.flushes, flush)
		p.mu.Unlock()
	}
}

func (p *pipelineSource) addr() string { return p.ln.Addr().String() }
func (p *pipelineSource) close()       { _ = p.ln.Close() }
func (p *pipelineSource) state() (string, []uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.query, append([]uint64(nil), p.flushes...)
}

// closeGracefully shuts the fake upstream connection down the way PostgreSQL
// does: half-close first, then drain anything the client still sends. A bare
// Close() with unread bytes in the receive buffer makes the kernel emit RST, so
// a client whose status update is already in flight fails with EPIPE instead of
// observing a clean EOF.
func closeGracefully(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		_ = tc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = io.Copy(io.Discard, tc)
	}
	_ = c.Close()
}

func startFirewallServer(t *testing.T, s *relay.Store) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = (&Server{Store: s, DBName: "postgres"}).Serve(ln) }()
	return ln, ln.Addr().String()
}

func consumeFrames(t *testing.T, addr, slot string, start uint64, wantKinds []byte, ack uint64) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br, err := startup(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := query(c, fmt.Sprintf("START_REPLICATION SLOT %s LOGICAL %s (proto_version '1', publication_names 'dbz_pub')", slot, FormatLSN(start))); err != nil {
		t.Fatal(err)
	}
	if typ, _, err := readMessage(br); err != nil || typ != 'W' {
		t.Fatalf("copyboth typ=%q err=%v", typ, err)
	}
	var got []byte
	var lastProgress uint64
	for len(got) < len(wantKinds) {
		typ, p, err := readMessage(br)
		if err != nil {
			t.Fatal(err)
		}
		if typ != 'd' || len(p) < 26 || p[0] != 'w' {
			continue
		}
		if err := pgoutput.ValidateV1(p[25:]); err != nil {
			t.Fatalf("downstream malformed pgoutput: %v", err)
		}
		msgs, _ := pgoutput.ParseV1(p[25:])
		if len(msgs) != 1 {
			t.Fatalf("expected one demo pgoutput message per frame, got %d", len(msgs))
		}
		got = append(got, msgs[0].Kind)
		end := binary.BigEndian.Uint64(p[9:17])
		if end != 0 {
			lastProgress = end
		}
	}
	if string(got) != string(wantKinds) {
		t.Fatalf("kinds=%q want=%q", got, wantKinds)
	}
	if lastProgress != ack {
		t.Fatalf("last progress=%d want=%d", lastProgress, ack)
	}
	status := make([]byte, 34)
	status[0] = 'r'
	binary.BigEndian.PutUint64(status[1:9], ack)
	binary.BigEndian.PutUint64(status[9:17], ack)
	binary.BigEndian.PutUint64(status[17:25], ack)
	binary.BigEndian.PutUint64(status[25:33], uint64(pgMicros(time.Now())))
	if err := writeMessage(c, 'd', status); err != nil {
		t.Fatal(err)
	}
	_ = writeMessage(c, 'c', nil)
}

// assertUpstreamShutdown accepts both ways a peer-closed replication stream can
// surface in Go. A graceful upstream shutdown ends the client with io.EOF; if
// the peer closes while a status update is still in flight the kernel reports
// EPIPE (on the write) or ECONNRESET (on the read) instead. Both describe the
// same shutdown, and the recorded-ACK assertions in the caller are what actually
// guard the durability contract.
func assertUpstreamShutdown(t *testing.T, err error, label string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s err=nil want EOF", label)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		return
	}
	t.Fatalf("%s err=%v want EOF", label, err)
}

func TestFullPipelineConsumerOutageDoesNotPinSourceAndReplaySurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := relay.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSlot("debezium", 0); err != nil {
		t.Fatal(err)
	}

	// Connector is OFFLINE. The firewall still ingests and durably ACKs a
	// realistic pgoutput transaction, including a zero-LSN Relation frame.
	frames1 := relay.DemoPGOutputV1Frames(11, 100, 120, 140, 150, "1", "first")
	src1 := newPipelineSource(t, frames1)
	uc := &upstream.Client{Config: upstream.Config{Addr: src1.addr(), User: "postgres", Database: "postgres", Slot: "hidden_dbz", Publication: "dbz_pub"}, Store: s}
	assertUpstreamShutdown(t, uc.Run(context.Background()), "upstream1")
	_, acks1 := src1.state()
	src1.close()
	if got := s.SourceSafeLSN(); got != 150 {
		t.Fatalf("source-safe=%d want=150", got)
	}
	if got, _ := s.SlotLSN("debezium"); got != 0 {
		t.Fatalf("offline virtual slot moved=%d", got)
	}
	if fmt.Sprint(acks1) != "[0 0 0 150]" {
		t.Fatalf("upstream ACKs=%v", acks1)
	}

	// Connector comes online later and receives the exact preserved frames.
	ln1, addr1 := startFirewallServer(t, s)
	consumeFrames(t, addr1, "debezium", 0, []byte{'B', 'R', 'I', 'C'}, 150)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if got, _ := s.SlotLSN("debezium"); got == 150 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got, _ := s.SlotLSN("debezium"); got != 150 {
		t.Fatalf("virtual ack=%d want=150", got)
	}
	_ = ln1.Close()

	// Downstream is OFFLINE again while a second transaction arrives. Source
	// progress advances independently to 250 while the virtual consumer stays at
	// 150: this is the core blast-radius isolation property.
	frames2 := relay.DemoPGOutputV1Frames(12, 200, 220, 240, 250, "2", "second")
	src2 := newPipelineSource(t, frames2)
	uc.Config.Addr = src2.addr()
	assertUpstreamShutdown(t, uc.Run(context.Background()), "upstream2")
	q2, acks2 := src2.state()
	src2.close()
	if !strings.Contains(q2, "LOGICAL 0/00000096") {
		t.Fatalf("reconnect did not start from durable 150: %q", q2)
	}
	if fmt.Sprint(acks2) != "[150 150 150 250]" {
		t.Fatalf("upstream2 ACKs=%v", acks2)
	}
	if got := s.SourceSafeLSN(); got != 250 {
		t.Fatalf("source-safe=%d want=250", got)
	}
	if got, _ := s.SlotLSN("debezium"); got != 150 {
		t.Fatalf("offline virtual=%d want=150", got)
	}

	// Crash/restart the firewall storage before the connector catches up.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = relay.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.SourceSafeLSN(); got != 250 {
		t.Fatalf("restart source-safe=%d want=250", got)
	}
	if got, _ := s.SlotLSN("debezium"); got != 150 {
		t.Fatalf("restart virtual=%d want=150", got)
	}

	ln2, addr2 := startFirewallServer(t, s)
	defer ln2.Close()
	consumeFrames(t, addr2, "debezium", 150, []byte{'B', 'R', 'I', 'C'}, 250)
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if got, _ := s.SlotLSN("debezium"); got == 250 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	got, _ := s.SlotLSN("debezium")
	t.Fatalf("post-restart catch-up ack=%d want=250", got)
}

type fakeSQLUpstream struct {
	ln      net.Listener
	mu      sync.Mutex
	queries []string
	parses  []string
}

func newFakeSQLUpstream(t *testing.T) *fakeSQLUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSQLUpstream{ln: ln}
	go f.serve()
	return f
}
func (f *fakeSQLUpstream) addr() string { return f.ln.Addr().String() }
func (f *fakeSQLUpstream) close()       { _ = f.ln.Close() }
func (f *fakeSQLUpstream) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queries), len(f.parses)
}
func (f *fakeSQLUpstream) serve() {
	c, err := f.ln.Accept()
	if err != nil {
		return
	}
	defer c.Close()
	br := bufio.NewReader(c)
	var n uint32
	if binary.Read(br, binary.BigEndian, &n) != nil || n < 8 {
		return
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(br, body); err != nil {
		return
	}
	_ = writeMessage(c, 'R', []byte{0, 0, 0, 0})
	_ = writeMessage(c, 'Z', []byte{'I'})
	for {
		typ, p, err := readMessage(br)
		if err != nil {
			return
		}
		switch typ {
		case 'Q':
			q := strings.TrimSuffix(string(p), "\x00")
			f.mu.Lock()
			f.queries = append(f.queries, q)
			f.mu.Unlock()
			_ = rowDescription(c, []col{{"answer", 25, -1}})
			v := "42-upstream"
			_ = dataRow(c, []*string{&v})
			_ = commandComplete(c, "SELECT 1")
			_ = ready(c)
		case 'P':
			_, q, _, e := parseParse(p)
			if e != nil {
				return
			}
			f.mu.Lock()
			f.parses = append(f.parses, q)
			f.mu.Unlock()
			_ = writeMessage(c, '1', nil)
		case 'B':
			_ = writeMessage(c, '2', nil)
		case 'D':
			_ = rowDescription(c, []col{{"value", 25, -1}})
		case 'E':
			v := "prepared-upstream"
			_ = dataRow(c, []*string{&v})
			_ = commandComplete(c, "SELECT 1")
		case 'S':
			_ = ready(c)
		case 'C':
			_ = writeMessage(c, '3', nil)
		case 'H':
		case 'X':
			return
		}
	}
}

func TestSQLControlPlaneVirtualizedWhileOrdinarySQLPassesThrough(t *testing.T) {
	s, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Append(relay.Record{LSN: 100, EndLSN: 100, Payload: []byte{'B', 0, 0, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}); err != nil {
		// The store is payload-agnostic, so this merely establishes source head.
		t.Fatal(err)
	}
	if err := s.CreateSlot("dbz", 0); err != nil {
		t.Fatal(err)
	}
	if err := s.Ack("dbz", 50); err != nil {
		t.Fatal(err)
	}
	up := newFakeSQLUpstream(t)
	defer up.close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = (&Server{Store: s, DBName: "postgres", UpstreamSQLAddr: up.addr()}).Serve(ln) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br, err := startupSQL(c)
	if err != nil {
		t.Fatal(err)
	}

	// Unknown ordinary SQL is transparently executed by the real source.
	if err := query(c, "SELECT 42 AS answer"); err != nil {
		t.Fatal(err)
	}
	cols, rows, err := readSQLCycle(br)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || valueByName(cols, rows[0], "answer") != "42-upstream" {
		t.Fatalf("passthrough rows=%v cols=%v", rows, cols)
	}
	qCount, pCount := up.counts()
	if qCount != 1 || pCount != 0 {
		t.Fatalf("upstream counts q=%d p=%d", qCount, pCount)
	}

	// Debezium's slot query is intercepted and MUST NOT hit upstream, because
	// upstream's hidden slot may be far ahead of the virtual consumer.
	q := "select * from pg_replication_slots where slot_name = $1 and database = $2 and plugin = $3"
	if err := sendPrepared(c, "slotq", "slotp", q, []string{"dbz", "postgres", "pgoutput"}); err != nil {
		t.Fatal(err)
	}
	cols, rows, err = readSQLCycle(br)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || valueByName(cols, rows[0], "confirmed_flush_lsn") != FormatLSN(50) {
		t.Fatalf("virtual slot row=%v", rows)
	}
	q2, p2 := up.counts()
	if q2 != 1 || p2 != 0 {
		t.Fatalf("virtual query leaked upstream: q=%d p=%d", q2, p2)
	}

	// An unrelated PreparedStatement uses the extended protocol passthrough.
	if err := sendPrepared(c, "ordinary", "ordinaryp", "SELECT $1::text", []string{"hello"}); err != nil {
		t.Fatal(err)
	}
	cols, rows, err = readSQLCycle(br)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || valueByName(cols, rows[0], "value") != "prepared-upstream" {
		t.Fatalf("prepared passthrough rows=%v cols=%v", rows, cols)
	}
	_, p3 := up.counts()
	if p3 != 1 {
		t.Fatalf("prepared upstream parse count=%d want=1", p3)
	}
}

type lifecycleSource struct {
	ln           net.Listener
	frames       []relay.Record
	createQ      chan string
	createClosed chan struct{}
	sqlQ         chan string
	startQ       chan string
	mu           sync.Mutex
	flushes      []uint64
}

func newLifecycleSource(t *testing.T, frames []relay.Record) *lifecycleSource {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &lifecycleSource{
		ln: ln, frames: frames,
		createQ: make(chan string, 4), createClosed: make(chan struct{}),
		sqlQ: make(chan string, 4), startQ: make(chan string, 4),
	}
	go s.acceptLoop()
	return s
}
func (s *lifecycleSource) close()       { _ = s.ln.Close() }
func (s *lifecycleSource) addr() string { return s.ln.Addr().String() }
func (s *lifecycleSource) acked() []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uint64(nil), s.flushes...)
}

func readStartupParamsForFake(br *bufio.Reader) (map[string]string, error) {
	var n uint32
	if err := binary.Read(br, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n < 8 {
		return nil, fmt.Errorf("bad startup length %d", n)
	}
	b := make([]byte, n-4)
	if _, err := io.ReadFull(br, b); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(b[:4]) != protocol30 {
		return nil, fmt.Errorf("bad startup protocol")
	}
	parts := strings.Split(string(b[4:]), "\x00")
	m := map[string]string{}
	for i := 0; i+1 < len(parts) && parts[i] != ""; i += 2 {
		m[parts[i]] = parts[i+1]
	}
	return m, nil
}

func (s *lifecycleSource) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}
func (s *lifecycleSource) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	params, err := readStartupParamsForFake(br)
	if err != nil {
		return
	}
	_ = writeMessage(c, 'R', []byte{0, 0, 0, 0})
	_ = writeMessage(c, 'Z', []byte{'I'})
	typ, p, err := readMessage(br)
	if err != nil || typ != 'Q' {
		return
	}
	q := strings.TrimSuffix(string(p), "\x00")
	repl := strings.EqualFold(params["replication"], "database") || params["replication"] == "1"
	upper := strings.ToUpper(strings.TrimSpace(q))

	if repl && upper == "IDENTIFY_SYSTEM" {
		systemID, timeline, xlogpos, dbname := "7350000000000000001", "1", "0/00001000", "postgres"
		_ = writeMessage(c, 'D', makeTextDataRowForLifecycle(&systemID, &timeline, &xlogpos, &dbname))
		_ = writeMessage(c, 'C', append([]byte("IDENTIFY_SYSTEM"), 0))
		_ = writeMessage(c, 'Z', []byte{'I'})
		typ, p, err = readMessage(br)
		if err != nil || typ != 'Q' {
			return
		}
		q = strings.TrimSuffix(string(p), "\x00")
		upper = strings.ToUpper(strings.TrimSpace(q))
	}

	if repl && strings.HasPrefix(upper, "CREATE_REPLICATION_SLOT") {
		s.createQ <- q
		slot, cp, snap, plugin := "dbz", "0/00001000", "00000003-0000001A-1", "pgoutput"
		_ = writeMessage(c, 'D', makeTextDataRowForLifecycle(&slot, &cp, &snap, &plugin))
		_ = writeMessage(c, 'C', append([]byte("CREATE_REPLICATION_SLOT"), 0))
		_ = writeMessage(c, 'Z', []byte{'I'})
		// Exported PostgreSQL snapshots remain valid only while this creator
		// connection remains open. Observe that the firewall holds it until
		// downstream transitions to START_REPLICATION.
		one := make([]byte, 1)
		_, _ = c.Read(one)
		select {
		case <-s.createClosed:
		default:
			close(s.createClosed)
		}
		return
	}
	if repl && strings.HasPrefix(upper, "START_REPLICATION") {
		s.startQ <- q
		_ = writeMessage(c, 'W', []byte{0, 0, 0})
		for _, f := range s.frames {
			msg := make([]byte, 25+len(f.Payload))
			msg[0] = 'w'
			binary.BigEndian.PutUint64(msg[1:9], f.LSN)
			binary.BigEndian.PutUint64(msg[9:17], f.EndLSN)
			binary.BigEndian.PutUint64(msg[17:25], uint64(pgMicros(time.Now())))
			copy(msg[25:], f.Payload)
			if writeMessage(c, 'd', msg) != nil {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			t, st, err := readMessage(br)
			if err != nil || t != 'd' || len(st) < 17 || st[0] != 'r' {
				return
			}
			flush := binary.BigEndian.Uint64(st[9:17])
			s.mu.Lock()
			s.flushes = append(s.flushes, flush)
			s.mu.Unlock()
		}
		return
	}
	if !repl {
		s.sqlQ <- q
		_ = writeMessage(c, 'C', append([]byte("SET"), 0))
		_ = writeMessage(c, 'Z', []byte{'I'})
		return
	}
}
func makeTextDataRowForLifecycle(vals ...*string) []byte {
	p := appendU16(nil, uint16(len(vals)))
	for _, v := range vals {
		if v == nil {
			p = appendU32(p, ^uint32(0))
			continue
		}
		p = appendU32(p, uint32(len(*v)))
		p = append(p, []byte(*v)...)
	}
	return p
}

func TestRealisticSlotSnapshotLifecycleBridgesActualSourceToken(t *testing.T) {
	base := uint64(0x1000)
	frames := relay.DemoPGOutputV1Frames(42, 0x1010, 0x1020, 0x1030, 0x1040, "42", "snapshot-bridge")
	source := newLifecycleSource(t, frames)
	defer source.close()

	store, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &Server{
		Store: store, DBName: "postgres",
		UpstreamSQLAddr: source.addr(), UpstreamReplicationAddr: source.addr(),
		UpstreamUser: "postgres", UpstreamDatabase: "postgres",
	}
	go func() { _ = srv.Serve(ln) }()

	// 1) Unmodified replication-protocol client creates slot and receives the
	// exact consistent point + exported snapshot token returned by source.
	rc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rbr, err := startup(rc)
	if err != nil {
		t.Fatal(err)
	}
	if err := query(rc, `CREATE_REPLICATION_SLOT "dbz" LOGICAL pgoutput (SNAPSHOT 'export', FAILOVER true)`); err != nil {
		t.Fatal(err)
	}
	var cp, snapshot string
	for {
		typ, p, err := readMessage(rbr)
		if err != nil {
			t.Fatal(err)
		}
		if typ == 'D' {
			vals, err := parseTextDataRowForTest(p)
			if err != nil {
				t.Fatal(err)
			}
			if len(vals) >= 3 {
				if vals[1] != nil {
					cp = *vals[1]
				}
				if vals[2] != nil {
					snapshot = *vals[2]
				}
			}
		}
		if typ == 'Z' {
			break
		}
	}
	if cp != FormatLSN(base) {
		t.Fatalf("consistent point=%s want=%s", cp, FormatLSN(base))
	}
	if snapshot != "00000003-0000001A-1" {
		t.Fatalf("snapshot=%q: firewall did not preserve real source token", snapshot)
	}
	if store.BaseLSN() != base || store.SourceSafeLSN() != base {
		t.Fatalf("baseline base=%x safe=%x want=%x", store.BaseLSN(), store.SourceSafeLSN(), base)
	}
	if got, _ := store.SlotLSN("dbz"); got != base {
		t.Fatalf("virtual slot=%x want baseline=%x", got, base)
	}
	select {
	case q := <-source.createQ:
		if !strings.Contains(q, "FAILOVER true") || !strings.Contains(q, "SNAPSHOT 'export'") {
			t.Fatalf("source create query=%q", q)
		}
	case <-time.After(time.Second):
		t.Fatal("source CREATE not observed")
	}
	select {
	case <-source.createClosed:
		t.Fatal("exported snapshot lease closed before JDBC snapshot import")
	case <-time.After(25 * time.Millisecond):
	}

	// 2) Normal SQL is proxied to the real source, including the exact exported
	// snapshot token. The firewall does not synthesize MVCC snapshot semantics.
	sc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sbr, err := startupSQL(sc)
	if err != nil {
		t.Fatal(err)
	}
	setSnap := "SET TRANSACTION SNAPSHOT '" + snapshot + "'"
	if err := query(sc, setSnap); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSQLCycle(sbr); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-source.sqlQ:
		if got != setSnap {
			t.Fatalf("upstream snapshot SQL=%q want=%q", got, setSnap)
		}
	case <-time.After(time.Second):
		t.Fatal("snapshot SQL not proxied")
	}
	_ = sc.Close()
	select {
	case <-source.createClosed:
		t.Fatal("lease closed before START_REPLICATION")
	case <-time.After(25 * time.Millisecond):
	}

	// 3) START releases the snapshot lease, starts hidden source streaming at the
	// consistent point, and forwards the complete pgoutput option semantics.
	startQ := fmt.Sprintf("START_REPLICATION SLOT dbz LOGICAL %s (proto_version '1', publication_names 'dbz_publication', messages 'true', binary 'false', origin 'any')", FormatLSN(base))
	if err := query(rc, startQ); err != nil {
		t.Fatal(err)
	}
	if typ, _, err := readMessage(rbr); err != nil || typ != 'W' {
		t.Fatalf("downstream CopyBoth typ=%q err=%v", typ, err)
	}
	select {
	case <-source.createClosed:
	case <-time.After(time.Second):
		t.Fatal("snapshot creator lease not released on START")
	}
	select {
	case q := <-source.startQ:
		for _, want := range []string{`LOGICAL 0/00001000`, `proto_version '1'`, `publication_names 'dbz_publication'`, `messages 'true'`, `binary 'false'`, `origin 'any'`} {
			if !strings.Contains(q, want) {
				t.Fatalf("source START=%q missing %q", q, want)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("hidden source START_REPLICATION not observed")
	}

	// 4) Receive exact B/R(LSN 0)/I/C frames through virtual endpoint and ACK.
	var kinds []byte
	for len(kinds) < 4 {
		typ, p, err := readMessage(rbr)
		if err != nil {
			t.Fatal(err)
		}
		if typ != 'd' || len(p) < 26 || p[0] != 'w' {
			continue
		}
		msgs, err := pgoutput.ParseV1(p[25:])
		if err != nil {
			t.Fatal(err)
		}
		if len(msgs) != 1 {
			t.Fatalf("messages/frame=%d", len(msgs))
		}
		kinds = append(kinds, msgs[0].Kind)
	}
	if string(kinds) != "BRIC" {
		t.Fatalf("kinds=%q want BRIC", string(kinds))
	}
	ack := uint64(0x1040)
	status := make([]byte, 34)
	status[0] = 'r'
	binary.BigEndian.PutUint64(status[1:9], ack)
	binary.BigEndian.PutUint64(status[9:17], ack)
	binary.BigEndian.PutUint64(status[17:25], ack)
	binary.BigEndian.PutUint64(status[25:33], uint64(pgMicros(time.Now())))
	if err := writeMessage(rc, 'd', status); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if got, _ := store.SlotLSN("dbz"); got == ack {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got, _ := store.SlotLSN("dbz"); got != ack {
		t.Fatalf("virtual ACK=%x want=%x", got, ack)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if store.SourceSafeLSN() == ack && len(source.acked()) == 4 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if store.SourceSafeLSN() != ack {
		t.Fatalf("source-safe=%x want=%x", store.SourceSafeLSN(), ack)
	}
	if got := source.acked(); len(got) != 4 || got[len(got)-1] != ack {
		t.Fatalf("source ACKs=%v", got)
	}
	_ = writeMessage(rc, 'c', nil)
	_ = rc.Close()
}

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
}

func TestDownstreamTLSAndSCRAM(t *testing.T) {
	st, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := &Server{Store: st, DBName: "postgres", TLSConfig: testTLSConfig(t), Users: map[string]string{"dbz": "super-secret"}}
	go func() { _ = s.Serve(ln) }()
	cfg := upstream.Config{Addr: ln.Addr().String(), User: "dbz", Password: "super-secret", Database: "postgres", TLSMode: "require"}
	c, _, err := upstream.ConnectSQL(cfg)
	if err != nil {
		t.Fatalf("TLS/SCRAM connect: %v", err)
	}
	_ = c.Close()
	cfg.Password = "wrong"
	if c, _, err := upstream.ConnectSQL(cfg); err == nil {
		_ = c.Close()
		t.Fatal("wrong SCRAM password accepted")
	}
}

type cancelAwareSQLUpstream struct {
	ln       net.Listener
	cancelCh chan [2]uint32
}

func newCancelAwareSQLUpstream(t *testing.T) *cancelAwareSQLUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &cancelAwareSQLUpstream{ln: ln, cancelCh: make(chan [2]uint32, 4)}
	go f.acceptLoop()
	return f
}
func (f *cancelAwareSQLUpstream) addr() string { return f.ln.Addr().String() }
func (f *cancelAwareSQLUpstream) close()       { _ = f.ln.Close() }
func (f *cancelAwareSQLUpstream) acceptLoop() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}
func (f *cancelAwareSQLUpstream) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	var n uint32
	if binary.Read(br, binary.BigEndian, &n) != nil || n < 8 {
		return
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(br, body); err != nil {
		return
	}
	code := binary.BigEndian.Uint32(body[:4])
	if code == cancelRequest && n == 16 && len(body) == 12 {
		f.cancelCh <- [2]uint32{binary.BigEndian.Uint32(body[4:8]), binary.BigEndian.Uint32(body[8:12])}
		return
	}
	if code != protocol30 {
		return
	}
	_ = writeMessage(c, 'R', []byte{0, 0, 0, 0})
	bk := make([]byte, 8)
	binary.BigEndian.PutUint32(bk[:4], 4242)
	binary.BigEndian.PutUint32(bk[4:], 31337)
	_ = writeMessage(c, 'K', bk)
	_ = writeMessage(c, 'Z', []byte{'I'})
	for {
		typ, p, err := readMessage(br)
		if err != nil {
			return
		}
		if typ == 'Q' {
			_ = rowDescription(c, []col{{"answer", 25, -1}})
			v := "ok"
			_ = dataRow(c, []*string{&v})
			_ = commandComplete(c, "SELECT 1")
			_ = ready(c)
		} else if typ == 'X' {
			return
		}
		_ = p
	}
}

func startupSQLWithBackendKey(c net.Conn) (*bufio.Reader, uint32, uint32, error) {
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, protocol30)
	for _, kv := range [][2]string{{"user", "test"}, {"database", "postgres"}} {
		body = append(body, []byte(kv[0])...)
		body = append(body, 0)
		body = append(body, []byte(kv[1])...)
		body = append(body, 0)
	}
	body = append(body, 0)
	p := make([]byte, 4)
	binary.BigEndian.PutUint32(p, uint32(len(body)+4))
	p = append(p, body...)
	if _, err := c.Write(p); err != nil {
		return nil, 0, 0, err
	}
	br := bufio.NewReader(c)
	var pid, key uint32
	for {
		typ, p, err := readMessage(br)
		if err != nil {
			return nil, 0, 0, err
		}
		if typ == 'K' && len(p) == 8 {
			pid = binary.BigEndian.Uint32(p[:4])
			key = binary.BigEndian.Uint32(p[4:])
		}
		if typ == 'Z' {
			return br, pid, key, nil
		}
	}
}

func TestCancelRequestRoutesToExactUpstreamBackend(t *testing.T) {
	up := newCancelAwareSQLUpstream(t)
	defer up.close()
	st, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &Server{Store: st, DBName: "postgres", UpstreamSQLAddr: up.addr()}
	go func() { _ = srv.Serve(ln) }()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	br, pid, key, err := startupSQLWithBackendKey(c)
	if err != nil {
		t.Fatal(err)
	}
	if pid == 0 || key == 0 {
		t.Fatalf("missing downstream backend key pid=%d key=%d", pid, key)
	}
	// Force creation of the upstream SQL proxy and therefore capture its real
	// BackendKeyData before sending the out-of-band cancellation.
	if err := query(c, "SELECT 42"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSQLCycle(br); err != nil {
		t.Fatal(err)
	}

	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 16)
	binary.BigEndian.PutUint32(packet[:4], 16)
	binary.BigEndian.PutUint32(packet[4:8], cancelRequest)
	binary.BigEndian.PutUint32(packet[8:12], pid)
	binary.BigEndian.PutUint32(packet[12:16], key)
	if _, err := cc.Write(packet); err != nil {
		t.Fatal(err)
	}
	_ = cc.Close()
	select {
	case got := <-up.cancelCh:
		if got != [2]uint32{4242, 31337} {
			t.Fatalf("upstream cancel=%v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("upstream did not receive routed CancelRequest")
	}
	_ = c.Close()
}
