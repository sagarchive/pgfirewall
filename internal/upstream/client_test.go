package upstream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"pgfirewall/internal/pgoutput"
	"pgfirewall/internal/relay"
)

type fakeSource struct {
	ln      net.Listener
	mu      sync.Mutex
	flushes []uint64
	err     error
}

func newFakeSource(t *testing.T, records []relay.Record) *fakeSource {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSource{ln: ln}
	go f.serve(records)
	return f
}

func (f *fakeSource) close()       { _ = f.ln.Close() }
func (f *fakeSource) addr() string { return f.ln.Addr().String() }
func (f *fakeSource) acked() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint64(nil), f.flushes...)
}
func (f *fakeSource) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeSource) serve(records []relay.Record) {
	c, err := f.ln.Accept()
	if err != nil {
		f.setErr(err)
		return
	}
	defer c.Close()
	br := bufio.NewReader(c)
	var startupLen uint32
	if err := binary.Read(br, binary.BigEndian, &startupLen); err != nil {
		f.setErr(err)
		return
	}
	if startupLen < 8 {
		f.setErr(fmt.Errorf("bad startup len"))
		return
	}
	body := make([]byte, startupLen-4)
	if _, err := io.ReadFull(br, body); err != nil {
		f.setErr(err)
		return
	}
	if binary.BigEndian.Uint32(body[:4]) != protocol30 {
		f.setErr(fmt.Errorf("bad protocol"))
		return
	}
	if err := writeAuthOK(c); err != nil {
		f.setErr(err)
		return
	}
	if err := writeMessage(c, 'Z', []byte{'I'}); err != nil {
		f.setErr(err)
		return
	}
	typ, q, err := readMessage(br)
	if err != nil {
		f.setErr(err)
		return
	}
	if typ != 'Q' || !strings.HasPrefix(strings.ToUpper(string(q)), "IDENTIFY_SYSTEM") {
		f.setErr(fmt.Errorf("unexpected identify query %q %q", typ, string(q)))
		return
	}
	systemID, timeline, pos, db := "7350000000000000001", "1", "0/00000000", "postgres"
	if err := writeMessage(c, 'D', textDataRow(&systemID, &timeline, &pos, &db)); err != nil {
		f.setErr(err)
		return
	}
	_ = writeMessage(c, 'C', append([]byte("IDENTIFY_SYSTEM"), 0))
	_ = writeMessage(c, 'Z', []byte{'I'})
	typ, q, err = readMessage(br)
	if err != nil {
		f.setErr(err)
		return
	}
	if typ != 'Q' || !strings.HasPrefix(strings.ToUpper(string(q)), "START_REPLICATION") {
		f.setErr(fmt.Errorf("unexpected query %q %q", typ, string(q)))
		return
	}
	if err := writeMessage(c, 'W', []byte{0, 0, 0}); err != nil {
		f.setErr(err)
		return
	}
	for _, r := range records {
		p := make([]byte, 25+len(r.Payload))
		p[0] = 'w'
		binary.BigEndian.PutUint64(p[1:9], r.LSN)
		binary.BigEndian.PutUint64(p[9:17], r.EndLSN)
		binary.BigEndian.PutUint64(p[17:25], uint64(pgMicros(time.Now())))
		copy(p[25:], r.Payload)
		if err := writeMessage(c, 'd', p); err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		typ, status, err := readMessage(br)
		if err != nil {
			// A durability failure is expected to disconnect without ACK.
			return
		}
		if typ != 'd' || len(status) < 17 || status[0] != 'r' {
			f.setErr(fmt.Errorf("unexpected status message"))
			return
		}
		flush := binary.BigEndian.Uint64(status[9:17])
		f.mu.Lock()
		f.flushes = append(f.flushes, flush)
		f.mu.Unlock()
	}
}

func writeAuthOK(w io.Writer) error {
	p := make([]byte, 4)
	return writeMessage(w, 'R', p)
}

func TestUpstreamACKHappensOnlyAfterDurableAppend(t *testing.T) {
	records := relay.DemoPGOutputV1Frames(7, 100, 120, 140, 150, "1", "hello")
	f := newFakeSource(t, records)
	defer f.close()
	s, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cl := &Client{Config: Config{Addr: f.addr(), User: "postgres", Database: "postgres", Slot: "hidden_dbz", Publication: "dbz_pub"}, Store: s}
	err = cl.Run(context.Background())
	if err == nil || !errors.Is(err, io.EOF) {
		// The fake source closes after the last ACK, so EOF is the expected stop.
		t.Fatalf("run err=%v want EOF", err)
	}
	if got := f.acked(); len(got) != 4 || got[0] != 0 || got[1] != 0 || got[2] != 0 || got[3] != 150 {
		t.Fatalf("upstream flush ACKs=%v want [0 0 0 150]", got)
	}
	if got := s.SourceSafeLSN(); got != 150 {
		t.Fatalf("source-safe=%d want=150", got)
	}
}

func TestUpstreamNeverACKsRecordWhoseDurabilityBarrierFails(t *testing.T) {
	records := relay.DemoPGOutputV1Frames(8, 100, 120, 140, 150, "2", "failure")
	f := newFakeSource(t, records)
	defer f.close()
	s, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	calls := 0
	s.SetBeforeSyncHookForTest(func() error {
		calls++
		if calls == 2 {
			return errors.New("simulated durable-media failure")
		}
		return nil
	})
	cl := &Client{Config: Config{Addr: f.addr(), User: "postgres", Database: "postgres", Slot: "hidden_dbz", Publication: "dbz_pub"}, Store: s}
	err = cl.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "durability barrier") {
		t.Fatalf("run err=%v want durability barrier failure", err)
	}
	// Give the fake source goroutine a moment to observe connection close.
	time.Sleep(20 * time.Millisecond)
	if got := f.acked(); len(got) != 1 || got[0] != 0 {
		t.Fatalf("upstream ACKed non-durable data: flushes=%v", got)
	}
	if got := s.SourceSafeLSN(); got != 0 {
		t.Fatalf("source-safe=%d want=0", got)
	}
}

func textDataRow(vals ...*string) []byte {
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, uint16(len(vals)))
	for _, v := range vals {
		b := make([]byte, 4)
		if v == nil {
			binary.BigEndian.PutUint32(b, ^uint32(0))
			p = append(p, b...)
			continue
		}
		binary.BigEndian.PutUint32(b, uint32(len(*v)))
		p = append(p, b...)
		p = append(p, []byte(*v)...)
	}
	return p
}

func TestCreateLogicalSlotLeaseKeepsExportedSnapshotConnectionOpen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan struct{})
	queryCh := make(chan string, 1)
	go func() {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		var n uint32
		if binary.Read(br, binary.BigEndian, &n) != nil {
			return
		}
		body := make([]byte, n-4)
		if _, e := io.ReadFull(br, body); e != nil {
			return
		}
		_ = writeAuthOK(c)
		_ = writeMessage(c, 'Z', []byte{'I'})
		typ, q, e := readMessage(br)
		if e != nil || typ != 'Q' || !strings.HasPrefix(strings.ToUpper(string(q)), "IDENTIFY_SYSTEM") {
			return
		}
		systemID, timeline, xpos, db := "7350000000000000001", "1", "0/00001234", "postgres"
		_ = writeMessage(c, 'D', textDataRow(&systemID, &timeline, &xpos, &db))
		_ = writeMessage(c, 'C', append([]byte("IDENTIFY_SYSTEM"), 0))
		_ = writeMessage(c, 'Z', []byte{'I'})
		typ, q, e = readMessage(br)
		if e != nil || typ != 'Q' {
			return
		}
		queryCh <- strings.TrimSuffix(string(q), "\x00")
		slot, cp, snap, plugin := "hidden_dbz", "0/00001234", "00000003-0000001A-1", "pgoutput"
		_ = writeMessage(c, 'D', textDataRow(&slot, &cp, &snap, &plugin))
		_ = writeMessage(c, 'C', append([]byte("CREATE_REPLICATION_SLOT"), 0))
		_ = writeMessage(c, 'Z', []byte{'I'})
		// Exported snapshot creator must remain connected until lease Close.
		one := make([]byte, 1)
		_, _ = c.Read(one)
		close(closed)
	}()
	lease, err := CreateLogicalSlotLease(Config{Addr: ln.Addr().String(), User: "postgres", Database: "postgres"}, "hidden_dbz", CreateSlotOptions{ExportSnapshot: true, Failover: true})
	if err != nil {
		t.Fatal(err)
	}
	if lease.ConsistentPoint != 0x1234 || lease.SnapshotName != "00000003-0000001A-1" {
		t.Fatalf("lease=%+v", lease)
	}
	q := <-queryCh
	if !strings.Contains(q, "SNAPSHOT 'export'") || !strings.Contains(q, "FAILOVER true") {
		t.Fatalf("create query=%q", q)
	}
	select {
	case <-closed:
		t.Fatal("snapshot lease connection closed too early")
	case <-time.After(20 * time.Millisecond):
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("source did not observe lease close")
	}
}

func TestSourceSafeUsesCommitEndLSNNotXLogDataWalEnd(t *testing.T) {
	frames := relay.DemoPGOutputV1Frames(99, 100, 120, 140, 150, "9", "exact-boundary")
	// A walsender CopyData walEnd is a transport/server WAL position and can be
	// ahead of the logical transaction's COMMIT end_lsn. Never ACK that extra gap.
	frames[3].EndLSN = 180
	f := newFakeSource(t, frames)
	defer f.close()
	s, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cl := &Client{Config: Config{Addr: f.addr(), User: "postgres", Database: "postgres", Slot: "hidden", Publication: "p"}, Store: s}
	_ = cl.Run(context.Background())
	if got := s.DurableLSN(); got != 180 {
		t.Fatalf("durable=%d want=180", got)
	}
	if got := s.SourceSafeLSN(); got != 150 {
		t.Fatalf("source-safe=%d want commit end_lsn 150", got)
	}
	acks := f.acked()
	if len(acks) == 0 || acks[len(acks)-1] != 150 {
		t.Fatalf("acks=%v want final 150", acks)
	}
}

func TestExpectedSystemIdentifierMismatchFailsBeforeStreaming(t *testing.T) {
	frames := relay.DemoPGOutputV1Frames(1, 100, 110, 120, 130, "1", "identity")
	f := newFakeSource(t, frames)
	defer f.close()
	st, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cl := &Client{Config: Config{Addr: f.addr(), User: "postgres", Database: "postgres", Slot: "hidden", Publication: "p", ExpectedSystemID: "definitely-not-the-source"}, Store: st}
	err = cl.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "system identifier mismatch") {
		t.Fatalf("expected identity mismatch, got %v", err)
	}
	if got := f.acked(); len(got) != 0 {
		t.Fatalf("source received ACK despite identity mismatch: %v", got)
	}
	if st.DurableLSN() != 0 || st.SourceSafeLSN() != 0 {
		t.Fatalf("relay mutated durable=%d safe=%d", st.DurableLSN(), st.SourceSafeLSN())
	}
}

func TestXLogDataFrameIsSplitAtCommitBoundary(t *testing.T) {
	st, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// One transport frame contains an entire transaction followed by BEGIN of
	// the next transaction. A safe implementation may ACK only the first COMMIT
	// and must keep the following BEGIN out of the committed replay prefix.
	first := relay.DemoPGOutputTxn(1, 140, 150, "1", "first")
	var next bytes.Buffer
	next.WriteByte('B')
	_ = binary.Write(&next, binary.BigEndian, uint64(250))
	_ = binary.Write(&next, binary.BigEndian, int64(1))
	_ = binary.Write(&next, binary.BigEndian, uint32(2))
	payload := append(append([]byte(nil), first...), next.Bytes()...)
	d, err := pgoutput.NewDecoder(pgoutput.Options{ProtocolVersion: 1, PublicationNames: "p", Streaming: "off", Origin: "any"})
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := d.Parse(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := appendPGOutputFrame(st, 100, 260, payload, msgs); err != nil {
		t.Fatal(err)
	}
	if got := st.SourceSafeLSN(); got != 150 {
		t.Fatalf("safe=%d want=150", got)
	}
	committed, err := st.ReadCommittedFromSeq(0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(committed) != 1 {
		t.Fatalf("committed frames=%d want=1", len(committed))
	}
	if bytes.Contains(committed[0].Payload, next.Bytes()) {
		t.Fatal("next transaction BEGIN leaked into committed prefix")
	}
	if got := st.DurableLSN(); got != 260 {
		t.Fatalf("durable=%d want=260", got)
	}
}
