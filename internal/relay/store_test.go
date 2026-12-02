package relay

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"pgfirewall/internal/archive"
	"testing"
)

func TestDurableFanoutAndRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSlot("fast", 0); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSlot("slow", 0); err != nil {
		t.Fatal(err)
	}

	var last uint64
	for i := 0; i < 50; i++ {
		start := last
		last += uint64(100 + i)
		payload := bytes.Repeat([]byte{byte(i)}, 1024)
		if err := s.Append(Record{LSN: start, EndLSN: last, Payload: payload}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Ack("fast", last); err != nil {
		t.Fatal(err)
	}
	if got := s.DurableLSN(); got != last {
		t.Fatalf("durable=%d want=%d", got, last)
	}
	if got, _ := s.SlotLSN("slow"); got != 0 {
		t.Fatalf("slow moved: %d", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.DurableLSN(); got != last {
		t.Fatalf("after restart durable=%d want=%d", got, last)
	}
	if got, _ := s.SlotLSN("fast"); got != last {
		t.Fatalf("fast=%d want=%d", got, last)
	}
	recs, err := s.Read("slow", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 50 {
		t.Fatalf("slow replay records=%d want=50", len(recs))
	}
	if !bytes.Equal(recs[17].Payload, bytes.Repeat([]byte{17}, 1024)) {
		t.Fatal("payload mismatch")
	}
}

func TestRecoversTruncatedTail(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	_ = s.Append(Record{LSN: 0, EndLSN: 100, Payload: []byte("ok")})
	_ = s.Close()
	p := filepath.Join(dir, "relay.log")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("PGR1partial"))
	_ = f.Close()
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.DurableLSN() != 100 {
		t.Fatalf("durable=%d", s.DurableLSN())
	}
}

func TestVirtualSlotCanRewindWithinRetainedHistory(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.CreateSlot("consumer", 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		start := uint64(i * 100)
		end := uint64((i + 1) * 100)
		if err := s.Append(Record{LSN: start, EndLSN: end, Payload: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate a connector ACKing everything. PostgreSQL itself cannot move
	// confirmed_flush_lsn backwards after this point.
	if err := s.Ack("consumer", 500); err != nil {
		t.Fatal(err)
	}
	if recs, err := s.Read("consumer", 10); err != nil || len(recs) != 0 {
		t.Fatalf("expected no records after full ack, got %d err=%v", len(recs), err)
	}

	// Administrative rewind restores the last three records from relay history.
	if err := s.RewindSlot("consumer", 200); err != nil {
		t.Fatal(err)
	}
	recs, err := s.Read("consumer", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 {
		t.Fatalf("replayed=%d want=3", len(recs))
	}
	if recs[0].LSN != 200 || recs[2].EndLSN != 500 {
		t.Fatalf("unexpected rewind range: first=%d last=%d", recs[0].LSN, recs[2].EndLSN)
	}
}

func TestFailedDurabilityBoundaryNeverAdvancesSourceSafeLSN(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(Record{LSN: 0, EndLSN: 100, Payload: []byte("durable")}); err != nil {
		t.Fatal(err)
	}
	s.SetBeforeSyncHookForTest(func() error { return errors.New("simulated fsync barrier failure") })
	if err := s.Append(Record{LSN: 100, EndLSN: 200, Payload: []byte("must-not-ack")}); err == nil {
		t.Fatal("expected injected durability failure")
	}
	if got := s.SourceSafeLSN(); got != 100 {
		t.Fatalf("source-safe LSN advanced across failed durability barrier: got=%d want=100", got)
	}
	s.SetBeforeSyncHookForTest(nil)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// The failed record was rolled back from the append log; reopening cannot
	// accidentally reinterpret it as durable progress.
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.SourceSafeLSN(); got != 100 {
		t.Fatalf("after restart source-safe=%d want=100", got)
	}
	recs, err := s.ReadFrom(0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || string(recs[0].Payload) != "durable" {
		t.Fatalf("unexpected recovered records: %+v", recs)
	}
}

func TestExplicitAdvanceCannotRewindAndCannotPassDurableHead(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Append(Record{LSN: 0, EndLSN: 1000, Payload: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSlot("dbz", 100); err != nil {
		t.Fatal(err)
	}
	if got, err := s.AdvanceSlot("dbz", 800); err != nil || got != 800 {
		t.Fatalf("advance got=%d err=%v", got, err)
	}
	if _, err := s.AdvanceSlot("dbz", 700); err == nil {
		t.Fatal("expected backward pg_replication_slot_advance to fail")
	}
	if _, err := s.AdvanceSlot("dbz", 1200); err == nil {
		t.Fatal("expected advance past durable history to fail")
	}
}

func TestZeroLSNMetadataUsesSequenceNotProgressCursor(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	frames := DemoPGOutputV1Frames(9, 100, 120, 140, 150, "9", "hello")
	for _, f := range frames {
		if err := s.Append(f); err != nil {
			t.Fatal(err)
		}
	}
	if got := s.SourceSafeLSN(); got != 150 {
		t.Fatalf("source-safe=%d want=150", got)
	}

	// Resume after BEGIN's LSN. PostgreSQL may re-emit the zero-LSN Relation
	// metadata before the next row change; the relay must do the same instead of
	// dropping it or looping on LSN 0.
	seq := s.StartSeqAfterLSN(100)
	if seq != 1 {
		t.Fatalf("start seq=%d want=1", seq)
	}
	recs, err := s.ReadFromSeq(seq, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 {
		t.Fatalf("records=%d want=3", len(recs))
	}
	if recs[0].EndLSN != 0 || len(recs[0].Payload) == 0 || recs[0].Payload[0] != 'R' {
		t.Fatalf("first replayed frame must be zero-LSN Relation: %+v", recs[0])
	}
	if recs[1].EndLSN != 120 || recs[1].Payload[0] != 'I' {
		t.Fatalf("second=%+v", recs[1])
	}
	if recs[2].EndLSN != 150 || recs[2].Payload[0] != 'C' {
		t.Fatalf("third=%+v", recs[2])
	}

	// Sequence iteration consumes the zero-LSN frame exactly once.
	next, err := s.ReadFromSeq(recs[0].Seq, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(next) != 2 || next[0].Payload[0] != 'I' {
		t.Fatalf("next=%+v", next)
	}
}

func TestNonZeroBaseLSNPersistsBeforeFirstFrame(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InitializeBaseLSN(0x1234); err != nil {
		t.Fatal(err)
	}
	if got := s.SourceSafeLSN(); got != 0x1234 {
		t.Fatalf("source-safe=%x want=1234", got)
	}
	if err := s.CreateSlot("dbz", 0x1234); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.BaseLSN(); got != 0x1234 {
		t.Fatalf("base=%x", got)
	}
	if got := s.SourceSafeLSN(); got != 0x1234 {
		t.Fatalf("durable baseline=%x", got)
	}
	if got, _ := s.SlotLSN("dbz"); got != 0x1234 {
		t.Fatalf("slot=%x", got)
	}
	if recs, err := s.ReadFrom(0x1234, 10); err != nil || len(recs) != 0 {
		t.Fatalf("recs=%v err=%v", recs, err)
	}
}

func TestUnsafeTransactionTailIsHiddenAndRolledBack(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InitializeBaseLSN(100); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSlot("dbz", 100); err != nil {
		t.Fatal(err)
	}

	// Simulate BEGIN + row bytes that made it to disk, but no COMMIT.
	if err := s.Append(Record{LSN: 110, EndLSN: 110, Payload: []byte("B"), HoldSourceAck: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(Record{LSN: 120, EndLSN: 120, Payload: []byte("I"), HoldSourceAck: true}); err != nil {
		t.Fatal(err)
	}
	if got := s.DurableLSN(); got != 120 {
		t.Fatalf("durable=%d want=120", got)
	}
	if got := s.SourceSafeLSN(); got != 100 {
		t.Fatalf("source-safe=%d want=100", got)
	}
	if recs, err := s.ReadCommittedFromSeq(0, 10); err != nil || len(recs) != 0 {
		t.Fatalf("unsafe tail leaked downstream: len=%d err=%v", len(recs), err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Crash recovery remembers the tail is unsafe, then reconnect preparation
	// truncates it so the source can replay the whole transaction cleanly.
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.DurableLSN(); got != 120 {
		t.Fatalf("restart durable=%d want=120", got)
	}
	if got := s.SourceSafeLSN(); got != 100 {
		t.Fatalf("restart safe=%d want=100", got)
	}
	if err := s.RollbackUnsafeTail(); err != nil {
		t.Fatal(err)
	}
	if got := s.DurableLSN(); got != 100 {
		t.Fatalf("post-rollback durable=%d want=100", got)
	}
	if got := s.SourceSafeSeq(); got != 0 {
		t.Fatalf("post-rollback safe seq=%d want=0", got)
	}
}

func TestSpoolCapacityFailsBeforeWrite(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetMaxLogBytes(int64(headerSize + trailerSize + 4))
	if err := s.Append(Record{LSN: 10, EndLSN: 10, Payload: []byte("1234")}); err != nil {
		t.Fatal(err)
	}
	before := s.Stats().LogBytes
	if err := s.Append(Record{LSN: 20, EndLSN: 20, Payload: []byte("x")}); !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("err=%v", err)
	}
	if got := s.Stats().LogBytes; got != before {
		t.Fatalf("capacity failure changed log: %d -> %d", before, got)
	}
	if got := s.SourceSafeLSN(); got != 10 {
		t.Fatalf("safe=%d want=10", got)
	}
}

func TestCompactOnlyWhenCaughtUp(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Append(Record{LSN: 100, EndLSN: 100, Payload: []byte("a")}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSlot("dbz", 0); err != nil {
		t.Fatal(err)
	}
	if err := s.CompactAllCaughtUp(); err == nil {
		t.Fatal("compacted while consumer lagged")
	}
	if err := s.Ack("dbz", 100); err != nil {
		t.Fatal(err)
	}
	if err := s.CompactAllCaughtUp(); err != nil {
		t.Fatal(err)
	}
	st := s.Stats()
	if st.LogBytes != 0 || st.Entries != 0 || st.BaseLSN != 100 || st.SourceSafeLSN != 100 {
		t.Fatalf("stats=%+v", st)
	}
}

func TestStreamBindingPersistsAcrossRestart(t *testing.T) {
	d := t.TempDir()
	s, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BindStream("dbz", "proto_version '1', publication_names 'p'"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	slot, opts, ok := s.StreamBinding()
	if !ok || slot != "dbz" || opts != "proto_version '1', publication_names 'p'" {
		t.Fatalf("binding=%q %q %v", slot, opts, ok)
	}
}

type failingMirror struct{}

func (failingMirror) Put(string, []byte) error { return errors.New("mirror down") }

func TestRequiredCommitMirrorBlocksSourceSafeProgress(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetCommitMirror(failingMirror{}, true)
	if err := s.Append(Record{LSN: 100, EndLSN: 100, Payload: []byte("B"), HoldSourceAck: true}); err != nil {
		t.Fatal(err)
	}
	err = s.Append(Record{LSN: 120, EndLSN: 140, SourceAckLSN: 130, Payload: []byte("C")})
	if err == nil || !strings.Contains(err.Error(), "required commit mirror") {
		t.Fatalf("err=%v", err)
	}
	if got := s.SourceSafeLSN(); got != 0 {
		t.Fatalf("safe advanced despite mirror failure: %d", got)
	}
	if got := s.DurableLSN(); got != 140 {
		t.Fatalf("durable=%d want locally durable but unmirrored 140", got)
	}
	if err := s.RollbackUnsafeTail(); err != nil {
		t.Fatal(err)
	}
	if got := s.DurableLSN(); got != 0 {
		t.Fatalf("durable=%d want 0 after source-safe rollback", got)
	}
}

func TestRequiredFilesystemMirrorCanRestoreFreshNode(t *testing.T) {
	archiveDir := t.TempDir()
	dataDir := t.TempDir()
	st, err := Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	st.SetCommitMirror(archive.Filesystem{Root: archiveDir}, true)
	if err := st.InitializeBaseLSN(100); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSlot("dbz", 100); err != nil {
		t.Fatal(err)
	}
	if err := st.BindStream("dbz", "proto_version '1', publication_names 'pub'"); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(Record{LSN: 100, EndLSN: 120, Payload: []byte("B"), HoldSourceAck: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(Record{LSN: 120, EndLSN: 180, SourceAckLSN: 150, Payload: []byte("C")}); err != nil {
		t.Fatal(err)
	}
	if err := st.Ack("dbz", 150); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	restored := filepath.Join(t.TempDir(), "restored")
	if err := RestoreFromArchive(restored, archive.Filesystem{Root: archiveDir}); err != nil {
		t.Fatal(err)
	}
	r, err := Open(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got := r.SourceSafeLSN(); got != 150 {
		t.Fatalf("source-safe=%d want=150", got)
	}
	if got := r.DurableLSN(); got != 180 {
		t.Fatalf("durable=%d want=180", got)
	}
	if got, ok := r.SlotLSN("dbz"); !ok || got != 150 {
		t.Fatalf("slot=%d ok=%v", got, ok)
	}
	if slot, opts, ok := r.StreamBinding(); !ok || slot != "dbz" || opts != "proto_version '1', publication_names 'pub'" {
		t.Fatalf("binding=%q opts=%q ok=%v", slot, opts, ok)
	}
	recs, err := r.ReadFromSeq(0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || string(recs[0].Payload) != "B" || string(recs[1].Payload) != "C" {
		t.Fatalf("restored records=%+v", recs)
	}
}

func TestVirtualCursorNeverCrossesTransactionSafeBoundary(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.InitializeBaseLSN(100); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSlot("dbz", 100); err != nil {
		t.Fatal(err)
	}
	// A partially received transaction can be durable on disk without being a
	// safe PostgreSQL restart point. Consumer state must never enter that tail.
	if err := s.Append(Record{LSN: 110, EndLSN: 150, Payload: []byte("BEGIN+row"), HoldSourceAck: true}); err != nil {
		t.Fatal(err)
	}
	if got := s.DurableLSN(); got != 150 {
		t.Fatalf("durable=%d want=150", got)
	}
	if got := s.SourceSafeLSN(); got != 100 {
		t.Fatalf("source-safe=%d want=100", got)
	}
	if err := s.Ack("dbz", 150); err == nil {
		t.Fatal("standby ACK crossed transaction-safe boundary")
	}
	if _, err := s.AdvanceSlot("dbz", 150); err == nil {
		t.Fatal("pg_replication_slot_advance crossed transaction-safe boundary")
	}
	if got, _ := s.SlotLSN("dbz"); got != 100 {
		t.Fatalf("slot moved into unsafe tail: %d", got)
	}
}

func TestSlotCreationRejectsMissingOrUnsafeHistory(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.InitializeBaseLSN(100); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSlot("old", 99); err == nil {
		t.Fatal("created slot before retained history floor")
	}
	if err := s.Append(Record{LSN: 110, EndLSN: 150, Payload: []byte("partial"), HoldSourceAck: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureSlot("unsafe", 150); err == nil {
		t.Fatal("created slot inside unsafe transaction tail")
	}
	if _, ok := s.SlotLSN("unsafe"); ok {
		t.Fatal("failed EnsureSlot left persistent slot behind")
	}
}

func TestRecoveryArchiveRejectsMissingMiddleTransaction(t *testing.T) {
	archiveDir := t.TempDir()
	dataDir := t.TempDir()
	st, err := Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	st.SetCommitMirror(archive.Filesystem{Root: archiveDir}, true)
	if err := st.InitializeBaseLSN(100); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSlot("dbz", 100); err != nil {
		t.Fatal(err)
	}
	if err := st.BindStream("dbz", "proto_version '1', publication_names 'pub'"); err != nil {
		t.Fatal(err)
	}
	for _, rec := range []Record{
		{LSN: 110, EndLSN: 120, Payload: []byte("b1"), HoldSourceAck: true},
		{LSN: 120, EndLSN: 140, SourceAckLSN: 130, Payload: []byte("c1")},
		{LSN: 141, EndLSN: 150, Payload: []byte("b2"), HoldSourceAck: true},
		{LSN: 150, EndLSN: 170, SourceAckLSN: 160, Payload: []byte("c2")},
	} {
		if err := st.Append(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(archiveDir, "transactions", fmt.Sprintf("%016x.pgr", uint64(130)))); err != nil {
		t.Fatal(err)
	}
	restoreDir := filepath.Join(t.TempDir(), "restored")
	if err := RestoreFromArchive(restoreDir, archive.Filesystem{Root: archiveDir}); err == nil || !strings.Contains(err.Error(), "chain gap") {
		t.Fatalf("expected chain-gap restore failure, got %v", err)
	}
}

func TestRecoveryArchiveRejectsTamperedTransaction(t *testing.T) {
	archiveDir := t.TempDir()
	dataDir := t.TempDir()
	st, err := Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	st.SetCommitMirror(archive.Filesystem{Root: archiveDir}, true)
	if err := st.InitializeBaseLSN(100); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSlot("dbz", 100); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(Record{LSN: 110, EndLSN: 120, Payload: []byte("begin"), HoldSourceAck: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(Record{LSN: 120, EndLSN: 140, SourceAckLSN: 130, Payload: []byte("commit")}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(archiveDir, "transactions", fmt.Sprintf("%016x.pgr", uint64(130)))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 0xff
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	restoreDir := filepath.Join(t.TempDir(), "restored")
	if err := RestoreFromArchive(restoreDir, archive.Filesystem{Root: archiveDir}); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum restore failure, got %v", err)
	}
}

func TestRecoveryTrustsPersistedSourceSafeWatermarkNotCommitLookingTail(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InitializeBaseLSN(100); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(Record{LSN: 101, EndLSN: 120, Payload: []byte("begin"), HoldSourceAck: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(Record{LSN: 121, EndLSN: 150, Payload: []byte("commit"), SourceAckLSN: 140}); err != nil {
		t.Fatal(err)
	}
	if got := st.SourceSafeLSN(); got != 140 {
		t.Fatalf("safe=%d", got)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a crash window where log bytes reached disk but the independent
	// safety-watermark commit did not. On restart the complete-looking tail must
	// not be trusted as ACK-safe merely because it contains a COMMIT record.
	mp := filepath.Join(dir, "meta.json")
	b, err := os.ReadFile(mp)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["safety_version"] = float64(1)
	m["source_safe_lsn"] = float64(100)
	b, _ = json.Marshal(m)
	if err := os.WriteFile(mp, b, 0o600); err != nil {
		t.Fatal(err)
	}

	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := st.SourceSafeLSN(); got != 100 {
		t.Fatalf("recovered safe=%d want=100", got)
	}
	if got := st.DurableLSN(); got != 150 {
		t.Fatalf("durable=%d want=150 before rollback", got)
	}
	if err := st.RollbackUnsafeTail(); err != nil {
		t.Fatal(err)
	}
	if got := st.DurableLSN(); got != 100 {
		t.Fatalf("durable=%d want=100 after rollback", got)
	}
	if st.Stats().Entries != 0 {
		t.Fatalf("entries=%d want=0", st.Stats().Entries)
	}
}

func TestRequiredMirrorBatchesCommitsAndTimeFlushAdvancesSafety(t *testing.T) {
	archiveDir := t.TempDir()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetCommitMirror(archive.Filesystem{Root: archiveDir}, true)
	st.SetMirrorBatchBytes(1 << 20) // larger than this tiny transaction
	if err := st.InitializeBaseLSN(100); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(Record{LSN: 101, EndLSN: 120, Payload: []byte("begin"), HoldSourceAck: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(Record{LSN: 121, EndLSN: 150, Payload: []byte("commit"), SourceAckLSN: 140}); err != nil {
		t.Fatal(err)
	}
	if got := st.SourceSafeLSN(); got != 100 {
		t.Fatalf("safe=%d want batched old safe=100", got)
	}
	if got := st.DurableLSN(); got != 150 {
		t.Fatalf("durable=%d", got)
	}
	if err := st.FlushCommitMirror(); err != nil {
		t.Fatal(err)
	}
	if got := st.SourceSafeLSN(); got != 140 {
		t.Fatalf("safe=%d want 140 after flush", got)
	}
	keys, err := (archive.Filesystem{Root: archiveDir}).List("transactions/")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 {
		t.Fatalf("transaction objects=%v want one batched object", keys)
	}
}

// appendAll is a small helper for the resume tests below.
func appendAll(t *testing.T, s *Store, recs []Record) {
	t.Helper()
	for _, r := range recs {
		if err := s.Append(r); err != nil {
			t.Fatalf("append %s: %v", r.Payload, err)
		}
	}
}

func replayFrom(t *testing.T, s *Store, after uint64) []string {
	t.Helper()
	recs, err := s.ReadFromSeq(s.StartSeqAfterLSN(after), 100)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = string(r.Payload)
	}
	return out
}

// Debezium confirms the LSN of the last row it processed, which can sit inside
// a transaction. PostgreSQL then resends that whole transaction from BEGIN.
// Resuming by message LSN instead started at COMMIT, and Debezium failed with
// "this.transactionId is null" in handleCommitMessage (integration, PG 18).
func TestResumeMidTransactionReplaysFromBegin(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	appendAll(t, s, []Record{
		{LSN: 100, EndLSN: 100, Payload: []byte("B1"), HoldSourceAck: true},
		{LSN: 110, EndLSN: 110, Payload: []byte("I1a"), HoldSourceAck: true},
		{LSN: 120, EndLSN: 120, Payload: []byte("I1b"), HoldSourceAck: true},
		{LSN: 150, EndLSN: 150, Payload: []byte("C1"), SourceAckLSN: 150},
	})
	for _, after := range []uint64{0, 100, 120, 149} {
		if got := replayFrom(t, s, after); strings.Join(got, ",") != "B1,I1a,I1b,C1" {
			t.Fatalf("after=%d replay=%v, want whole transaction from BEGIN", after, got)
		}
		if n := s.CountCommittedAfterLSN(after); n != 4 {
			t.Fatalf("after=%d count=%d want=4", after, n)
		}
	}
	if got := replayFrom(t, s, 150); len(got) != 0 {
		t.Fatalf("after commit replay=%v, want nothing", got)
	}
}

// Concurrent transactions are streamed in commit order, but a later
// transaction's BEGIN and rows can carry LSNs below the previous commit. The
// relay must store them and resume at that transaction's BEGIN.
func TestOverlappingTransactionsAppendAndResumeAtBegin(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	appendAll(t, s, []Record{
		{LSN: 100, EndLSN: 100, Payload: []byte("B1"), HoldSourceAck: true},
		{LSN: 110, EndLSN: 110, Payload: []byte("I1"), HoldSourceAck: true},
		{LSN: 200, EndLSN: 200, Payload: []byte("C1"), SourceAckLSN: 200},
		{LSN: 150, EndLSN: 150, Payload: []byte("B2"), HoldSourceAck: true},
		{LSN: 180, EndLSN: 180, Payload: []byte("I2"), HoldSourceAck: true},
		{LSN: 300, EndLSN: 300, Payload: []byte("C2"), SourceAckLSN: 300},
	})
	if got := s.SourceSafeLSN(); got != 300 {
		t.Fatalf("source-safe=%d want=300", got)
	}
	if got := replayFrom(t, s, 200); strings.Join(got, ",") != "B2,I2,C2" {
		t.Fatalf("replay after T1 commit=%v, want T2 from BEGIN", got)
	}
	if got := replayFrom(t, s, 199); strings.Join(got, ",") != "B1,I1,C1,B2,I2,C2" {
		t.Fatalf("replay before T1 commit=%v", got)
	}
}

// Commits must still move forward; only in-transaction frames may go back.
func TestCommitBoundaryRegressionIsRejected(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	appendAll(t, s, []Record{{LSN: 300, EndLSN: 300, Payload: []byte("C1"), SourceAckLSN: 300}})
	if err := s.Append(Record{LSN: 250, EndLSN: 250, Payload: []byte("C0"), SourceAckLSN: 250}); err == nil {
		t.Fatal("a commit boundary below the durable head must be rejected")
	}
}
