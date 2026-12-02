package cdc

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"pgfirewall/internal/pgoutput"
)

// ---- byte-building helpers (matching internal/pgoutput/protocol_test.go style) ----

func put64(b *bytes.Buffer, v uint64)  { _ = binary.Write(b, binary.BigEndian, v) }
func put32(b *bytes.Buffer, v uint32)  { _ = binary.Write(b, binary.BigEndian, v) }
func put16(b *bytes.Buffer, v uint16)  { _ = binary.Write(b, binary.BigEndian, v) }
func putstr(b *bytes.Buffer, s string) { b.WriteString(s); b.WriteByte(0) }

// ---- fixture helpers ----

func newTestDecoder(t *testing.T, version int) *Decoder {
	t.Helper()
	seed := map[uint32]Relation{
		1: {
			ID:              1,
			Namespace:       "public",
			Name:            "t",
			ReplicaIdentity: 'd',
			Columns: []Column{
				{Name: "id", Key: true, TypeOID: 23, TypeModifier: 0},
				{Name: "data", Key: false, TypeOID: 25, TypeModifier: 0},
			},
		},
	}
	d, err := NewDecoder(pgoutput.Options{ProtocolVersion: version, PublicationNames: "p"}, seed)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func buildRelationPayload(id uint32) []byte {
	var b bytes.Buffer
	b.WriteByte('R')
	put32(&b, id)
	putstr(&b, "public")
	putstr(&b, "t")
	b.WriteByte('d')
	put16(&b, 2)
	b.WriteByte(1)
	putstr(&b, "id")
	put32(&b, 23)
	put32(&b, 0)
	b.WriteByte(0)
	putstr(&b, "data")
	put32(&b, 25)
	put32(&b, 0)
	return b.Bytes()
}

func buildTuple(vals ...string) []byte {
	var b bytes.Buffer
	put16(&b, uint16(len(vals)))
	for _, v := range vals {
		b.WriteByte('t')
		put32(&b, uint32(len(v)))
		b.WriteString(v)
	}
	return b.Bytes()
}

func buildBeginPayload(xid uint32, commitLSN uint64, tsMicro uint64) []byte {
	var b bytes.Buffer
	b.WriteByte('B')
	put64(&b, commitLSN)
	put64(&b, tsMicro)
	put32(&b, xid)
	return append([]byte(nil), b.Bytes()...)
}

func buildCommitPayload(commitLSN, commitEndLSN uint64, tsMicro uint64) []byte {
	var b bytes.Buffer
	b.WriteByte('C')
	b.WriteByte(0)
	put64(&b, commitLSN)
	put64(&b, commitEndLSN)
	put64(&b, tsMicro)
	return append([]byte(nil), b.Bytes()...)
}

func buildStreamCommitPayload(xid, commitLSN, commitEndLSN, tsMicro uint64) []byte {
	var b bytes.Buffer
	b.WriteByte('c')
	put32(&b, uint32(xid))
	b.WriteByte(0)
	put64(&b, commitLSN)
	put64(&b, commitEndLSN)
	put64(&b, tsMicro)
	return b.Bytes()
}

func buildAbortPayload(xid uint32) []byte {
	var b bytes.Buffer
	b.WriteByte('A')
	put32(&b, xid)
	put32(&b, 0)
	return b.Bytes()
}

func buildInsertPayload(relid uint32, tuple []byte) []byte {
	var b bytes.Buffer
	b.WriteByte('I')
	put32(&b, relid)
	b.WriteByte('N') // insert tuple marker
	b.Write(tuple)
	return b.Bytes()
}

func buildUpdatePayload(relid uint32, before, after []byte) []byte {
	var b bytes.Buffer
	b.WriteByte('U')
	put32(&b, relid)
	b.WriteByte('K')
	b.Write(before)
	b.WriteByte('N')
	b.Write(after)
	return b.Bytes()
}

func buildDeletePayload(relid uint32, tuple []byte) []byte {
	var b bytes.Buffer
	b.WriteByte('D')
	put32(&b, relid)
	b.WriteByte('K')
	b.Write(tuple)
	return b.Bytes()
}

func buildTruncatePayload(ids ...uint32) []byte {
	var b bytes.Buffer
	b.WriteByte('T')
	put32(&b, uint32(len(ids)))
	b.WriteByte(0)
	for _, id := range ids {
		put32(&b, id)
	}
	return b.Bytes()
}

func buildLogicalMessagePayload(xid uint32, transactional bool, prefix string, msg []byte) []byte {
	var b bytes.Buffer
	b.WriteByte('M')
	if transactional {
		b.WriteByte(1)
	} else {
		b.WriteByte(0)
	}
	put64(&b, 1000)
	putstr(&b, prefix)
	put32(&b, uint32(len(msg)))
	b.Write(msg)
	return b.Bytes()
}

// ---- Tests ----

func TestNewDecoder(t *testing.T) {
	seed := map[uint32]Relation{1: {ID: 1}}
	d, err := NewDecoder(pgoutput.Options{ProtocolVersion: 1, PublicationNames: "p"}, seed)
	if err != nil {
		t.Fatal(err)
	}
	if d == nil {
		t.Fatal("expected non-nil decoder")
	}
	rels := d.Relations()
	if len(rels) != 1 || rels[1].ID != 1 {
		t.Fatalf("expected 1 relation with id=1, got %+v", rels)
	}
}

func TestRelationsReturnsCopy(t *testing.T) {
	seed := map[uint32]Relation{1: {ID: 1}}
	d, err := NewDecoder(pgoutput.Options{ProtocolVersion: 1, PublicationNames: "p"}, seed)
	if err != nil {
		t.Fatal(err)
	}
	rels := d.Relations()
	rels[2] = Relation{ID: 2}
	again := d.Relations()
	if _, ok := again[2]; ok {
		t.Fatal("Relations() should return a copy")
	}
}

func TestProcessBeginCreatesIncompleteTransaction(t *testing.T) {
	d := newTestDecoder(t, 1)
	payload := buildBeginPayload(1, 100, 1_000_000)
	txs, err := d.Process(payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 0 {
		t.Fatalf("expected 0 completed transactions, got %d", len(txs))
	}
}

func TestProcessBeginSetsCommitTime(t *testing.T) {
	d := newTestDecoder(t, 1)
	beginPayload := buildBeginPayload(1, 100, 1_000_000)
	commitPayload := buildCommitPayload(100, 200, 2_000_000)
	fullPayload := concatPayloads(beginPayload, commitPayload)
	txs, err := d.Process(fullPayload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(txs))
	}
	want := time.Date(2000, 1, 1, 0, 0, 2, 0, time.UTC)
	if !txs[0].CommitTime.Equal(want) {
		t.Fatalf("expected CommitTime %v, got %v", want, txs[0].CommitTime)
	}
}

func TestProcessRelationRegistersRelation(t *testing.T) {
	d := newTestDecoder(t, 1)
	payload := buildRelationPayload(1)
	_, err := d.Process(payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	rels := d.Relations()
	rel, ok := rels[1]
	if !ok {
		t.Fatal("relation 1 not registered")
	}
	if rel.Name != "t" || rel.Namespace != "public" {
		t.Fatalf("unexpected relation: %+v", rel)
	}
	if len(rel.Columns) != 2 {
		t.Fatalf("expected 2 columns, got %d", len(rel.Columns))
	}
}

func TestProcessInsertCreatesInsertChange(t *testing.T) {
	d := newTestDecoder(t, 1)
	relPayload := buildRelationPayload(1)
	tuple := buildTuple("hello", "world")
	insertPayload := buildInsertPayload(1, tuple)
	beginPayload := buildBeginPayload(1, 100, 1_000_000)
	commitPayload := buildCommitPayload(100, 200, 2_000_000)
	fullPayload := concatPayloads(beginPayload, relPayload, insertPayload, commitPayload)
	txs, err := d.Process(fullPayload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(txs))
	}
	ch := txs[0].Changes[0]
	if ch.Kind != "insert" {
		t.Fatalf("expected insert, got %q", ch.Kind)
	}
	if ch.Table != "t" || ch.Schema != "public" {
		t.Fatalf("unexpected schema/table: %s/%s", ch.Schema, ch.Table)
	}
	if len(ch.KeyColumns) != 1 || ch.KeyColumns[0] != "id" {
		t.Fatalf("expected key columns [id], got %v", ch.KeyColumns)
	}
	if ch.After == nil {
		t.Fatal("expected After row")
	}
	if ch.After.Values["id"].Text == nil || *ch.After.Values["id"].Text != "hello" {
		t.Fatalf("unexpected id value: %+v", ch.After.Values["id"])
	}
	if ch.After.Values["data"].Text == nil || *ch.After.Values["data"].Text != "world" {
		t.Fatalf("unexpected data value: %+v", ch.After.Values["data"])
	}
}

func TestProcessUpdateCreatesUpdateChange(t *testing.T) {
	d := newTestDecoder(t, 1)
	relPayload := buildRelationPayload(1)
	beforeTuple := buildTuple("oldid")
	afterTuple := buildTuple("newid")
	updatePayload := buildUpdatePayload(1, beforeTuple, afterTuple)
	beginPayload := buildBeginPayload(1, 100, 1_000_000)
	commitPayload := buildCommitPayload(100, 200, 2_000_000)
	fullPayload := concatPayloads(beginPayload, relPayload, updatePayload, commitPayload)
	txs, err := d.Process(fullPayload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(txs))
	}
	ch := txs[0].Changes[0]
	if ch.Kind != "update" {
		t.Fatalf("expected update, got %q", ch.Kind)
	}
	if ch.Before == nil || ch.After == nil {
		t.Fatal("expected Before and After rows")
	}
	if *ch.Before.Values["id"].Text != "oldid" {
		t.Fatalf("unexpected before id: %+v", ch.Before.Values["id"])
	}
	if *ch.After.Values["id"].Text != "newid" {
		t.Fatalf("unexpected after id: %+v", ch.After.Values["id"])
	}
}

func TestProcessDeleteCreatesDeleteChange(t *testing.T) {
	d := newTestDecoder(t, 1)
	relPayload := buildRelationPayload(1)
	tuple := buildTuple("todelete")
	deletePayload := buildDeletePayload(1, tuple)
	beginPayload := buildBeginPayload(1, 100, 1_000_000)
	commitPayload := buildCommitPayload(100, 200, 2_000_000)
	fullPayload := concatPayloads(beginPayload, relPayload, deletePayload, commitPayload)
	txs, err := d.Process(fullPayload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(txs))
	}
	ch := txs[0].Changes[0]
	if ch.Kind != "delete" {
		t.Fatalf("expected delete, got %q", ch.Kind)
	}
	if ch.Before == nil {
		t.Fatal("expected Before row")
	}
	if ch.After != nil {
		t.Fatal("delete should have no After row")
	}
}

func TestProcessTruncateCreatesTruncateChange(t *testing.T) {
	d := newTestDecoder(t, 1)
	relPayload := buildRelationPayload(1)
	truncPayload := buildTruncatePayload(1)
	beginPayload := buildBeginPayload(1, 100, 1_000_000)
	commitPayload := buildCommitPayload(100, 200, 2_000_000)
	fullPayload := concatPayloads(beginPayload, relPayload, truncPayload, commitPayload)
	txs, err := d.Process(fullPayload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(txs))
	}
	ch := txs[0].Changes[0]
	if ch.Kind != "truncate" {
		t.Fatalf("expected truncate, got %q", ch.Kind)
	}
	if len(ch.TruncateRelations) != 1 || ch.TruncateRelations[0] != 1 {
		t.Fatalf("unexpected truncate relations: %v", ch.TruncateRelations)
	}
	if len(ch.TruncateTables) != 1 || ch.TruncateTables[0].Table != "t" {
		t.Fatalf("unexpected truncate tables: %v", ch.TruncateTables)
	}
}

func TestProcessCommitCompletesTransaction(t *testing.T) {
	d := newTestDecoder(t, 1)
	beginPayload := buildBeginPayload(1, 100, 1_000_000)
	commitPayload := buildCommitPayload(100, 200, 2_000_000)
	fullPayload := concatPayloads(beginPayload, commitPayload)
	txs, err := d.Process(fullPayload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(txs))
	}
	tx := txs[0]
	if tx.State != "committed" {
		t.Fatalf("expected committed, got %q", tx.State)
	}
	if tx.XID != 1 {
		t.Fatalf("expected xid=1, got %d", tx.XID)
	}
	if tx.CommitLSN != 100 {
		t.Fatalf("expected commitLSN=100, got %d", tx.CommitLSN)
	}
	if tx.EndLSN != 200 {
		t.Fatalf("expected endLSN=200, got %d", tx.EndLSN)
	}
}

func TestProcessStreamCommitCompletesTransaction(t *testing.T) {
	d := newTestDecoder(t, 2)
	beginPayload := buildBeginPayload(1, 100, 1_000_000)
	streamCommitPayload := buildStreamCommitPayload(1, 100, 200, 3_000_000)
	fullPayload := concatPayloads(beginPayload, streamCommitPayload)
	txs, err := d.Process(fullPayload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(txs))
	}
	tx := txs[0]
	if tx.State != "committed" {
		t.Fatalf("expected committed, got %q", tx.State)
	}
	if tx.CommitLSN != 100 {
		t.Fatalf("expected CommitLSN=100, got %d", tx.CommitLSN)
	}
	if tx.EndLSN != 200 {
		t.Fatalf("expected EndLSN=200, got %d", tx.EndLSN)
	}
}

func TestProcessAbortCompletesTransaction(t *testing.T) {
	d := newTestDecoder(t, 2)
	beginPayload := buildBeginPayload(1, 100, 1_000_000)
	abortPayload := buildAbortPayload(1)
	fullPayload := concatPayloads(beginPayload, abortPayload)
	txs, err := d.Process(fullPayload, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(txs))
	}
	tx := txs[0]
	if tx.State != "aborted" {
		t.Fatalf("expected aborted, got %q", tx.State)
	}
	if tx.EndLSN != 5000 {
		t.Fatalf("expected EndLSN=5000, got %d", tx.EndLSN)
	}
}

func TestProcessTransactionalLogicalMessage(t *testing.T) {
	d := newTestDecoder(t, 1)
	beginPayload := buildBeginPayload(1, 100, 1_000_000)
	msgPayload := buildLogicalMessagePayload(1, true, "prefix", []byte("payload"))
	commitPayload := buildCommitPayload(100, 200, 2_000_000)
	fullPayload := concatPayloads(beginPayload, msgPayload, commitPayload)
	txs, err := d.Process(fullPayload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("expected 1 transaction, got %d", len(txs))
	}
	ch := txs[0].Changes[0]
	if ch.Kind != "logical_message" {
		t.Fatalf("expected logical_message, got %q", ch.Kind)
	}
	if ch.MessagePrefix != "prefix" {
		t.Fatalf("expected prefix %q, got %q", "prefix", ch.MessagePrefix)
	}
	if !ch.MessageTransactional {
		t.Fatal("expected transactional=true")
	}
}

func TestProcessStandaloneLogicalMessage(t *testing.T) {
	d := newTestDecoder(t, 1)
	msgPayload := buildLogicalMessagePayload(0, false, "standalone", []byte("data"))
	txs, err := d.Process(msgPayload, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("expected 1 standalone transaction, got %d", len(txs))
	}
	tx := txs[0]
	if tx.State != "standalone" {
		t.Fatalf("expected standalone, got %q", tx.State)
	}
	if tx.EndLSN != 1000 {
		t.Fatalf("expected EndLSN=1000, got %d", tx.EndLSN)
	}
	if len(tx.Changes) != 1 {
		t.Fatalf("expected 1 change, got %d", len(tx.Changes))
	}
}

func TestProcessTwoPhasePrepareCommit(t *testing.T) {
	opts := pgoutput.Options{ProtocolVersion: 3, PublicationNames: "p", TwoPhase: true, Origin: "any"}
	seed := map[uint32]Relation{1: {ID: 1}}
	d, err := NewDecoder(opts, seed)
	if err != nil {
		t.Fatal(err)
	}
	gid := "gid1"
	beginPrep := concatPayloads([]byte{'b'}, put64Buf(1000), put64Buf(1100), put64Buf(999))
	beginPrep = append(beginPrep, put32Buf(1)...)
	beginPrep = append(beginPrep, []byte(gid)...)
	beginPrep = append(beginPrep, 0)
	prepareMsg := concatPayloads([]byte{'P'}, put64Buf(1200), put64Buf(1300), put64Buf(999))
	prepareMsg = append(prepareMsg, put32Buf(1)...)
	prepareMsg = append(prepareMsg, []byte(gid)...)
	prepareMsg = append(prepareMsg, 0)
	commitPrep := concatPayloads([]byte{'K'}, put64Buf(1400), put64Buf(1500), put64Buf(999))
	commitPrep = append(commitPrep, put32Buf(1)...)
	commitPrep = append(commitPrep, []byte(gid)...)
	commitPrep = append(commitPrep, 0)
	fullPayload := concatPayloads(beginPrep, prepareMsg, commitPrep)
	txs, err := d.Process(fullPayload, 0)
	if err != nil {
		t.Fatalf("Process error: %v", err)
	}
	if len(txs) != 2 {
		t.Fatalf("expected 2 transactions, got %d", len(txs))
	}
	if txs[0].State != "prepared" {
		t.Fatalf("expected first tx state=prepared, got %q", txs[0].State)
	}
	if txs[1].State != "commit_prepared" {
		t.Fatalf("expected second tx state=commit_prepared, got %q", txs[1].State)
	}
}

func TestProcessTwoPhasePrepareRollback(t *testing.T) {
	opts := pgoutput.Options{ProtocolVersion: 3, PublicationNames: "p", TwoPhase: true, Origin: "any"}
	seed := map[uint32]Relation{1: {ID: 1}}
	d, err := NewDecoder(opts, seed)
	if err != nil {
		t.Fatal(err)
	}
	gid := "gid2"
	beginPrep := concatPayloads([]byte{'b'}, put64Buf(1000), put64Buf(1100), put64Buf(999))
	beginPrep = append(beginPrep, put32Buf(1)...)
	beginPrep = append(beginPrep, []byte(gid)...)
	beginPrep = append(beginPrep, 0)
	prepareMsg := concatPayloads([]byte{'P'}, put64Buf(1200), put64Buf(1300), put64Buf(999))
	prepareMsg = append(prepareMsg, put32Buf(1)...)
	prepareMsg = append(prepareMsg, []byte(gid)...)
	prepareMsg = append(prepareMsg, 0)
	rollbackMsg := concatPayloads([]byte{'r'}, put64Buf(1100), put64Buf(1600), put64Buf(999))
	rollbackMsg = append(rollbackMsg, put64Buf(999)...)
	rollbackMsg = append(rollbackMsg, put32Buf(1)...)
	rollbackMsg = append(rollbackMsg, []byte(gid)...)
	rollbackMsg = append(rollbackMsg, 0)
	fullPayload := concatPayloads(beginPrep, prepareMsg, rollbackMsg)
	txs, err := d.Process(fullPayload, 0)
	if err != nil {
		t.Fatalf("Process error: %v", err)
	}
	if len(txs) != 2 {
		t.Fatalf("expected 2 transactions, got %d", len(txs))
	}
	if txs[0].State != "prepared" {
		t.Fatalf("expected first tx state=prepared, got %q", txs[0].State)
	}
	if txs[1].State != "rollback_prepared" {
		t.Fatalf("expected second tx state=rollback_prepared, got %q", txs[1].State)
	}
}

func TestProcessInsertWithoutRelationFails(t *testing.T) {
	d, err := NewDecoder(pgoutput.Options{ProtocolVersion: 1, PublicationNames: "p"}, map[uint32]Relation{})
	if err != nil {
		t.Fatal(err)
	}
	tuple := buildTuple("hello")
	insertPayload := buildInsertPayload(99, tuple)
	_, err = d.Process(insertPayload, 0)
	if err == nil {
		t.Fatal("expected error when inserting without relation metadata")
	}
}

// ---- low-level byte helpers ----

func put64Buf(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}
func put32Buf(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func concatPayloads(parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
