package relay

import (
	"bytes"
	"encoding/binary"
	"time"
)

var pgEpoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

func pgMicros(t time.Time) int64 { return t.UTC().Sub(pgEpoch).Microseconds() }

func putCString(b *bytes.Buffer, s string) { b.WriteString(s); b.WriteByte(0) }

// DemoPGOutputTxn creates a small, structurally valid pgoutput v1 transaction
// for: INSERT INTO public.events(id,payload) VALUES (...).
// It is used only by the self-test; production code would persist bytes emitted
// by PostgreSQL rather than synthesize them.
func DemoPGOutputTxn(xid uint32, finalLSN, endLSN uint64, id, value string) []byte {
	var b bytes.Buffer
	now := time.Now().UTC()

	// Begin
	b.WriteByte('B')
	_ = binary.Write(&b, binary.BigEndian, finalLSN)
	_ = binary.Write(&b, binary.BigEndian, pgMicros(now))
	_ = binary.Write(&b, binary.BigEndian, xid)

	// Relation metadata (safe to repeat for the self-test stream).
	b.WriteByte('R')
	_ = binary.Write(&b, binary.BigEndian, uint32(4242))
	putCString(&b, "public")
	putCString(&b, "events")
	b.WriteByte('d') // replica identity DEFAULT
	_ = binary.Write(&b, binary.BigEndian, uint16(2))
	b.WriteByte(1) // id is part of key
	putCString(&b, "id")
	_ = binary.Write(&b, binary.BigEndian, uint32(25)) // text
	_ = binary.Write(&b, binary.BigEndian, int32(-1))
	b.WriteByte(0)
	putCString(&b, "payload")
	_ = binary.Write(&b, binary.BigEndian, uint32(25))
	_ = binary.Write(&b, binary.BigEndian, int32(-1))

	// Insert
	b.WriteByte('I')
	_ = binary.Write(&b, binary.BigEndian, uint32(4242))
	b.WriteByte('N')
	_ = binary.Write(&b, binary.BigEndian, uint16(2))
	for _, s := range []string{id, value} {
		b.WriteByte('t')
		_ = binary.Write(&b, binary.BigEndian, uint32(len(s)))
		b.WriteString(s)
	}

	// Commit
	b.WriteByte('C')
	b.WriteByte(0)
	_ = binary.Write(&b, binary.BigEndian, finalLSN)
	_ = binary.Write(&b, binary.BigEndian, endLSN)
	_ = binary.Write(&b, binary.BigEndian, pgMicros(now))
	return b.Bytes()
}

// DemoPGOutputV1Frames models the wire framing PostgreSQL's pgoutput plugin
// actually uses for a simple INSERT transaction. In particular, Relation
// metadata is emitted with dataStart/walEnd = 0 because pgoutput calls
// OutputPluginWrite(..., false) for schema metadata. BEGIN/change/COMMIT carry
// progress-bearing LSNs. This distinction is critical to the relay design.
func DemoPGOutputV1Frames(xid uint32, beginLSN, changeLSN, commitLSN, endLSN uint64, id, value string) []Record {
	now := time.Now().UTC()
	var begin bytes.Buffer
	begin.WriteByte('B')
	_ = binary.Write(&begin, binary.BigEndian, commitLSN)
	_ = binary.Write(&begin, binary.BigEndian, pgMicros(now))
	_ = binary.Write(&begin, binary.BigEndian, xid)

	var rel bytes.Buffer
	rel.WriteByte('R')
	_ = binary.Write(&rel, binary.BigEndian, uint32(4242))
	putCString(&rel, "public")
	putCString(&rel, "events")
	rel.WriteByte('d')
	_ = binary.Write(&rel, binary.BigEndian, uint16(2))
	rel.WriteByte(1)
	putCString(&rel, "id")
	_ = binary.Write(&rel, binary.BigEndian, uint32(25))
	_ = binary.Write(&rel, binary.BigEndian, int32(-1))
	rel.WriteByte(0)
	putCString(&rel, "payload")
	_ = binary.Write(&rel, binary.BigEndian, uint32(25))
	_ = binary.Write(&rel, binary.BigEndian, int32(-1))

	var ins bytes.Buffer
	ins.WriteByte('I')
	_ = binary.Write(&ins, binary.BigEndian, uint32(4242))
	ins.WriteByte('N')
	_ = binary.Write(&ins, binary.BigEndian, uint16(2))
	for _, v := range []string{id, value} {
		ins.WriteByte('t')
		_ = binary.Write(&ins, binary.BigEndian, uint32(len(v)))
		ins.WriteString(v)
	}

	var commit bytes.Buffer
	commit.WriteByte('C')
	commit.WriteByte(0)
	_ = binary.Write(&commit, binary.BigEndian, commitLSN)
	_ = binary.Write(&commit, binary.BigEndian, endLSN)
	_ = binary.Write(&commit, binary.BigEndian, pgMicros(now))

	return []Record{
		{LSN: beginLSN, EndLSN: beginLSN, Payload: begin.Bytes()},
		{LSN: 0, EndLSN: 0, Payload: rel.Bytes()},
		{LSN: changeLSN, EndLSN: changeLSN, Payload: ins.Bytes()},
		{LSN: endLSN, EndLSN: endLSN, Payload: commit.Bytes()},
	}
}
