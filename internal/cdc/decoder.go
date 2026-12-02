package cdc

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"

	"pgfirewall/internal/pgoutput"
)

// Column and Relation are the schema information carried by pgoutput Relation
// messages. TypeOID/TypeModifier are preserved so clients can choose whether to
// decode PostgreSQL types themselves; pgfirewall never guesses binary formats.
type Column struct {
	Name         string `json:"name"`
	Key          bool   `json:"key"`
	TypeOID      uint32 `json:"type_oid"`
	TypeModifier int32  `json:"type_modifier"`
}
type Relation struct {
	ID              uint32   `json:"id"`
	Namespace       string   `json:"schema"`
	Name            string   `json:"table"`
	ReplicaIdentity byte     `json:"replica_identity"`
	Columns         []Column `json:"columns"`
}

type Datum struct {
	// Kind is null, unchanged_toast, text, or binary.
	Kind         string  `json:"kind"`
	Text         *string `json:"text,omitempty"`
	BinaryBase64 string  `json:"binary_base64,omitempty"`
}

type Row struct {
	Values map[string]Datum `json:"values"`
}

type TableRef struct {
	Schema string `json:"schema"`
	Table  string `json:"table"`
}

type Change struct {
	Kind                 string     `json:"kind"` // insert, update, delete, truncate, logical_message, relation
	RelationID           uint32     `json:"relation_id,omitempty"`
	Schema               string     `json:"schema,omitempty"`
	Table                string     `json:"table,omitempty"`
	KeyColumns           []string   `json:"key_columns,omitempty"`
	Before               *Row       `json:"before,omitempty"`
	After                *Row       `json:"after,omitempty"`
	TruncateRelations    []uint32   `json:"truncate_relations,omitempty"`
	TruncateTables       []TableRef `json:"truncate_tables,omitempty"`
	MessagePrefix        string     `json:"message_prefix,omitempty"`
	MessageBase64        string     `json:"message_base64,omitempty"`
	MessageTransactional bool       `json:"message_transactional,omitempty"`
}

type Transaction struct {
	XID        uint32    `json:"xid"`
	GID        string    `json:"gid,omitempty"`
	State      string    `json:"state"` // committed, prepared, commit_prepared, rollback_prepared, aborted, standalone
	CommitLSN  uint64    `json:"commit_lsn,omitempty"`
	EndLSN     uint64    `json:"end_lsn,omitempty"`
	CommitTime time.Time `json:"commit_time,omitempty"`
	Changes    []Change  `json:"changes,omitempty"`
}

type Decoder struct {
	PG        *pgoutput.Decoder
	opts      pgoutput.Options
	relations map[uint32]Relation
	current   uint32
	tx        map[uint32]*Transaction
	prepared  map[string]*Transaction
}

func NewDecoder(opts pgoutput.Options, seed map[uint32]Relation) (*Decoder, error) {
	pg, err := pgoutput.NewDecoder(opts)
	if err != nil {
		return nil, err
	}
	rels := map[uint32]Relation{}
	for k, v := range seed {
		rels[k] = v
	}
	return &Decoder{PG: pg, opts: opts, relations: rels, tx: map[uint32]*Transaction{}, prepared: map[string]*Transaction{}}, nil
}
func (d *Decoder) Relations() map[uint32]Relation {
	out := make(map[uint32]Relation, len(d.relations))
	for k, v := range d.relations {
		out[k] = v
	}
	return out
}

// Process parses one raw pgoutput payload and returns transactions/state events
// that became complete within that payload. It is stateful across frames.
func (d *Decoder) Process(payload []byte, transportEnd uint64) ([]Transaction, error) {
	msgs, err := d.PG.Parse(payload)
	if err != nil {
		return nil, err
	}
	var completed []Transaction
	for _, m := range msgs {
		raw := payload[m.StartOffset:m.EndOffset]
		switch m.Kind {
		case 'B':
			tx := &Transaction{XID: m.XID, State: "in_progress", CommitLSN: m.CommitLSN}
			if ts, ok := beginTime(raw); ok {
				tx.CommitTime = ts
			}
			d.tx[m.XID] = tx
			d.current = m.XID
		case 'S':
			if _, ok := d.tx[m.XID]; !ok {
				d.tx[m.XID] = &Transaction{XID: m.XID, State: "in_progress"}
			}
		case 'R':
			rel, err := decodeRelation(raw, m.XID != 0)
			if err != nil {
				return nil, err
			}
			d.relations[rel.ID] = rel
		case 'I', 'U', 'D':
			xid := m.XID
			if xid == 0 {
				xid = d.current
			}
			tx := d.ensureTx(xid)
			ch, err := d.decodeRowChange(raw, m)
			if err != nil {
				return nil, err
			}
			tx.Changes = append(tx.Changes, ch)
		case 'T':
			xid := m.XID
			if xid == 0 {
				xid = d.current
			}
			tx := d.ensureTx(xid)
			ids, err := decodeTruncate(raw, m.XID != 0)
			if err != nil {
				return nil, err
			}
			ch := Change{Kind: "truncate", TruncateRelations: ids}
			for _, id := range ids {
				if rel, ok := d.relations[id]; ok {
					ch.TruncateTables = append(ch.TruncateTables, TableRef{Schema: rel.Namespace, Table: rel.Name})
				}
			}
			tx.Changes = append(tx.Changes, ch)
		case 'M':
			ch, err := decodeLogicalMessage(raw, m.XID != 0)
			if err != nil {
				return nil, err
			}
			if m.Transactional {
				xid := m.XID
				if xid == 0 {
					xid = d.current
				}
				tx := d.ensureTx(xid)
				tx.Changes = append(tx.Changes, ch)
			} else {
				completed = append(completed, Transaction{State: "standalone", EndLSN: m.SafeLSN, Changes: []Change{ch}})
			}
		case 'C':
			xid := d.current
			tx := d.ensureTx(xid)
			tx.State = "committed"
			tx.CommitLSN = m.CommitLSN
			tx.EndLSN = m.CommitEndLSN
			if ts, ok := commitTime(raw, 'C'); ok {
				tx.CommitTime = ts
			}
			completed = append(completed, *tx)
			delete(d.tx, xid)
			d.current = 0
		case 'c':
			tx := d.ensureTx(m.XID)
			tx.State = "committed"
			tx.CommitLSN = m.CommitLSN
			tx.EndLSN = m.CommitEndLSN
			if ts, ok := streamCommitTime(raw); ok {
				tx.CommitTime = ts
			}
			completed = append(completed, *tx)
			delete(d.tx, m.XID)
		case 'A':
			tx := d.ensureTx(m.XID)
			tx.State = "aborted"
			if m.SafeLSN != 0 {
				tx.EndLSN = m.SafeLSN
			} else {
				tx.EndLSN = transportEnd
			}
			completed = append(completed, *tx)
			delete(d.tx, m.XID)
		case 'b':
			tx := d.ensureTx(m.XID)
			tx.GID = m.GID
			tx.State = "preparing"
			tx.CommitLSN = m.PrepareLSN
			tx.EndLSN = m.PrepareEndLSN
		case 'P', 'p':
			tx := d.ensureTx(m.XID)
			tx.GID = m.GID
			tx.State = "prepared"
			tx.CommitLSN = m.PrepareLSN
			tx.EndLSN = m.PrepareEndLSN
			if ts, ok := preparedTime(raw, m.Kind); ok {
				tx.CommitTime = ts
			}
			copyTx := *tx
			d.prepared[m.GID] = &copyTx
			completed = append(completed, copyTx)
			delete(d.tx, m.XID)
		case 'K':
			base := d.prepared[m.GID]
			var tx Transaction
			if base != nil {
				tx = *base
			} else {
				tx = Transaction{XID: m.XID, GID: m.GID}
			}
			tx.State = "commit_prepared"
			tx.CommitLSN = m.CommitLSN
			tx.EndLSN = m.CommitEndLSN
			if ts, ok := preparedTime(raw, 'K'); ok {
				tx.CommitTime = ts
			}
			completed = append(completed, tx)
			delete(d.prepared, m.GID)
		case 'r':
			base := d.prepared[m.GID]
			var tx Transaction
			if base != nil {
				tx = *base
			} else {
				tx = Transaction{XID: m.XID, GID: m.GID}
			}
			tx.State = "rollback_prepared"
			tx.EndLSN = m.RollbackEndLSN
			completed = append(completed, tx)
			delete(d.prepared, m.GID)
		}
	}
	return completed, nil
}

func (d *Decoder) ensureTx(xid uint32) *Transaction {
	if tx := d.tx[xid]; tx != nil {
		return tx
	}
	tx := &Transaction{XID: xid, State: "in_progress"}
	d.tx[xid] = tx
	return tx
}

func (d *Decoder) decodeRowChange(raw []byte, m pgoutput.Message) (Change, error) {
	r := wire{b: raw}
	kind, _ := r.byte()
	_ = kind
	if m.XID != 0 {
		if _, err := r.u32(); err != nil {
			return Change{}, err
		}
	}
	relid, err := r.u32()
	if err != nil {
		return Change{}, err
	}
	rel, ok := d.relations[relid]
	if !ok {
		return Change{}, fmt.Errorf("relation %d metadata not available", relid)
	}
	ch := Change{RelationID: relid, Schema: rel.Namespace, Table: rel.Name}
	for _, c := range rel.Columns {
		if c.Key {
			ch.KeyColumns = append(ch.KeyColumns, c.Name)
		}
	}
	switch m.Kind {
	case 'I':
		ch.Kind = "insert"
		mark, err := r.byte()
		if err != nil || mark != 'N' {
			return Change{}, fmt.Errorf("invalid insert tuple marker")
		}
		vals, err := decodeTuple(&r, rel)
		if err != nil {
			return Change{}, err
		}
		ch.After = &Row{Values: vals}
	case 'U':
		ch.Kind = "update"
		mark, err := r.byte()
		if err != nil {
			return Change{}, err
		}
		if mark == 'K' || mark == 'O' {
			vals, err := decodeTuple(&r, rel)
			if err != nil {
				return Change{}, err
			}
			ch.Before = &Row{Values: vals}
			mark, err = r.byte()
			if err != nil {
				return Change{}, err
			}
		}
		if mark != 'N' {
			return Change{}, fmt.Errorf("invalid update new tuple marker %q", mark)
		}
		vals, err := decodeTuple(&r, rel)
		if err != nil {
			return Change{}, err
		}
		ch.After = &Row{Values: vals}
	case 'D':
		ch.Kind = "delete"
		mark, err := r.byte()
		if err != nil {
			return Change{}, err
		}
		if mark != 'K' && mark != 'O' {
			return Change{}, fmt.Errorf("invalid delete tuple marker %q", mark)
		}
		vals, err := decodeTuple(&r, rel)
		if err != nil {
			return Change{}, err
		}
		ch.Before = &Row{Values: vals}
	}
	return ch, nil
}

func decodeRelation(raw []byte, streamed bool) (Relation, error) {
	r := wire{b: raw}
	if k, _ := r.byte(); k != 'R' {
		return Relation{}, fmt.Errorf("not relation")
	}
	if streamed {
		if _, e := r.u32(); e != nil {
			return Relation{}, e
		}
	}
	id, e := r.u32()
	if e != nil {
		return Relation{}, e
	}
	ns, e := r.cstr()
	if e != nil {
		return Relation{}, e
	}
	name, e := r.cstr()
	if e != nil {
		return Relation{}, e
	}
	ri, e := r.byte()
	if e != nil {
		return Relation{}, e
	}
	n, e := r.u16()
	if e != nil {
		return Relation{}, e
	}
	rel := Relation{ID: id, Namespace: ns, Name: name, ReplicaIdentity: ri}
	for i := 0; i < int(n); i++ {
		f, e := r.byte()
		if e != nil {
			return Relation{}, e
		}
		cn, e := r.cstr()
		if e != nil {
			return Relation{}, e
		}
		oid, e := r.u32()
		if e != nil {
			return Relation{}, e
		}
		tm, e := r.u32()
		if e != nil {
			return Relation{}, e
		}
		rel.Columns = append(rel.Columns, Column{Name: cn, Key: f&1 != 0, TypeOID: oid, TypeModifier: int32(tm)})
	}
	return rel, nil
}
func decodeTuple(r *wire, rel Relation) (map[string]Datum, error) {
	n, e := r.u16()
	if e != nil {
		return nil, e
	}
	if int(n) > len(rel.Columns) {
		return nil, fmt.Errorf("tuple has %d columns, relation has %d", n, len(rel.Columns))
	}
	out := map[string]Datum{}
	for i := 0; i < int(n); i++ {
		k, e := r.byte()
		if e != nil {
			return nil, e
		}
		col := rel.Columns[i].Name
		switch k {
		case 'n':
			out[col] = Datum{Kind: "null"}
		case 'u':
			out[col] = Datum{Kind: "unchanged_toast"}
		case 't', 'b':
			ln, e := r.u32()
			if e != nil {
				return nil, e
			}
			v, e := r.take(int(ln))
			if e != nil {
				return nil, e
			}
			if k == 't' {
				sv := string(v)
				out[col] = Datum{Kind: "text", Text: &sv}
			} else {
				out[col] = Datum{Kind: "binary", BinaryBase64: base64.StdEncoding.EncodeToString(v)}
			}
		default:
			return nil, fmt.Errorf("invalid tuple kind %q", k)
		}
	}
	return out, nil
}
func decodeTruncate(raw []byte, streamed bool) ([]uint32, error) {
	r := wire{b: raw}
	_, _ = r.byte()
	if streamed {
		if _, e := r.u32(); e != nil {
			return nil, e
		}
	}
	n, e := r.u32()
	if e != nil {
		return nil, e
	}
	if _, e = r.byte(); e != nil {
		return nil, e
	}
	ids := make([]uint32, n)
	for i := range ids {
		ids[i], e = r.u32()
		if e != nil {
			return nil, e
		}
	}
	return ids, nil
}
func decodeLogicalMessage(raw []byte, streamed bool) (Change, error) {
	r := wire{b: raw}
	_, _ = r.byte()
	if streamed {
		if _, e := r.u32(); e != nil {
			return Change{}, e
		}
	}
	flags, e := r.byte()
	if e != nil {
		return Change{}, e
	}
	if _, e = r.u64(); e != nil {
		return Change{}, e
	}
	prefix, e := r.cstr()
	if e != nil {
		return Change{}, e
	}
	n, e := r.u32()
	if e != nil {
		return Change{}, e
	}
	v, e := r.take(int(n))
	if e != nil {
		return Change{}, e
	}
	return Change{Kind: "logical_message", MessagePrefix: prefix, MessageBase64: base64.StdEncoding.EncodeToString(v), MessageTransactional: flags&1 != 0}, nil
}

func beginTime(raw []byte) (time.Time, bool) {
	if len(raw) < 1+8+8 {
		return time.Time{}, false
	}
	mic := int64(binary.BigEndian.Uint64(raw[1+8 : 1+16]))
	return pgTime(mic), true
}
func commitTime(raw []byte, kind byte) (time.Time, bool) {
	if kind != 'C' || len(raw) < 1+1+8+8+8 {
		return time.Time{}, false
	}
	off := 1 + 1 + 8 + 8
	mic := int64(binary.BigEndian.Uint64(raw[off : off+8]))
	return pgTime(mic), true
}
func streamCommitTime(raw []byte) (time.Time, bool) {
	if len(raw) < 1+4+1+8+8+8 {
		return time.Time{}, false
	}
	off := 1 + 4 + 1 + 8 + 8
	mic := int64(binary.BigEndian.Uint64(raw[off : off+8]))
	return pgTime(mic), true
}
func preparedTime(raw []byte, kind byte) (time.Time, bool) {
	var off int
	switch kind {
	case 'P', 'K', 'p':
		off = 1 + 1 + 8 + 8
	default:
		return time.Time{}, false
	}
	if len(raw) < off+8 {
		return time.Time{}, false
	}
	return pgTime(int64(binary.BigEndian.Uint64(raw[off : off+8]))), true
}

var pgEpoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

func pgTime(mic int64) time.Time { return pgEpoch.Add(time.Duration(mic) * time.Microsecond) }

type wire struct {
	b   []byte
	off int
}

func (r *wire) need(n int) error {
	if n < 0 || r.off+n > len(r.b) {
		return fmt.Errorf("truncated CDC message")
	}
	return nil
}
func (r *wire) byte() (byte, error) {
	if e := r.need(1); e != nil {
		return 0, e
	}
	v := r.b[r.off]
	r.off++
	return v, nil
}
func (r *wire) u16() (uint16, error) {
	if e := r.need(2); e != nil {
		return 0, e
	}
	v := binary.BigEndian.Uint16(r.b[r.off : r.off+2])
	r.off += 2
	return v, nil
}
func (r *wire) u32() (uint32, error) {
	if e := r.need(4); e != nil {
		return 0, e
	}
	v := binary.BigEndian.Uint32(r.b[r.off : r.off+4])
	r.off += 4
	return v, nil
}
func (r *wire) u64() (uint64, error) {
	if e := r.need(8); e != nil {
		return 0, e
	}
	v := binary.BigEndian.Uint64(r.b[r.off : r.off+8])
	r.off += 8
	return v, nil
}
func (r *wire) take(n int) ([]byte, error) {
	if e := r.need(n); e != nil {
		return nil, e
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v, nil
}
func (r *wire) cstr() (string, error) {
	s := r.off
	for r.off < len(r.b) {
		if r.b[r.off] == 0 {
			v := string(r.b[s:r.off])
			r.off++
			return v, nil
		}
		r.off++
	}
	return "", fmt.Errorf("unterminated cstring")
}
