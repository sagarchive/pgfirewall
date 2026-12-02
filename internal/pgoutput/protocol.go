package pgoutput

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// Options models the standard pgoutput START_REPLICATION options supported by
// PostgreSQL 18. The firewall preserves these semantics end-to-end instead of
// silently downgrading a downstream client's requested stream contract.
type Options struct {
	ProtocolVersion  int
	PublicationNames string
	Binary           bool
	Messages         bool
	Streaming        string // off, on, parallel
	TwoPhase         bool
	Origin           string // any, none
}

func DefaultOptions() Options {
	return Options{ProtocolVersion: 1, Streaming: "off", Origin: "any"}
}

// ParseOptions parses pgfirewall's normalized `key 'value', ...` pgoutput
// option representation. It intentionally has no SQL-expression support: this
// function is used only after the frontend parser has normalized a command.
func ParseOptions(s string) (Options, error) {
	o := DefaultOptions()
	vals := map[string]string{}
	for _, raw := range splitOptions(s) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		i := strings.IndexAny(raw, " \t")
		if i < 1 {
			return o, fmt.Errorf("invalid pgoutput option %q", raw)
		}
		k := strings.ToLower(strings.TrimSpace(raw[:i]))
		v := strings.TrimSpace(raw[i:])
		if len(v) < 2 || v[0] != '\'' || v[len(v)-1] != '\'' {
			return o, fmt.Errorf("pgoutput option %q must be quoted", k)
		}
		v = strings.ReplaceAll(v[1:len(v)-1], "''", "'")
		vals[k] = v
	}
	if v := vals["proto_version"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return o, fmt.Errorf("invalid proto_version %q", v)
		}
		o.ProtocolVersion = n
	}
	o.PublicationNames = vals["publication_names"]
	var err error
	if v, ok := vals["binary"]; ok {
		o.Binary, err = parseBool(v)
		if err != nil {
			return o, fmt.Errorf("binary: %w", err)
		}
	}
	if v, ok := vals["messages"]; ok {
		o.Messages, err = parseBool(v)
		if err != nil {
			return o, fmt.Errorf("messages: %w", err)
		}
	}
	if v, ok := vals["two_phase"]; ok {
		o.TwoPhase, err = parseBool(v)
		if err != nil {
			return o, fmt.Errorf("two_phase: %w", err)
		}
	}
	if v, ok := vals["streaming"]; ok {
		o.Streaming = strings.ToLower(strings.TrimSpace(v))
	}
	if v, ok := vals["origin"]; ok {
		o.Origin = strings.ToLower(strings.TrimSpace(v))
	}
	if err := o.Validate(); err != nil {
		return o, err
	}
	return o, nil
}

func (o Options) Validate() error {
	if o.ProtocolVersion < 1 || o.ProtocolVersion > 4 {
		return fmt.Errorf("unsupported pgoutput proto_version %d", o.ProtocolVersion)
	}
	if strings.TrimSpace(o.PublicationNames) == "" {
		return fmt.Errorf("publication_names is required")
	}
	switch o.Streaming {
	case "", "off":
		o.Streaming = "off"
	case "on", "parallel":
	default:
		return fmt.Errorf("invalid streaming value %q", o.Streaming)
	}
	if o.ProtocolVersion < 2 && o.Streaming != "off" {
		return fmt.Errorf("streaming requires proto_version >= 2")
	}
	if o.Streaming == "parallel" && o.ProtocolVersion < 4 {
		return fmt.Errorf("streaming=parallel requires proto_version >= 4")
	}
	if o.TwoPhase && o.ProtocolVersion < 3 {
		return fmt.Errorf("two_phase requires proto_version >= 3")
	}
	switch o.Origin {
	case "", "any":
	case "none":
	default:
		return fmt.Errorf("invalid origin value %q", o.Origin)
	}
	return nil
}

func splitOptions(s string) []string {
	var out []string
	start := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			if inQuote && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inQuote = !inQuote
		} else if s[i] == ',' && !inQuote {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}
func parseBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "on", "yes", "1", "t":
		return true, nil
	case "false", "off", "no", "0", "f":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q", v)
	}
}

// Boundary identifies a point at which replay can safely restart without
// losing part of a logical transaction. Source acknowledgements are restricted
// to these boundaries.
type Boundary uint8

const (
	BoundaryNone Boundary = iota
	BoundaryCommit
	BoundaryStreamCommit
	BoundaryStreamAbort
	BoundaryPrepare
	BoundaryCommitPrepared
	BoundaryRollbackPrepared
	BoundaryStandaloneMessage
)

// Message is the metadata pgfirewall needs from a pgoutput message. Raw bytes
// are always preserved in the relay; this structure exists for validation,
// safe-boundary tracking, generic CDC decoding and observability.
type Message struct {
	// StartOffset/EndOffset delimit this logical message inside the enclosing pgoutput payload.
	StartOffset    int
	EndOffset      int
	Kind           byte
	XID            uint32
	RelationID     uint32
	TypeID         uint32
	CommitLSN      uint64
	CommitEndLSN   uint64
	PrepareLSN     uint64
	PrepareEndLSN  uint64
	RollbackEndLSN uint64
	MessageLSN     uint64
	Transactional  bool
	GID            string
	StreamFirst    bool
	Boundary       Boundary
	SafeLSN        uint64
	// SafeUsesTransportEnd is used only where the protocol version has no
	// explicit abort LSN. The caller supplies the enclosing XLogData walEnd.
	SafeUsesTransportEnd bool
}

// Decoder is stateful because protocol v2+ omits an explicit "streamed" flag
// from row/relation messages. An xid prefix is present only while the decoder is
// inside a Stream Start/Stream Stop segment.
type Decoder struct {
	opts      Options
	inStream  bool
	streamXID uint32
}

func NewDecoder(opts Options) (*Decoder, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	return &Decoder{opts: opts}, nil
}
func (d *Decoder) Options() Options { return d.opts }
func (d *Decoder) InStream() bool   { return d.inStream }

func (d *Decoder) Parse(b []byte) ([]Message, error) {
	r := reader{b: b}
	var out []Message
	for r.off < len(r.b) {
		start := r.off
		kind, err := r.byte()
		if err != nil {
			return nil, err
		}
		m := Message{Kind: kind, StartOffset: start}
		if err := d.parseMessage(&r, &m); err != nil {
			return nil, fmt.Errorf("pgoutput v%d %q at offset %d: %w", d.opts.ProtocolVersion, kind, start, err)
		}
		m.EndOffset = r.off
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty pgoutput payload")
	}
	return out, nil
}

func (d *Decoder) streamedXID(r *reader) (uint32, error) {
	if d.opts.ProtocolVersion >= 2 && d.inStream {
		return r.u32()
	}
	return 0, nil
}

func (d *Decoder) parseMessage(r *reader, m *Message) error {
	switch m.Kind {
	case 'B':
		if err := r.need(20); err != nil {
			return err
		}
		m.CommitLSN = binary.BigEndian.Uint64(r.b[r.off : r.off+8])
		r.off += 8
		r.off += 8
		xid, err := r.u32()
		if err != nil {
			return err
		}
		m.XID = xid
		return nil
	case 'C':
		if err := r.skip(1); err != nil {
			return err
		}
		l, err := r.u64()
		if err != nil {
			return err
		}
		m.CommitLSN = l
		e, err := r.u64()
		if err != nil {
			return err
		}
		m.CommitEndLSN = e
		if err := r.skip(8); err != nil {
			return err
		}
		m.Boundary = BoundaryCommit
		m.SafeLSN = e
		return nil
	case 'O':
		if err := r.skip(8); err != nil {
			return err
		}
		return r.cstring()
	case 'R':
		xid, err := d.streamedXID(r)
		if err != nil {
			return err
		}
		m.XID = xid
		id, err := r.u32()
		if err != nil {
			return err
		}
		m.RelationID = id
		if err := r.cstring(); err != nil {
			return err
		}
		if err := r.cstring(); err != nil {
			return err
		}
		if err := r.skip(1); err != nil {
			return err
		}
		n, err := r.u16()
		if err != nil {
			return err
		}
		for i := 0; i < int(n); i++ {
			if err := r.skip(1); err != nil {
				return err
			}
			if err := r.cstring(); err != nil {
				return err
			}
			if err := r.skip(8); err != nil {
				return err
			}
		}
		return nil
	case 'Y':
		xid, err := d.streamedXID(r)
		if err != nil {
			return err
		}
		m.XID = xid
		id, err := r.u32()
		if err != nil {
			return err
		}
		m.TypeID = id
		if err := r.cstring(); err != nil {
			return err
		}
		return r.cstring()
	case 'I':
		xid, err := d.streamedXID(r)
		if err != nil {
			return err
		}
		m.XID = xid
		id, err := r.u32()
		if err != nil {
			return err
		}
		m.RelationID = id
		k, err := r.byte()
		if err != nil {
			return err
		}
		if k != 'N' {
			return fmt.Errorf("insert tuple marker %q, want N", k)
		}
		return r.tuple()
	case 'U':
		xid, err := d.streamedXID(r)
		if err != nil {
			return err
		}
		m.XID = xid
		id, err := r.u32()
		if err != nil {
			return err
		}
		m.RelationID = id
		k, err := r.byte()
		if err != nil {
			return err
		}
		if k == 'K' || k == 'O' {
			if err := r.tuple(); err != nil {
				return err
			}
			k, err = r.byte()
			if err != nil {
				return err
			}
		}
		if k != 'N' {
			return fmt.Errorf("update new tuple marker %q, want N", k)
		}
		return r.tuple()
	case 'D':
		xid, err := d.streamedXID(r)
		if err != nil {
			return err
		}
		m.XID = xid
		id, err := r.u32()
		if err != nil {
			return err
		}
		m.RelationID = id
		k, err := r.byte()
		if err != nil {
			return err
		}
		if k != 'K' && k != 'O' {
			return fmt.Errorf("delete old tuple marker %q, want K/O", k)
		}
		return r.tuple()
	case 'T':
		xid, err := d.streamedXID(r)
		if err != nil {
			return err
		}
		m.XID = xid
		n, err := r.u32()
		if err != nil {
			return err
		}
		if n > 1<<20 {
			return fmt.Errorf("too many truncate relations: %d", n)
		}
		if err := r.skip(1); err != nil {
			return err
		}
		return r.skip(int(n) * 4)
	case 'M':
		xid, err := d.streamedXID(r)
		if err != nil {
			return err
		}
		m.XID = xid
		flags, err := r.byte()
		if err != nil {
			return err
		}
		m.Transactional = flags&1 != 0
		l, err := r.u64()
		if err != nil {
			return err
		}
		m.MessageLSN = l
		if err := r.cstring(); err != nil {
			return err
		}
		n, err := r.u32()
		if err != nil {
			return err
		}
		if n > 64<<20 {
			return fmt.Errorf("logical message too large: %d", n)
		}
		if err := r.skip(int(n)); err != nil {
			return err
		}
		if !m.Transactional && !d.inStream {
			m.Boundary = BoundaryStandaloneMessage
			m.SafeLSN = l
		}
		return nil
	case 'S':
		if d.opts.ProtocolVersion < 2 || d.opts.Streaming == "off" {
			return fmt.Errorf("streaming message requires proto_version >=2 and streaming enabled")
		}
		xid, err := r.u32()
		if err != nil {
			return err
		}
		first, err := r.byte()
		if err != nil {
			return err
		}
		if first > 1 {
			return fmt.Errorf("invalid stream first-segment flag %d", first)
		}
		if d.inStream {
			return fmt.Errorf("nested Stream Start")
		}
		d.inStream = true
		d.streamXID = xid
		m.XID = xid
		m.StreamFirst = first == 1
		return nil
	case 'E':
		if d.opts.ProtocolVersion < 2 || d.opts.Streaming == "off" {
			return fmt.Errorf("Stream Stop without streaming support")
		}
		if !d.inStream {
			return fmt.Errorf("Stream Stop outside streamed segment")
		}
		d.inStream = false
		d.streamXID = 0
		return nil
	case 'c':
		if d.opts.ProtocolVersion < 2 {
			return fmt.Errorf("Stream Commit requires proto_version >=2")
		}
		xid, err := r.u32()
		if err != nil {
			return err
		}
		m.XID = xid
		if err := r.skip(1); err != nil {
			return err
		}
		l, err := r.u64()
		if err != nil {
			return err
		}
		e, err := r.u64()
		if err != nil {
			return err
		}
		m.CommitLSN = l
		m.CommitEndLSN = e
		if err := r.skip(8); err != nil {
			return err
		}
		d.inStream = false
		d.streamXID = 0
		m.Boundary = BoundaryStreamCommit
		m.SafeLSN = e
		return nil
	case 'A':
		if d.opts.ProtocolVersion < 2 {
			return fmt.Errorf("Stream Abort requires proto_version >=2")
		}
		xid, err := r.u32()
		if err != nil {
			return err
		}
		m.XID = xid
		if _, err := r.u32(); err != nil {
			return err
		}
		if d.opts.ProtocolVersion >= 4 && d.opts.Streaming == "parallel" {
			l, err := r.u64()
			if err != nil {
				return err
			}
			m.RollbackEndLSN = l
			if err := r.skip(8); err != nil {
				return err
			}
			m.SafeLSN = l
		} else {
			m.SafeUsesTransportEnd = true
		}
		d.inStream = false
		d.streamXID = 0
		m.Boundary = BoundaryStreamAbort
		return nil
	case 'b':
		if d.opts.ProtocolVersion < 3 || !d.opts.TwoPhase {
			return fmt.Errorf("Begin Prepare requires proto_version >=3 and two_phase enabled")
		}
		l, err := r.u64()
		if err != nil {
			return err
		}
		e, err := r.u64()
		if err != nil {
			return err
		}
		m.PrepareLSN = l
		m.PrepareEndLSN = e
		if err := r.skip(8); err != nil {
			return err
		}
		xid, err := r.u32()
		if err != nil {
			return err
		}
		m.XID = xid
		gid, err := r.cstringValue()
		if err != nil {
			return err
		}
		m.GID = gid
		return nil
	case 'P':
		if d.opts.ProtocolVersion < 3 || !d.opts.TwoPhase {
			return fmt.Errorf("Prepare requires proto_version >=3 and two_phase enabled")
		}
		if err := r.skip(1); err != nil {
			return err
		}
		l, err := r.u64()
		if err != nil {
			return err
		}
		e, err := r.u64()
		if err != nil {
			return err
		}
		m.PrepareLSN = l
		m.PrepareEndLSN = e
		if err := r.skip(8); err != nil {
			return err
		}
		xid, err := r.u32()
		if err != nil {
			return err
		}
		m.XID = xid
		gid, err := r.cstringValue()
		if err != nil {
			return err
		}
		m.GID = gid
		m.Boundary = BoundaryPrepare
		m.SafeLSN = e
		return nil
	case 'K':
		if d.opts.ProtocolVersion < 3 || !d.opts.TwoPhase {
			return fmt.Errorf("Commit Prepared requires proto_version >=3 and two_phase enabled")
		}
		if err := r.skip(1); err != nil {
			return err
		}
		l, err := r.u64()
		if err != nil {
			return err
		}
		e, err := r.u64()
		if err != nil {
			return err
		}
		m.CommitLSN = l
		m.CommitEndLSN = e
		if err := r.skip(8); err != nil {
			return err
		}
		xid, err := r.u32()
		if err != nil {
			return err
		}
		m.XID = xid
		gid, err := r.cstringValue()
		if err != nil {
			return err
		}
		m.GID = gid
		m.Boundary = BoundaryCommitPrepared
		m.SafeLSN = e
		return nil
	case 'r':
		if d.opts.ProtocolVersion < 3 || !d.opts.TwoPhase {
			return fmt.Errorf("Rollback Prepared requires proto_version >=3 and two_phase enabled")
		}
		if err := r.skip(1); err != nil {
			return err
		}
		pe, err := r.u64()
		if err != nil {
			return err
		}
		re, err := r.u64()
		if err != nil {
			return err
		}
		m.PrepareEndLSN = pe
		m.RollbackEndLSN = re
		if err := r.skip(16); err != nil {
			return err
		}
		xid, err := r.u32()
		if err != nil {
			return err
		}
		m.XID = xid
		gid, err := r.cstringValue()
		if err != nil {
			return err
		}
		m.GID = gid
		m.Boundary = BoundaryRollbackPrepared
		m.SafeLSN = re
		return nil
	case 'p':
		if d.opts.ProtocolVersion < 3 || !d.opts.TwoPhase {
			return fmt.Errorf("Stream Prepare requires proto_version >=3 and two_phase enabled")
		}
		if err := r.skip(1); err != nil {
			return err
		}
		l, err := r.u64()
		if err != nil {
			return err
		}
		e, err := r.u64()
		if err != nil {
			return err
		}
		m.PrepareLSN = l
		m.PrepareEndLSN = e
		if err := r.skip(8); err != nil {
			return err
		}
		xid, err := r.u32()
		if err != nil {
			return err
		}
		m.XID = xid
		gid, err := r.cstringValue()
		if err != nil {
			return err
		}
		m.GID = gid
		d.inStream = false
		d.streamXID = 0
		m.Boundary = BoundaryPrepare
		m.SafeLSN = e
		return nil
	default:
		return fmt.Errorf("unsupported message kind %q", m.Kind)
	}
}

// SafeBoundary returns the highest restart-safe LSN represented by msgs. For
// stream-abort messages in protocol v2/v3, PostgreSQL does not include an abort
// LSN in the logical message; transportEnd is therefore the enclosing XLogData
// walEnd for that completed abort record.
func SafeBoundary(msgs []Message, transportEnd uint64) (uint64, bool) {
	var safe uint64
	var ok bool
	for _, m := range msgs {
		v := m.SafeLSN
		if m.SafeUsesTransportEnd {
			v = transportEnd
		}
		if m.Boundary != BoundaryNone && v > 0 {
			if v > safe {
				safe = v
			}
			ok = true
		}
	}
	return safe, ok
}

// reader helpers live here rather than in protocol-version-specific code.
type reader struct {
	b   []byte
	off int
}

func (r *reader) need(n int) error {
	if n < 0 || r.off+n > len(r.b) {
		return fmt.Errorf("truncated message: need %d bytes, have %d", n, len(r.b)-r.off)
	}
	return nil
}
func (r *reader) byte() (byte, error) {
	if err := r.need(1); err != nil {
		return 0, err
	}
	v := r.b[r.off]
	r.off++
	return v, nil
}
func (r *reader) u16() (uint16, error) {
	if err := r.need(2); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint16(r.b[r.off : r.off+2])
	r.off += 2
	return v, nil
}
func (r *reader) u32() (uint32, error) {
	if err := r.need(4); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint32(r.b[r.off : r.off+4])
	r.off += 4
	return v, nil
}
func (r *reader) u64() (uint64, error) {
	if err := r.need(8); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint64(r.b[r.off : r.off+8])
	r.off += 8
	return v, nil
}
func (r *reader) skip(n int) error {
	if err := r.need(n); err != nil {
		return err
	}
	r.off += n
	return nil
}
func (r *reader) cstring() error { _, err := r.cstringValue(); return err }
func (r *reader) cstringValue() (string, error) {
	start := r.off
	for r.off < len(r.b) {
		if r.b[r.off] == 0 {
			s := string(r.b[start:r.off])
			r.off++
			return s, nil
		}
		r.off++
	}
	return "", fmt.Errorf("unterminated cstring")
}
func (r *reader) tuple() error {
	n, err := r.u16()
	if err != nil {
		return err
	}
	for i := 0; i < int(n); i++ {
		k, err := r.byte()
		if err != nil {
			return err
		}
		switch k {
		case 'n', 'u':
		case 't', 'b':
			l, err := r.u32()
			if err != nil {
				return err
			}
			if l > 64<<20 {
				return fmt.Errorf("tuple column too large: %d", l)
			}
			if err := r.skip(int(l)); err != nil {
				return err
			}
		default:
			return fmt.Errorf("invalid tuple column kind %q", k)
		}
	}
	return nil
}
