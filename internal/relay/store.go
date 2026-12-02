package relay

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"

	"pgfirewall/internal/archive"
)

var magic = [4]byte{'P', 'G', 'R', '3'}

const headerSize = 4 + 1 + 8 + 8 + 8 + 4
const trailerSize = 4

type Record struct {
	// Seq is the immutable relay-frame sequence number. PostgreSQL logical
	// replication can emit CopyData frames whose dataStart/walEnd are zero
	// (notably Relation/Type metadata). Stream order therefore cannot be
	// represented by LSN alone. Seq is assigned by Store when reading.
	Seq     uint64
	LSN     uint64
	EndLSN  uint64
	Payload []byte

	// HoldSourceAck means these bytes are durably stored but are not yet a
	// transaction-safe restart boundary for the hidden source slot. pgoutput
	// BEGIN/change frames set this; COMMIT clears it. The default false keeps
	// Store useful for already-atomic records in unit/self tests.
	HoldSourceAck bool
	// SourceAckLSN is the exact PostgreSQL restart boundary represented by this
	// record (for pgoutput v1, COMMIT.end_lsn). It is intentionally separate
	// from XLogData.walEnd/EndLSN, which is a transport progress coordinate.
	SourceAckLSN uint64
}

type entry struct {
	offset        int64
	lsn           uint64
	endLSN        uint64
	payload       uint32
	holdSourceAck bool
	sourceAckLSN  uint64
}

// SlotInfo is the virtual consumer state exposed by the firewall.  It is
// intentionally distinct from the hidden upstream PostgreSQL slot position.
type SlotAttributes struct {
	Plugin   string `json:"plugin,omitempty"`
	TwoPhase bool   `json:"two_phase,omitempty"`
	Failover bool   `json:"failover,omitempty"`
}

type SlotInfo struct {
	Name              string
	ConfirmedFlushLSN uint64
	RestartLSN        uint64
	Active            bool
	Plugin            string
	TwoPhase          bool
	Failover          bool
}

type Store struct {
	mu             sync.RWMutex
	dir            string
	logPath        string
	slotsPath      string
	attrsPath      string
	metaPath       string
	f              *os.File
	entries        []entry
	slots          map[string]uint64
	attrs          map[string]SlotAttributes
	active         map[string]int
	durable        uint64 // highest durably stored progress-bearing frame
	sourceSafe     uint64 // highest transaction-safe position ACKable upstream
	sourceSafeSeq  uint64 // committed relay prefix; downstream must never read beyond this
	localSafe      uint64 // highest complete transaction fsynced locally (may await required mirror batch)
	localSafeSeq   uint64
	metaSafeSet    bool // sourceSafe was explicitly persisted in metadata format v1+
	baseLSN        uint64
	streamSlot     string
	startOptions   string
	sourceSystemID string
	sourceDBName   string
	sourceTimeline uint32

	// beforeSyncHook is only used by fault-injection tests. A production build
	// would replace this with a durability backend abstraction.
	beforeSyncHook   func() error
	maxLogBytes      int64
	mirror           archive.Mirror
	mirrorRequired   bool
	lastMirrorError  string
	mirrorBatchBytes int64
	// compactGen increments whenever compaction restarts sequence numbering.
	compactGen uint64
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		dir:       dir,
		logPath:   filepath.Join(dir, "relay.log"),
		slotsPath: filepath.Join(dir, "slots.json"),
		attrsPath: filepath.Join(dir, "slotattrs.json"),
		metaPath:  filepath.Join(dir, "meta.json"),
		slots:     map[string]uint64{},
		attrs:     map[string]SlotAttributes{},
		active:    map[string]int{},
	}
	f, err := os.OpenFile(s.logPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	s.f = f
	if err := s.loadMeta(); err != nil {
		f.Close()
		return nil, err
	}
	if err := s.recoverLog(); err != nil {
		f.Close()
		return nil, err
	}
	if err := s.loadSlots(); err != nil {
		f.Close()
		return nil, err
	}
	if err := s.loadSlotAttrs(); err != nil {
		f.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}

func (s *Store) recoverLog() error {
	st, err := s.f.Stat()
	if err != nil {
		return err
	}
	var off int64
	size := st.Size()
	hdr := make([]byte, headerSize)
	persistedSafe := s.sourceSafe
	localSafe := s.baseLSN
	var localSafeSeq uint64
	var persistedSafeSeq uint64
	for off < size {
		if size-off < headerSize {
			return s.f.Truncate(off)
		}
		if _, err := s.f.ReadAt(hdr, off); err != nil {
			return err
		}
		if string(hdr[:4]) != string(magic[:]) {
			return fmt.Errorf("relay log corruption at offset %d: bad magic", off)
		}
		flags := hdr[4]
		lsn := binary.BigEndian.Uint64(hdr[5:13])
		end := binary.BigEndian.Uint64(hdr[13:21])
		sourceAck := binary.BigEndian.Uint64(hdr[21:29])
		plen := binary.BigEndian.Uint32(hdr[29:33])
		total := int64(headerSize) + int64(plen) + trailerSize
		if plen > 64<<20 {
			return fmt.Errorf("relay log corruption at offset %d: payload too large", off)
		}
		if off+total > size {
			return s.f.Truncate(off)
		}
		body := make([]byte, int(plen)+trailerSize)
		if _, err := s.f.ReadAt(body, off+headerSize); err != nil {
			return err
		}
		want := binary.BigEndian.Uint32(body[len(body)-4:])
		crc := crc32.NewIEEE()
		_, _ = crc.Write(hdr[4:])
		_, _ = crc.Write(body[:len(body)-4])
		if crc.Sum32() != want {
			return fmt.Errorf("relay log corruption at offset %d: crc mismatch", off)
		}
		hold := flags&1 != 0
		s.entries = append(s.entries, entry{offset: off, lsn: lsn, endLSN: end, payload: plen, holdSourceAck: hold, sourceAckLSN: sourceAck})
		if end > s.durable {
			s.durable = end
		}
		if !hold {
			safe := sourceAck
			if safe == 0 {
				safe = end
			}
			if safe > localSafe {
				localSafe = safe
			}
			localSafeSeq = uint64(len(s.entries))
			if s.metaSafeSet && safe <= persistedSafe {
				persistedSafeSeq = uint64(len(s.entries))
			}
		}
		off += total
	}
	s.localSafe, s.localSafeSeq = localSafe, localSafeSeq
	if s.metaSafeSet {
		if persistedSafe < s.baseLSN || persistedSafe > localSafe {
			return fmt.Errorf("persisted source-safe LSN %d outside local committed range %d..%d", persistedSafe, s.baseLSN, localSafe)
		}
		s.sourceSafe = persistedSafe
		s.sourceSafeSeq = persistedSafeSeq
	} else {
		// Legacy metadata inferred safety from complete local transactions.
		s.sourceSafe = localSafe
		s.sourceSafeSeq = localSafeSeq
	}
	_, err = s.f.Seek(0, io.SeekEnd)
	return err
}

type storeMeta struct {
	SafetyVersion  int    `json:"safety_version,omitempty"`
	SourceSafeLSN  uint64 `json:"source_safe_lsn"`
	BaseLSN        uint64 `json:"base_lsn"`
	StreamSlot     string `json:"stream_slot,omitempty"`
	StartOptions   string `json:"start_options,omitempty"`
	SourceSystemID string `json:"source_system_id,omitempty"`
	SourceDBName   string `json:"source_db_name,omitempty"`
	SourceTimeline uint32 `json:"source_timeline,omitempty"`
}

func (s *Store) loadMeta() error {
	b, err := os.ReadFile(s.metaPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var m storeMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	s.baseLSN = m.BaseLSN
	s.streamSlot = m.StreamSlot
	s.startOptions = m.StartOptions
	s.sourceSystemID = m.SourceSystemID
	s.sourceDBName = m.SourceDBName
	s.sourceTimeline = m.SourceTimeline
	s.durable = m.BaseLSN
	s.metaSafeSet = m.SafetyVersion >= 1
	if s.metaSafeSet {
		s.sourceSafe = m.SourceSafeLSN
	} else {
		s.sourceSafe = m.BaseLSN
	}
	return nil
}

func (s *Store) persistMetaLocked() error {
	b, err := json.MarshalIndent(storeMeta{SafetyVersion: 1, SourceSafeLSN: s.sourceSafe, BaseLSN: s.baseLSN, StreamSlot: s.streamSlot, StartOptions: s.startOptions, SourceSystemID: s.sourceSystemID, SourceDBName: s.sourceDBName, SourceTimeline: s.sourceTimeline}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.metaPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, s.metaPath); err != nil {
		return err
	}
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// InitializeBaseLSN records the consistent point returned when the hidden
// upstream logical slot is created. A brand-new relay has no payload bytes yet,
// but positions at/before this point are already safe: PostgreSQL itself starts
// the slot here. The baseline is fsync-persisted before it can be advertised.
func (s *Store) InitializeBaseLSN(base uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) != 0 {
		return fmt.Errorf("cannot initialize base LSN after relay history exists")
	}
	if s.baseLSN != 0 && s.baseLSN != base {
		return fmt.Errorf("base LSN already initialized to %d", s.baseLSN)
	}
	for name, lsn := range s.slots {
		if lsn != 0 && lsn != base {
			return fmt.Errorf("slot %q already has incompatible position %d", name, lsn)
		}
	}
	oldBase, oldDurable, oldSafe, oldLocal, oldLocalSeq := s.baseLSN, s.durable, s.sourceSafe, s.localSafe, s.localSafeSeq
	s.baseLSN = base
	s.durable = base
	s.sourceSafe = base
	s.localSafe = base
	s.localSafeSeq = 0
	if err := s.persistMetaLocked(); err != nil {
		s.baseLSN, s.durable, s.sourceSafe, s.localSafe, s.localSafeSeq = oldBase, oldDurable, oldSafe, oldLocal, oldLocalSeq
		return err
	}
	if err := s.syncCurrentManifestLocked(); err != nil {
		s.baseLSN, s.durable, s.sourceSafe, s.localSafe, s.localSafeSeq = oldBase, oldDurable, oldSafe, oldLocal, oldLocalSeq
		_ = s.persistMetaLocked()
		return err
	}
	return nil
}

func (s *Store) BaseLSN() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.baseLSN
}

// BindSourceIdentity pins a relay data directory to one PostgreSQL cluster.
// A failover may change the timeline but must never change the system identifier
// (or database name). This prevents a DNS/configuration mistake from replaying a
// different cluster into an existing protected stream.
func (s *Store) BindSourceIdentity(systemID, dbName string, timeline uint32) error {
	if systemID == "" {
		return fmt.Errorf("source system identifier is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sourceSystemID != "" && s.sourceSystemID != systemID {
		return fmt.Errorf("source system identifier mismatch: got %s want %s", systemID, s.sourceSystemID)
	}
	if s.sourceDBName != "" && dbName != "" && s.sourceDBName != dbName {
		return fmt.Errorf("source database mismatch: got %q want %q", dbName, s.sourceDBName)
	}
	oldID, oldDB, oldTimeline := s.sourceSystemID, s.sourceDBName, s.sourceTimeline
	s.sourceSystemID = systemID
	if dbName != "" {
		s.sourceDBName = dbName
	}
	if timeline != 0 {
		s.sourceTimeline = timeline
	}
	if err := s.persistMetaLocked(); err != nil {
		s.sourceSystemID, s.sourceDBName, s.sourceTimeline = oldID, oldDB, oldTimeline
		return err
	}
	if err := s.syncCurrentManifestLocked(); err != nil {
		s.sourceSystemID, s.sourceDBName, s.sourceTimeline = oldID, oldDB, oldTimeline
		_ = s.persistMetaLocked()
		return err
	}
	return nil
}

func (s *Store) SourceIdentity() (systemID, dbName string, timeline uint32, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sourceSystemID, s.sourceDBName, s.sourceTimeline, s.sourceSystemID != ""
}

// BindStream persists the exact pgoutput contract required to resume the hidden
// source reader after a firewall restart even when the downstream connector is
// still offline. A data directory may bind to only one stream in v0.1.
func (s *Store) BindStream(slot, options string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slot == "" || options == "" {
		return fmt.Errorf("stream slot/options are required")
	}
	if s.streamSlot != "" && (s.streamSlot != slot || s.startOptions != options) {
		return fmt.Errorf("data directory already bound to stream %q", s.streamSlot)
	}
	oldSlot, oldOptions := s.streamSlot, s.startOptions
	s.streamSlot = slot
	s.startOptions = options
	if err := s.persistMetaLocked(); err != nil {
		s.streamSlot, s.startOptions = oldSlot, oldOptions
		return err
	}
	if err := s.syncCurrentManifestLocked(); err != nil {
		s.streamSlot, s.startOptions = oldSlot, oldOptions
		_ = s.persistMetaLocked()
		return err
	}
	return nil
}
func (s *Store) StreamBinding() (slot, options string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.streamSlot, s.startOptions, s.streamSlot != "" && s.startOptions != ""
}
func (s *Store) ClearStreamBinding(slot string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streamSlot != "" && s.streamSlot != slot {
		return fmt.Errorf("stream binding belongs to %q", s.streamSlot)
	}
	oldSlot, oldOptions := s.streamSlot, s.startOptions
	s.streamSlot = ""
	s.startOptions = ""
	if err := s.persistMetaLocked(); err != nil {
		s.streamSlot, s.startOptions = oldSlot, oldOptions
		return err
	}
	if err := s.syncCurrentManifestLocked(); err != nil {
		s.streamSlot, s.startOptions = oldSlot, oldOptions
		_ = s.persistMetaLocked()
		return err
	}
	return nil
}

func (s *Store) loadSlots() error {
	b, err := os.ReadFile(s.slotsPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, &s.slots)
}

func (s *Store) loadSlotAttrs() error {
	b, err := os.ReadFile(s.attrsPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, &s.attrs)
}

func (s *Store) persistSlotAttrsLocked() error {
	b, err := json.MarshalIndent(s.attrs, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.attrsPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, s.attrsPath); err != nil {
		return err
	}
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *Store) persistSlotsLocked() error {
	b, err := json.MarshalIndent(s.slots, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.slotsPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, s.slotsPath); err != nil {
		return err
	}
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// SetBeforeSyncHookForTest injects a failure before fsync. It is intentionally
// explicit so tests can prove that source-safe progress never advances past a
// failed durability boundary.
func (s *Store) SetBeforeSyncHookForTest(fn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beforeSyncHook = fn
}

var ErrCapacityExceeded = errors.New("relay spool capacity exceeded")

// SetMaxLogBytes configures a hard safety ceiling for the local spool. When the
// next durable frame would exceed it, Append fails before writing and the hidden
// source reader disconnects without advancing PostgreSQL. PostgreSQL then becomes
// the emergency retention layer rather than risking a full firewall filesystem.
func (s *Store) SetMaxLogBytes(n int64) { s.mu.Lock(); s.maxLogBytes = n; s.mu.Unlock() }

// SetMirrorBatchBytes batches required recovery-mirror durability. A value <=0
// flushes every COMMIT; production typically uses several MiB and the upstream
// reader also time-flushes pending commits so low-volume workloads do not stall.
func (s *Store) SetMirrorBatchBytes(n int64) { s.mu.Lock(); s.mirrorBatchBytes = n; s.mu.Unlock() }

// SetCommitMirror configures optional synchronous transaction mirroring. When
// required is true, a COMMIT cannot become source-safe until both local fsync
// and mirror durability succeed. This is the HA/object-store durability hook.
func (s *Store) SetCommitMirror(m archive.Mirror, required bool) {
	s.mu.Lock()
	s.mirror = m
	s.mirrorRequired = required
	s.mu.Unlock()
}

func (s *Store) Append(r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.EndLSN == 0 {
		if r.LSN != 0 {
			return fmt.Errorf("invalid zero-progress frame %d..0", r.LSN)
		}
	} else {
		if r.EndLSN < r.LSN {
			return fmt.Errorf("invalid LSN range %d..%d", r.LSN, r.EndLSN)
		}
		// Only restart boundaries (commits) are ordered. PostgreSQL streams
		// transactions in commit order, but a transaction's BEGIN and row frames
		// carry its own WAL positions, which sit below an earlier transaction's
		// commit whenever the two overlapped.
		if r.EndLSN < s.durable && !r.HoldSourceAck {
			return fmt.Errorf("non-monotonic EndLSN %d < durable %d", r.EndLSN, s.durable)
		}
	}
	if len(r.Payload) > 64<<20 {
		return fmt.Errorf("payload too large")
	}
	off, err := s.f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	need := int64(headerSize + len(r.Payload) + trailerSize)
	if s.maxLogBytes > 0 && off+need > s.maxLogBytes {
		return fmt.Errorf("%w: current=%d next=%d limit=%d", ErrCapacityExceeded, off, need, s.maxLogBytes)
	}
	rollbackFile := func(cause error) error { _ = s.f.Truncate(off); _, _ = s.f.Seek(0, io.SeekEnd); return cause }
	hdr := make([]byte, headerSize)
	copy(hdr[:4], magic[:])
	if r.HoldSourceAck {
		hdr[4] = 1
	}
	binary.BigEndian.PutUint64(hdr[5:13], r.LSN)
	binary.BigEndian.PutUint64(hdr[13:21], r.EndLSN)
	binary.BigEndian.PutUint64(hdr[21:29], r.SourceAckLSN)
	binary.BigEndian.PutUint32(hdr[29:33], uint32(len(r.Payload)))
	crc := crc32.NewIEEE()
	_, _ = crc.Write(hdr[4:])
	_, _ = crc.Write(r.Payload)
	trailer := make([]byte, 4)
	binary.BigEndian.PutUint32(trailer, crc.Sum32())
	if _, err := s.f.Write(hdr); err != nil {
		return rollbackFile(err)
	}
	if _, err := s.f.Write(r.Payload); err != nil {
		return rollbackFile(err)
	}
	if _, err := s.f.Write(trailer); err != nil {
		return rollbackFile(err)
	}
	if s.beforeSyncHook != nil {
		if err := s.beforeSyncHook(); err != nil {
			return rollbackFile(err)
		}
	}
	if err := s.f.Sync(); err != nil {
		return rollbackFile(err)
	}

	// From here the frame is locally durable. Keep it in the in-memory index even
	// when a required remote mirror later fails; the source was not ACKed and a
	// reconnect will RollbackUnsafeTail() to the persisted source-safe boundary.
	s.entries = append(s.entries, entry{offset: off, lsn: r.LSN, endLSN: r.EndLSN, payload: uint32(len(r.Payload)), holdSourceAck: r.HoldSourceAck, sourceAckLSN: r.SourceAckLSN})
	if r.EndLSN > s.durable {
		s.durable = r.EndLSN
	}
	if r.HoldSourceAck || (r.EndLSN == 0 && r.SourceAckLSN == 0) {
		return nil
	}

	safe := r.SourceAckLSN
	if safe == 0 {
		safe = r.EndLSN
	}
	if safe > s.localSafe {
		s.localSafe = safe
	}
	s.localSafeSeq = uint64(len(s.entries))

	if s.mirror != nil && s.mirrorRequired {
		if s.mirrorBatchBytes <= 0 || s.pendingMirrorBytesLocked() >= s.mirrorBatchBytes {
			if err := s.flushRequiredMirrorLocked(); err != nil {
				return err
			}
		}
		return nil
	}

	// Optional mirrors never gate source progress. They are best-effort DR only.
	if s.mirror != nil {
		startOff := s.offsetForSeqLocked(s.sourceSafeSeq)
		endOff := s.endOffsetForSeqLocked(s.localSafeSeq)
		bundle := make([]byte, endOff-startOff)
		if _, err := s.f.ReadAt(bundle, startOff); err == nil {
			key := fmt.Sprintf("transactions/%016x.pgr", safe)
			if err := s.mirror.Put(key, encodeArchiveTxn(s.sourceSafe, safe, bundle)); err != nil {
				s.lastMirrorError = err.Error()
			} else {
				m := s.currentManifestLocked()
				m.SourceSafeLSN = safe
				_ = s.mirrorManifestLocked(m)
			}
		}
	}
	return s.advanceSourceSafeLocked(safe, s.localSafeSeq)
}

func (s *Store) offsetForSeqLocked(seq uint64) int64 {
	if seq >= uint64(len(s.entries)) {
		if st, err := s.f.Stat(); err == nil {
			return st.Size()
		}
		return 0
	}
	return s.entries[seq].offset
}
func (s *Store) endOffsetForSeqLocked(seq uint64) int64 {
	if seq == 0 {
		return 0
	}
	e := s.entries[seq-1]
	return e.offset + int64(headerSize) + int64(e.payload) + trailerSize
}
func (s *Store) pendingMirrorBytesLocked() int64 {
	return s.endOffsetForSeqLocked(s.localSafeSeq) - s.offsetForSeqLocked(s.sourceSafeSeq)
}

func (s *Store) advanceSourceSafeLocked(safe, seq uint64) error {
	if safe < s.sourceSafe || seq < s.sourceSafeSeq {
		return fmt.Errorf("source-safe watermark regression")
	}
	oldSafe, oldSeq := s.sourceSafe, s.sourceSafeSeq
	s.sourceSafe, s.sourceSafeSeq = safe, seq
	if err := s.persistMetaLocked(); err != nil {
		s.sourceSafe, s.sourceSafeSeq = oldSafe, oldSeq
		return fmt.Errorf("persist source-safe watermark: %w", err)
	}
	s.metaSafeSet = true
	return nil
}

func (s *Store) flushRequiredMirrorLocked() error {
	if s.mirror == nil || !s.mirrorRequired || s.localSafeSeq <= s.sourceSafeSeq {
		return nil
	}
	startOff := s.offsetForSeqLocked(s.sourceSafeSeq)
	endOff := s.endOffsetForSeqLocked(s.localSafeSeq)
	if endOff < startOff {
		return fmt.Errorf("invalid mirror batch offsets")
	}
	bundle := make([]byte, endOff-startOff)
	if _, err := s.f.ReadAt(bundle, startOff); err != nil {
		return err
	}
	target := s.localSafe
	key := fmt.Sprintf("transactions/%016x.pgr", target)
	env := encodeArchiveTxn(s.sourceSafe, target, bundle)
	if err := s.mirror.Put(key, env); err != nil {
		s.lastMirrorError = err.Error()
		return fmt.Errorf("required commit mirror: %w", err)
	}
	m := s.currentManifestLocked()
	m.SourceSafeLSN = target
	if err := s.mirrorManifestLocked(m); err != nil {
		return err
	}
	if err := s.advanceSourceSafeLocked(target, s.localSafeSeq); err != nil {
		return err
	}
	s.lastMirrorError = ""
	return nil
}

// FlushCommitMirror time-flushes complete locally durable transactions that are
// waiting for a required recovery-mirror batch. It is safe to call frequently.
func (s *Store) FlushCommitMirror() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushRequiredMirrorLocked()
}

func (s *Store) DurableLSN() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.durable
}

// SourceSafeLSN is the highest *transaction-safe* LSN that is safe to
// acknowledge to the hidden upstream PostgreSQL slot. It may intentionally lag
// DurableLSN while a transaction is only partially spooled.
func (s *Store) SourceSafeLSN() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sourceSafe
}

// SourceSafeSeq is the immutable relay-frame sequence through which a complete,
// fsync-durable transaction boundary has been observed. Downstream readers must
// not see frames beyond this prefix, even when later bytes are already durable.
func (s *Store) SourceSafeSeq() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sourceSafeSeq
}

// RollbackUnsafeTail discards a durably written but transaction-incomplete tail.
// PostgreSQL will replay it because the source slot was never ACKed past the last
// safe boundary. Keeping the tail would either duplicate frames or force complex
// transaction-level deduplication after reconnect, so v0.1 deliberately truncates
// it before resuming the hidden source stream.
func (s *Store) RollbackUnsafeTail() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sourceSafeSeq >= uint64(len(s.entries)) {
		return nil
	}
	var off int64
	if s.sourceSafeSeq == 0 {
		off = 0
	} else {
		e := s.entries[s.sourceSafeSeq-1]
		off = e.offset + int64(headerSize) + int64(e.payload) + trailerSize
	}
	if err := s.f.Truncate(off); err != nil {
		return err
	}
	if _, err := s.f.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	s.entries = s.entries[:s.sourceSafeSeq]
	s.durable = s.sourceSafe
	s.localSafe = s.sourceSafe
	s.localSafeSeq = s.sourceSafeSeq
	return s.f.Sync()
}

// ReadCommittedFromSeq reads only the transaction-safe committed prefix. This
// prevents downstream connectors from observing a transaction that PostgreSQL
// has not yet committed and the firewall has not yet declared source-safe.
func (s *Store) ReadCommittedFromSeq(afterSeq uint64, max int) ([]Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if max <= 0 {
		max = 128
	}
	start := int(afterSeq)
	limit := int(s.sourceSafeSeq)
	if start > limit {
		start = limit
	}
	out := make([]Record, 0, min(max, limit-start))
	for i := start; i < limit && len(out) < max; i++ {
		e := s.entries[i]
		payload := make([]byte, e.payload)
		if _, err := s.f.ReadAt(payload, e.offset+headerSize); err != nil {
			return nil, err
		}
		out = append(out, Record{Seq: uint64(i + 1), LSN: e.lsn, EndLSN: e.endLSN, Payload: payload, HoldSourceAck: e.holdSourceAck, SourceAckLSN: e.sourceAckLSN})
	}
	return out, nil
}

func (s *Store) HistoryFloor() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.baseLSN
}

func (s *Store) CreateSlot(name string, start uint64) error {
	return s.CreateSlotWithAttrs(name, start, SlotAttributes{Plugin: "pgoutput"})
}

func (s *Store) CreateSlotWithAttrs(name string, start uint64, attrs SlotAttributes) error {
	if name == "" {
		return fmt.Errorf("empty slot name")
	}
	if attrs.Plugin == "" {
		attrs.Plugin = "pgoutput"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.slots[name]; ok {
		return fmt.Errorf("slot %q already exists", name)
	}
	if start < s.baseLSN {
		return fmt.Errorf("start LSN %d is older than retained history floor %d", start, s.baseLSN)
	}
	if start > s.sourceSafe {
		return fmt.Errorf("start LSN %d beyond source-safe history %d", start, s.sourceSafe)
	}
	s.slots[name] = start
	s.attrs[name] = attrs
	if err := s.persistSlotsLocked(); err != nil {
		delete(s.slots, name)
		delete(s.attrs, name)
		return err
	}
	if err := s.persistSlotAttrsLocked(); err != nil {
		delete(s.slots, name)
		delete(s.attrs, name)
		_ = s.persistSlotsLocked()
		return err
	}
	if err := s.syncCurrentManifestLocked(); err != nil {
		delete(s.slots, name)
		delete(s.attrs, name)
		_ = s.persistSlotsLocked()
		_ = s.persistSlotAttrsLocked()
		return err
	}
	return nil
}

func (s *Store) EnsureSlot(name string, start uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.slots[name]; ok {
		return nil
	}
	if start < s.baseLSN {
		return fmt.Errorf("start LSN %d is older than retained history floor %d", start, s.baseLSN)
	}
	if start > s.sourceSafe {
		return fmt.Errorf("start LSN %d beyond source-safe history %d", start, s.sourceSafe)
	}
	s.slots[name] = start
	if _, ok := s.attrs[name]; !ok {
		s.attrs[name] = SlotAttributes{Plugin: "pgoutput"}
	}
	if err := s.persistSlotsLocked(); err != nil {
		delete(s.slots, name)
		delete(s.attrs, name)
		return err
	}
	if err := s.persistSlotAttrsLocked(); err != nil {
		delete(s.slots, name)
		delete(s.attrs, name)
		_ = s.persistSlotsLocked()
		return err
	}
	if err := s.syncCurrentManifestLocked(); err != nil {
		delete(s.slots, name)
		_ = s.persistSlotsLocked()
		return err
	}
	return nil
}

func (s *Store) DropSlot(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.slots[name]; !ok {
		return fmt.Errorf("slot %q does not exist", name)
	}
	if s.active[name] > 0 {
		return fmt.Errorf("slot %q is active", name)
	}
	old := s.slots[name]
	oldAttr := s.attrs[name]
	delete(s.slots, name)
	delete(s.attrs, name)
	delete(s.active, name)
	if err := s.persistSlotsLocked(); err != nil {
		s.slots[name] = old
		s.attrs[name] = oldAttr
		return err
	}
	if err := s.persistSlotAttrsLocked(); err != nil {
		s.slots[name] = old
		s.attrs[name] = oldAttr
		_ = s.persistSlotsLocked()
		return err
	}
	if err := s.syncCurrentManifestLocked(); err != nil {
		s.slots[name] = old
		_ = s.persistSlotsLocked()
		return err
	}
	return nil
}

func (s *Store) SlotLSN(name string) (uint64, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.slots[name]
	return v, ok
}

func (s *Store) SlotInfo(name string) (SlotInfo, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.slots[name]
	if !ok {
		return SlotInfo{}, false
	}
	a := s.attrs[name]
	if a.Plugin == "" {
		a.Plugin = "pgoutput"
	}
	return SlotInfo{Name: name, ConfirmedFlushLSN: v, RestartLSN: v, Active: s.active[name] > 0, Plugin: a.Plugin, TwoPhase: a.TwoPhase, Failover: a.Failover}, true
}

func (s *Store) SetSlotActive(name string, active bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.slots[name]; !ok {
		return fmt.Errorf("unknown slot %q", name)
	}
	if active {
		s.active[name]++
	} else if s.active[name] > 0 {
		s.active[name]--
	}
	return nil
}

// Ack advances virtual consumer durability. Backward status updates are stale
// and are ignored, matching monotonic replication-slot semantics.
func (s *Store) Ack(name string, flush uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.slots[name]
	if !ok {
		return fmt.Errorf("unknown slot %q", name)
	}
	if flush < cur {
		return nil
	}
	if flush > s.sourceSafe {
		return fmt.Errorf("ack %d beyond source-safe history %d", flush, s.sourceSafe)
	}
	s.slots[name] = flush
	if err := s.persistSlotsLocked(); err != nil {
		s.slots[name] = cur
		return err
	}
	if err := s.syncCurrentManifestLocked(); err != nil {
		s.slots[name] = cur
		_ = s.persistSlotsLocked()
		return err
	}
	return nil
}

// AdvanceSlot implements pg_replication_slot_advance semantics for a virtual
// slot. Unlike standby feedback, an explicit advance may not move backwards.
func (s *Store) AdvanceSlot(name string, target uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.slots[name]
	if !ok {
		return 0, fmt.Errorf("unknown slot %q", name)
	}
	if target < cur {
		return cur, fmt.Errorf("cannot advance replication slot to %d, minimum is %d", target, cur)
	}
	if target > s.sourceSafe {
		return cur, fmt.Errorf("cannot advance replication slot beyond source-safe history %d", s.sourceSafe)
	}
	s.slots[name] = target
	if err := s.persistSlotsLocked(); err != nil {
		s.slots[name] = cur
		return cur, err
	}
	if err := s.syncCurrentManifestLocked(); err != nil {
		s.slots[name] = cur
		_ = s.persistSlotsLocked()
		return cur, err
	}
	return target, nil
}

// RewindSlot moves a virtual consumer cursor backwards within retained relay
// history. This is an administrative recovery primitive, not normal ACK
// behavior and not a claim that a downstream connector's own offset rewinds.
func (s *Store) RewindSlot(name string, lsn uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.slots[name]
	if !ok {
		return fmt.Errorf("unknown slot %q", name)
	}
	if lsn > cur {
		return fmt.Errorf("rewind target %d is ahead of slot %d", lsn, cur)
	}
	floor := s.baseLSN
	if lsn < floor {
		return fmt.Errorf("rewind target %d is older than retained history floor %d", lsn, floor)
	}
	s.slots[name] = lsn
	if err := s.persistSlotsLocked(); err != nil {
		s.slots[name] = cur
		return err
	}
	if err := s.syncCurrentManifestLocked(); err != nil {
		s.slots[name] = cur
		_ = s.persistSlotsLocked()
		return err
	}
	return nil
}

// StartSeqAfterLSN maps PostgreSQL's LSN-only resume cursor to relay frame
// sequence, with PostgreSQL's semantics: decoding resumes a whole transaction
// at a time, so any transaction whose commit is beyond the cursor is resent
// from its BEGIN. Frame LSNs inside a transaction cannot decide this. A
// consumer may confirm the LSN of a row rather than its commit, and an
// overlapping transaction's BEGIN can sit below an earlier commit. Only
// restart boundaries count, and replay starts right after the last one at or
// before the cursor (re-sending any Relation/Type metadata that follows).
func (s *Store) StartSeqAfterLSN(after uint64) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.resumeSeqLocked(after)
}

func (s *Store) resumeSeqLocked(after uint64) uint64 {
	var seq uint64
	for i, e := range s.entries {
		if b := e.boundaryLSN(); b != 0 && b <= after {
			seq = uint64(i + 1)
		}
	}
	return seq
}

// boundaryLSN is the restart position this frame completes, or 0 when the
// frame sits inside a transaction. It mirrors how Append advances localSafe.
func (e entry) boundaryLSN() uint64 {
	if e.holdSourceAck {
		return 0
	}
	if e.sourceAckLSN != 0 {
		return e.sourceAckLSN
	}
	return e.endLSN
}

// ReadFromSeq reads immutable relay frames strictly after a relay sequence
// number. Sequence is the correct in-session cursor because pgoutput metadata
// frames may have LSN 0 and multiple frames may share a progress LSN.
func (s *Store) ReadFromSeq(afterSeq uint64, max int) ([]Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if max <= 0 {
		max = 128
	}
	start := int(afterSeq)
	if start > len(s.entries) {
		start = len(s.entries)
	}
	out := make([]Record, 0, min(max, len(s.entries)-start))
	for i := start; i < len(s.entries) && len(out) < max; i++ {
		e := s.entries[i]
		payload := make([]byte, e.payload)
		if _, err := s.f.ReadAt(payload, e.offset+headerSize); err != nil {
			return nil, err
		}
		out = append(out, Record{Seq: uint64(i + 1), LSN: e.lsn, EndLSN: e.endLSN, Payload: payload, HoldSourceAck: e.holdSourceAck, SourceAckLSN: e.sourceAckLSN})
	}
	return out, nil
}

// ReadFrom starts a new PostgreSQL-style replay from an LSN. Once streaming
// begins, callers should switch to ReadFromSeq so zero-LSN metadata cannot
// cause loops or cursor regression.
func (s *Store) ReadFrom(after uint64, max int) ([]Record, error) {
	return s.ReadFromSeq(s.StartSeqAfterLSN(after), max)
}

func (s *Store) Read(name string, max int) ([]Record, error) {
	ack, ok := s.SlotLSN(name)
	if !ok {
		return nil, fmt.Errorf("unknown slot %q", name)
	}
	return s.ReadFrom(ack, max)
}

func (s *Store) MinSlotLSN() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.slots) == 0 {
		return s.durable
	}
	minv := ^uint64(0)
	for _, v := range s.slots {
		if v < minv {
			minv = v
		}
	}
	return minv
}

func (s *Store) Slots() map[string]uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]uint64, len(s.slots))
	for k, v := range s.slots {
		out[k] = v
	}
	return out
}

// CompactAllCaughtUp removes historical bytes only when every virtual consumer
// is exactly at the source-safe head and there is no incomplete transaction tail.
// Callers MUST restart the upstream pgoutput session around this operation so its
// relation/type metadata cache is reset; Server.Compact coordinates that rule.

// CountCommittedAfterLSN returns the number of relay frames available after a
// virtual consumer position without moving it. It backs compatibility probes
// such as Fivetran's pg_logical_slot_peek_binary_changes setup test.
func (s *Store) CountCommittedAfterLSN(after uint64) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	start := s.resumeSeqLocked(after)
	if start > s.sourceSafeSeq {
		return 0
	}
	return int(s.sourceSafeSeq - start)
}

func (s *Store) CompactAllCaughtUp() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.localSafeSeq != s.sourceSafeSeq {
		return fmt.Errorf("cannot compact while complete transactions await required mirror durability")
	}
	if s.sourceSafeSeq != uint64(len(s.entries)) {
		return fmt.Errorf("cannot compact with unsafe transaction tail")
	}
	for name, lsn := range s.slots {
		if lsn < s.sourceSafe {
			return fmt.Errorf("slot %q is behind source-safe LSN", name)
		}
	}
	// Publish the new history floor before deleting local bytes. The remote
	// archive already contains all committed transactions through sourceSafe,
	// so a recovered node can safely skip objects at/before this floor.
	m := s.currentManifestLocked()
	m.BaseLSN = s.sourceSafe
	if err := s.mirrorManifestLocked(m); err != nil {
		return err
	}
	if err := s.f.Truncate(0); err != nil {
		return err
	}
	if _, err := s.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := s.f.Sync(); err != nil {
		return err
	}
	s.entries = nil
	s.baseLSN = s.sourceSafe
	s.durable = s.sourceSafe
	s.sourceSafeSeq = 0
	s.localSafe = s.sourceSafe
	s.localSafeSeq = 0
	// Relay sequence numbers restart at zero here. Any live reader is holding a
	// cursor from the previous numbering and would silently read past the end of
	// the log forever, so publish a generation change it can observe.
	s.compactGen++
	return s.persistMetaLocked()
}

// CompactGeneration changes every time compaction restarts relay sequence
// numbering. A streaming reader compares it across iterations to know that its
// sequence cursor must be re-resolved from an LSN.
func (s *Store) CompactGeneration() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.compactGen
}

// Stats is a point-in-time operational snapshot used by health checks and the
// admin API. Values are derived under one read lock so operators never observe
// impossible combinations of source-safe, durable, and consumer positions.
type Stats struct {
	BaseLSN         uint64            `json:"base_lsn"`
	DurableLSN      uint64            `json:"durable_lsn"`
	SourceSafeLSN   uint64            `json:"source_safe_lsn"`
	SourceSafeSeq   uint64            `json:"source_safe_seq"`
	Entries         int               `json:"entries"`
	LogBytes        int64             `json:"log_bytes"`
	Slots           map[string]uint64 `json:"slots"`
	Active          map[string]int    `json:"active"`
	MirrorLastError string            `json:"mirror_last_error,omitempty"`
}

func (s *Store) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := Stats{BaseLSN: s.baseLSN, DurableLSN: s.durable, SourceSafeLSN: s.sourceSafe, SourceSafeSeq: s.sourceSafeSeq, Entries: len(s.entries), Slots: map[string]uint64{}, Active: map[string]int{}, MirrorLastError: s.lastMirrorError}
	if s.f != nil {
		if fi, err := s.f.Stat(); err == nil {
			st.LogBytes = fi.Size()
		}
	}
	for k, v := range s.slots {
		st.Slots[k] = v
	}
	for k, v := range s.active {
		st.Active[k] = v
	}
	return st
}
