package relay

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"pgfirewall/internal/archive"
)

const recoveryManifestVersion = 1

var archiveTxnMagic = [5]byte{'P', 'G', 'A', 'T', '1'}

const archiveTxnHeaderSize = 5 + 8 + 8 + 4 + sha256.Size

type archiveTxnEnvelope struct {
	PrevSafeLSN uint64
	SafeLSN     uint64
	Payload     []byte
}

func encodeArchiveTxn(prevSafe, safe uint64, payload []byte) []byte {
	b := make([]byte, archiveTxnHeaderSize+len(payload))
	copy(b[:5], archiveTxnMagic[:])
	binary.BigEndian.PutUint64(b[5:13], prevSafe)
	binary.BigEndian.PutUint64(b[13:21], safe)
	binary.BigEndian.PutUint32(b[21:25], uint32(len(payload)))
	h := sha256.Sum256(payload)
	copy(b[25:25+sha256.Size], h[:])
	copy(b[archiveTxnHeaderSize:], payload)
	return b
}

func decodeArchiveTxn(b []byte) (archiveTxnEnvelope, error) {
	if len(b) < archiveTxnHeaderSize || string(b[:5]) != string(archiveTxnMagic[:]) {
		return archiveTxnEnvelope{}, fmt.Errorf("invalid recovery transaction envelope")
	}
	prev := binary.BigEndian.Uint64(b[5:13])
	safe := binary.BigEndian.Uint64(b[13:21])
	n := binary.BigEndian.Uint32(b[21:25])
	if int(n) != len(b)-archiveTxnHeaderSize {
		return archiveTxnEnvelope{}, fmt.Errorf("invalid recovery transaction length")
	}
	payload := b[archiveTxnHeaderSize:]
	want := b[25 : 25+sha256.Size]
	got := sha256.Sum256(payload)
	if !equalBytes(want, got[:]) {
		return archiveTxnEnvelope{}, fmt.Errorf("recovery transaction checksum mismatch")
	}
	return archiveTxnEnvelope{PrevSafeLSN: prev, SafeLSN: safe, Payload: payload}, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

type RecoveryManifest struct {
	Version        int                       `json:"version"`
	LogFormat      string                    `json:"log_format"`
	BaseLSN        uint64                    `json:"base_lsn"`
	SourceSafeLSN  uint64                    `json:"source_safe_lsn"`
	StreamSlot     string                    `json:"stream_slot,omitempty"`
	StartOptions   string                    `json:"start_options,omitempty"`
	SourceSystemID string                    `json:"source_system_id,omitempty"`
	SourceDBName   string                    `json:"source_db_name,omitempty"`
	SourceTimeline uint32                    `json:"source_timeline,omitempty"`
	Slots          map[string]uint64         `json:"slots"`
	SlotAttrs      map[string]SlotAttributes `json:"slot_attrs,omitempty"`
}

func (s *Store) currentManifestLocked() RecoveryManifest {
	slots := make(map[string]uint64, len(s.slots))
	attrs := make(map[string]SlotAttributes, len(s.attrs))
	for k, v := range s.slots {
		slots[k] = v
	}
	for k, v := range s.attrs {
		attrs[k] = v
	}
	return RecoveryManifest{
		Version: recoveryManifestVersion, LogFormat: string(magic[:]),
		BaseLSN: s.baseLSN, SourceSafeLSN: s.sourceSafe,
		StreamSlot: s.streamSlot, StartOptions: s.startOptions,
		SourceSystemID: s.sourceSystemID, SourceDBName: s.sourceDBName, SourceTimeline: s.sourceTimeline, Slots: slots, SlotAttrs: attrs,
	}
}

// mirrorManifestLocked writes the complete recovery control-plane state. When
// required mirroring is enabled, callers treat failure as a durability failure
// and must not advance the state represented by the manifest.
func (s *Store) mirrorManifestLocked(m RecoveryManifest) error {
	if s.mirror == nil {
		return nil
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err == nil {
		err = s.mirror.Put("manifest.json", b)
	}
	if err != nil {
		s.lastMirrorError = err.Error()
		if s.mirrorRequired {
			return fmt.Errorf("required recovery manifest mirror: %w", err)
		}
		return nil
	}
	s.lastMirrorError = ""
	return nil
}

// syncCurrentManifestLocked is best-effort for optional mirrors and mandatory
// for required mirrors. Store.mu must be held.
func (s *Store) syncCurrentManifestLocked() error {
	return s.mirrorManifestLocked(s.currentManifestLocked())
}

// RestoreFromArchive reconstructs a fresh local relay from a RecoveryMirror.
// It never overwrites a non-empty target directory. Only transaction bundles
// newer than the manifest history floor and at/before its source-safe LSN are
// restored, so a previously compacted relay stays compacted after disaster
// recovery.
// holdsNoRelayState reports whether a directory contains only the skeleton a
// freshly opened Store writes and has never ingested anything. Opening a Store
// creates meta.json/relay.log before anything is streamed, so an operator who
// merely attempted to start serve on a replacement node would otherwise find
// restore refusing a directory that holds no data at all - the worst possible
// moment to have to reason about which files are safe to delete by hand.
// Anything carrying real positions or relay bytes is still refused.
func holdsNoRelayState(dir string) bool {
	if fi, err := os.Stat(filepath.Join(dir, "relay.log")); err == nil && fi.Size() != 0 {
		return false
	} else if err != nil && !os.IsNotExist(err) {
		return false
	}
	b, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if os.IsNotExist(err) {
		return true
	}
	if err != nil {
		return false
	}
	var m storeMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return false
	}
	return m.SourceSafeLSN == 0 && m.BaseLSN == 0
}

func RestoreFromArchive(dir string, a archive.RecoveryMirror) error {
	if a == nil {
		return fmt.Errorf("recovery archive is required")
	}
	if ents, err := os.ReadDir(dir); err == nil {
		if len(ents) != 0 {
			if !holdsNoRelayState(dir) {
				return fmt.Errorf("restore target %q is not empty", dir)
			}
			// Only the skeleton of a never-ingested Store. Clear exactly those
			// files so the writes below keep their O_EXCL never-overwrite
			// guarantee; anything else the operator put here is left alone.
			for _, name := range []string{"relay.log", "meta.json", "slots.json", "slotattrs.json"} {
				if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}

	mb, err := a.Get("manifest.json")
	if err != nil {
		return fmt.Errorf("read recovery manifest: %w", err)
	}
	var m RecoveryManifest
	if err := json.Unmarshal(mb, &m); err != nil {
		return fmt.Errorf("decode recovery manifest: %w", err)
	}
	if m.Version != recoveryManifestVersion || m.LogFormat != string(magic[:]) {
		return fmt.Errorf("unsupported recovery manifest version=%d log_format=%q", m.Version, m.LogFormat)
	}
	if m.SourceSafeLSN < m.BaseLSN {
		return fmt.Errorf("invalid manifest: source-safe %d before base %d", m.SourceSafeLSN, m.BaseLSN)
	}
	for name, lsn := range m.Slots {
		if lsn < m.BaseLSN || lsn > m.SourceSafeLSN {
			return fmt.Errorf("invalid manifest: slot %q LSN %d outside retained range %d..%d", name, lsn, m.BaseLSN, m.SourceSafeLSN)
		}
	}

	keys, err := a.List("transactions/")
	if err != nil {
		return fmt.Errorf("list recovery transactions: %w", err)
	}
	type txn struct {
		key string
		lsn uint64
	}
	var txns []txn
	for _, k := range keys {
		base := filepath.Base(k)
		if !strings.HasSuffix(base, ".pgr") {
			continue
		}
		h := strings.TrimSuffix(base, ".pgr")
		lsn, err := strconv.ParseUint(h, 16, 64)
		if err != nil {
			continue
		}
		if lsn > m.BaseLSN && lsn <= m.SourceSafeLSN {
			txns = append(txns, txn{key: k, lsn: lsn})
		}
	}
	sort.Slice(txns, func(i, j int) bool { return txns[i].lsn < txns[j].lsn })

	logPath := filepath.Join(dir, "relay.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	cleanup := func(cause error) error {
		_ = f.Close()
		_ = os.RemoveAll(dir)
		return cause
	}
	expectedPrev := m.BaseLSN
	for _, t := range txns {
		b, err := a.Get(t.key)
		if err != nil {
			return cleanup(fmt.Errorf("read recovery transaction %s: %w", t.key, err))
		}
		env, err := decodeArchiveTxn(b)
		if err != nil {
			return cleanup(fmt.Errorf("decode recovery transaction %s: %w", t.key, err))
		}
		if env.SafeLSN != t.lsn {
			return cleanup(fmt.Errorf("recovery transaction %s key LSN %d does not match envelope %d", t.key, t.lsn, env.SafeLSN))
		}
		if env.PrevSafeLSN != expectedPrev {
			return cleanup(fmt.Errorf("recovery transaction chain gap at %s: prev=%d want=%d", t.key, env.PrevSafeLSN, expectedPrev))
		}
		if env.SafeLSN <= env.PrevSafeLSN {
			return cleanup(fmt.Errorf("recovery transaction %s has non-increasing safe LSN", t.key))
		}
		if _, err := f.Write(env.Payload); err != nil {
			return cleanup(err)
		}
		expectedPrev = env.SafeLSN
	}
	if expectedPrev != m.SourceSafeLSN {
		return cleanup(fmt.Errorf("recovery transaction chain ends at %d, manifest requires %d", expectedPrev, m.SourceSafeLSN))
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}

	meta := storeMeta{SafetyVersion: 1, SourceSafeLSN: m.SourceSafeLSN, BaseLSN: m.BaseLSN, StreamSlot: m.StreamSlot, StartOptions: m.StartOptions, SourceSystemID: m.SourceSystemID, SourceDBName: m.SourceDBName, SourceTimeline: m.SourceTimeline}
	metaBytes, _ := json.MarshalIndent(meta, "", "  ")
	slotBytes, _ := json.MarshalIndent(m.Slots, "", "  ")
	attrBytes, _ := json.MarshalIndent(m.SlotAttrs, "", "  ")
	if err := writeRecoveryFile(filepath.Join(dir, "meta.json"), metaBytes); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	if err := writeRecoveryFile(filepath.Join(dir, "slots.json"), slotBytes); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	if err := writeRecoveryFile(filepath.Join(dir, "slotattrs.json"), attrBytes); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}

	st, err := Open(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return fmt.Errorf("validate restored relay: %w", err)
	}
	defer st.Close()
	if st.SourceSafeLSN() != m.SourceSafeLSN {
		_ = st.Close()
		_ = os.RemoveAll(dir)
		return fmt.Errorf("restored source-safe LSN %d does not match manifest %d", st.SourceSafeLSN(), m.SourceSafeLSN)
	}
	if slot, opts, ok := st.StreamBinding(); ok != (m.StreamSlot != "" && m.StartOptions != "") || slot != m.StreamSlot || opts != m.StartOptions {
		_ = st.Close()
		_ = os.RemoveAll(dir)
		return fmt.Errorf("restored stream binding does not match manifest")
	}
	return nil
}

func writeRecoveryFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	return err
}

// checkMirrorNotAlreadyPopulatedLocked refuses to seed when the mirror already
// describes recoverable state but this node has nothing locally. Seeding
// publishes the local manifest, so proceeding would overwrite the mirror's
// recovery pointer with a zeroed one and orphan every retained transaction
// bundle - destroying exactly the history the mirror exists to protect. That is
// reachable by simply starting serve on a replacement node, so it fails closed
// and points the operator at the restore path instead. Store.mu must be held.
func (s *Store) checkMirrorNotAlreadyPopulatedLocked() error {
	rm, ok := s.mirror.(archive.RecoveryMirror)
	if !ok {
		// A Put-only mirror cannot be inspected; nothing better is possible.
		return nil
	}
	localEmpty := len(s.entries) == 0 && s.sourceSafeSeq == 0 && s.sourceSafe == 0 && s.baseLSN == 0
	if !localEmpty {
		return nil
	}
	b, err := rm.Get("manifest.json")
	if err != nil {
		// Absent (fresh mirror) or unreadable: seeding is the correct action.
		return nil
	}
	var m RecoveryManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil
	}
	if m.SourceSafeLSN == 0 && m.BaseLSN == 0 && len(m.Slots) == 0 {
		return nil
	}
	return fmt.Errorf("recovery mirror already holds state (source_safe_lsn=%X/%08X, slots=%d) but the local data directory is empty: run `pgfirewall restore` to rebuild local state from the mirror before serving; refusing to start so the mirror manifest is not overwritten", m.SourceSafeLSN>>32, uint32(m.SourceSafeLSN), len(m.Slots))
}

// SeedCommitMirror makes an existing local relay recoverable from a newly
// configured mirror. It uploads every retained committed transaction bundle
// idempotently and publishes the current manifest last. Required mirrors fail
// startup if seeding cannot complete; optional mirrors record the error.
func (s *Store) SeedCommitMirror() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mirror == nil {
		return nil
	}
	if err := s.checkMirrorNotAlreadyPopulatedLocked(); err != nil {
		return err
	}
	var startOff int64
	prevSafe := s.baseLSN
	for i := uint64(0); i < s.sourceSafeSeq; i++ {
		e := s.entries[i]
		if e.holdSourceAck {
			continue
		}
		endOff := e.offset + int64(headerSize) + int64(e.payload) + trailerSize
		bundle := make([]byte, endOff-startOff)
		if _, err := s.f.ReadAt(bundle, startOff); err != nil {
			return err
		}
		safe := e.sourceAckLSN
		if safe == 0 {
			safe = e.endLSN
		}
		key := fmt.Sprintf("transactions/%016x.pgr", safe)
		envelope := encodeArchiveTxn(prevSafe, safe, bundle)
		if err := s.mirror.Put(key, envelope); err != nil {
			s.lastMirrorError = err.Error()
			if s.mirrorRequired {
				return fmt.Errorf("seed required commit mirror: %w", err)
			}
			return nil
		}
		startOff = endOff
		prevSafe = safe
	}
	return s.syncCurrentManifestLocked()
}
