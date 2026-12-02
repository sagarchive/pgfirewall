package relay

import (
	"encoding/json"
	"strings"
	"testing"

	"pgfirewall/internal/archive"
)

func writeMirrorManifest(t *testing.T, m archive.RecoveryMirror, man RecoveryManifest) {
	t.Helper()
	b, err := json.Marshal(man)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Put("manifest.json", b); err != nil {
		t.Fatal(err)
	}
}

func readMirrorManifest(t *testing.T, m archive.RecoveryMirror) RecoveryManifest {
	t.Helper()
	b, err := m.Get("manifest.json")
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var out RecoveryManifest
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	return out
}

// A replacement node that has not been restored must not publish its empty
// manifest over a mirror that still describes real history: that orphans every
// retained transaction bundle and is reachable just by starting serve.
func TestSeedCommitMirrorRefusesToClobberPopulatedManifest(t *testing.T) {
	mirror := archive.Filesystem{Root: t.TempDir()}
	writeMirrorManifest(t, mirror, RecoveryManifest{
		Version:       recoveryManifestVersion,
		LogFormat:     string(magic[:]),
		BaseLSN:       24785720,
		SourceSafeLSN: 33132136,
		Slots:         map[string]uint64{"dbz_firewall": 33132136},
	})

	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetCommitMirror(mirror, true)

	err = s.SeedCommitMirror()
	if err == nil {
		t.Fatal("SeedCommitMirror succeeded on a populated mirror from an empty local store; it must refuse")
	}
	if !strings.Contains(err.Error(), "pgfirewall restore") {
		t.Fatalf("error should point the operator at restore, got: %v", err)
	}

	got := readMirrorManifest(t, mirror)
	if got.SourceSafeLSN != 33132136 || got.BaseLSN != 24785720 || len(got.Slots) != 1 {
		t.Fatalf("mirror manifest was overwritten: %+v", got)
	}
}

func TestSeedCommitMirrorProceedsOnFreshMirror(t *testing.T) {
	mirror := archive.Filesystem{Root: t.TempDir()}
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetCommitMirror(mirror, true)

	if err := s.SeedCommitMirror(); err != nil {
		t.Fatalf("fresh mirror + fresh store must seed: %v", err)
	}
	if _, err := mirror.Get("manifest.json"); err != nil {
		t.Fatalf("seeding should have published a manifest: %v", err)
	}
}

// A manifest that exists but describes nothing is equivalent to a fresh mirror.
func TestSeedCommitMirrorProceedsOnZeroedManifest(t *testing.T) {
	mirror := archive.Filesystem{Root: t.TempDir()}
	writeMirrorManifest(t, mirror, RecoveryManifest{
		Version:   recoveryManifestVersion,
		LogFormat: string(magic[:]),
		Slots:     map[string]uint64{},
	})
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetCommitMirror(mirror, true)

	if err := s.SeedCommitMirror(); err != nil {
		t.Fatalf("zeroed manifest must not block seeding: %v", err)
	}
}

// Normal restart: local state present, mirror populated. Must not regress.
func TestSeedCommitMirrorProceedsWhenLocalStateExists(t *testing.T) {
	mirror := archive.Filesystem{Root: t.TempDir()}
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.Append(Record{LSN: 100, EndLSN: 200, Payload: []byte("committed"), SourceAckLSN: 200}); err != nil {
		t.Fatal(err)
	}
	writeMirrorManifest(t, mirror, RecoveryManifest{
		Version:       recoveryManifestVersion,
		LogFormat:     string(magic[:]),
		SourceSafeLSN: 200,
		Slots:         map[string]uint64{"dbz_firewall": 200},
	})
	s.SetCommitMirror(mirror, true)

	if err := s.SeedCommitMirror(); err != nil {
		t.Fatalf("populated local store must seed normally: %v", err)
	}
}

// A replacement node where serve was attempted (and correctly refused) is left
// holding only the Store skeleton. Restore must still accept it, otherwise the
// documented recovery path requires deleting files by hand mid-incident.
func TestRestoreAcceptsFreshlyOpenedButEmptyTarget(t *testing.T) {
	mirrorDir := t.TempDir()
	mirror := archive.Filesystem{Root: mirrorDir}
	src, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src.SetCommitMirror(mirror, true)
	if err := src.Append(Record{LSN: 100, EndLSN: 200, Payload: []byte("committed"), SourceAckLSN: 200}); err != nil {
		t.Fatal(err)
	}
	if err := src.SeedCommitMirror(); err != nil {
		t.Fatal(err)
	}
	src.Close()

	target := t.TempDir()
	skeleton, err := Open(target) // leaves meta.json/relay.log behind
	if err != nil {
		t.Fatal(err)
	}
	skeleton.Close()

	if err := RestoreFromArchive(target, mirror); err != nil {
		t.Fatalf("restore must accept a never-ingested skeleton directory: %v", err)
	}
}

// Restore must still refuse a target that holds real relay state.
func TestRestoreRefusesTargetWithRelayState(t *testing.T) {
	mirror := archive.Filesystem{Root: t.TempDir()}
	target := t.TempDir()
	s, err := Open(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(Record{LSN: 100, EndLSN: 200, Payload: []byte("real data"), SourceAckLSN: 200}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	if err := RestoreFromArchive(target, mirror); err == nil {
		t.Fatal("restore must refuse a target holding real relay state")
	}
}
