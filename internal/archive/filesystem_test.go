package archive

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFilesystemPut(t *testing.T) {
	d := t.TempDir()
	m := Filesystem{Root: d}
	if err := m.Put("txn/abc.pgr", []byte("hello")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(d, "txn", "abc.pgr"))
	if err != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, err)
	}
}

// Pre-provisioned mirror directories (Kubernetes fsGroup volumes, NFS exports)
// are commonly group-writable and owned by another user. Put must use such a
// directory instead of failing because it cannot chmod it.
func TestFilesystemPutAcceptsPreProvisionedDirectoryMode(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "transactions")
	if err := os.Mkdir(target, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o770); err != nil {
		t.Fatal(err)
	}
	m := Filesystem{Root: d}
	if err := m.Put("transactions/0001.pgr", []byte("payload")); err != nil {
		t.Fatalf("Put into a pre-provisioned 0770 directory must succeed: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(target, "0001.pgr"))
	if err != nil || string(b) != "payload" {
		t.Fatalf("%q %v", b, err)
	}
	fi, err := os.Stat(filepath.Join(target, "0001.pgr"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("archive object must stay owner-only, got %o", fi.Mode().Perm())
	}
}

// The manifest lives at the mirror root, so Put must also work when the root
// itself is the target directory and was not created by this process.
func TestFilesystemPutAtMirrorRoot(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	m := Filesystem{Root: d}
	if err := m.Put("manifest.json", []byte("{}")); err != nil {
		t.Fatalf("Put at mirror root must succeed: %v", err)
	}
	if b, err := m.Get("manifest.json"); err != nil || string(b) != "{}" {
		t.Fatalf("%q %v", b, err)
	}
}
