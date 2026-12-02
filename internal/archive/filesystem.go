package archive

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Filesystem struct{ Root string }

func (f Filesystem) path(key string) (string, error) {
	clean := filepath.Clean(strings.TrimPrefix(key, "/"))
	if clean == "." || strings.HasPrefix(clean, "..") {
		return "", fmt.Errorf("invalid archive key")
	}
	return filepath.Join(f.Root, clean), nil
}
func (f Filesystem) Put(key string, data []byte) error {
	path, err := f.path(key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// Directory mode is defense in depth; the archive objects themselves are
	// written 0600 below. A pre-provisioned mirror directory (Kubernetes fsGroup
	// volume, NFS export, bind mount) is routinely owned by another user, and
	// POSIX only permits chmod by the owner - so tighten opportunistically and
	// never fail the write on it. A genuinely unwritable directory still fails
	// loudly at OpenFile.
	if fi, err := os.Stat(dir); err == nil && fi.Mode().Perm() != 0o700 {
		_ = os.Chmod(dir, 0o700)
	}
	tmp := path + ".tmp"
	h, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = h.Write(data); err == nil {
		err = h.Sync()
	}
	cerr := h.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
func (f Filesystem) Get(key string) ([]byte, error) {
	p, err := f.path(key)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}
func (f Filesystem) List(prefix string) ([]string, error) {
	root, err := f.path(prefix)
	if err != nil {
		return nil, err
	}
	var out []string
	err = filepath.Walk(root, func(p string, info os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if info.IsDir() {
			return nil
		}
		rel, e := filepath.Rel(f.Root, p)
		if e != nil {
			return e
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if os.IsNotExist(err) {
		return []string{}, nil
	}
	sort.Strings(out)
	return out, err
}
