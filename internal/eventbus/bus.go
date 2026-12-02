package eventbus

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"pgfirewall/internal/cdc"
)

const headerSize = 12 // len u32 + crc u32 + seq u32 (v1 caps 4B events; seq promoted in API)

type Event struct {
	Seq         uint64          `json:"seq"`
	Stream      string          `json:"stream"`
	ID          string          `json:"id"`
	Transaction cdc.Transaction `json:"transaction"`
}
type Bus struct {
	mu                       sync.RWMutex
	dir, logPath, offsetPath string
	f                        *os.File
	events                   []Event
	offsets                  map[string]uint64
	ids                      map[string]uint64
}

func Open(dir string) (*Bus, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0700)
	b := &Bus{dir: dir, logPath: filepath.Join(dir, "events.log"), offsetPath: filepath.Join(dir, "consumer-offsets.json"), offsets: map[string]uint64{}, ids: map[string]uint64{}}
	f, err := os.OpenFile(b.logPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	b.f = f
	if err = b.recover(); err != nil {
		f.Close()
		return nil, err
	}
	if err = b.loadOffsets(); err != nil {
		f.Close()
		return nil, err
	}
	return b, nil
}
func (b *Bus) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.f == nil {
		return nil
	}
	e := b.f.Close()
	b.f = nil
	return e
}
func (b *Bus) recover() error {
	if _, err := b.f.Seek(0, 0); err != nil {
		return err
	}
	r := bufio.NewReader(b.f)
	var off int64
	for {
		h := make([]byte, headerSize)
		_, err := io.ReadFull(r, h)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(h[0:4])
		crc := binary.BigEndian.Uint32(h[4:8])
		seq := binary.BigEndian.Uint32(h[8:12])
		if n > 64<<20 {
			return fmt.Errorf("event record too large: %d", n)
		}
		p := make([]byte, n)
		if _, err = io.ReadFull(r, p); err != nil {
			break
		}
		if crc32.ChecksumIEEE(p) != crc {
			break
		}
		var ev Event
		if err = json.Unmarshal(p, &ev); err != nil {
			break
		}
		if ev.Seq == 0 {
			ev.Seq = uint64(seq)
		}
		if ev.Seq != uint64(len(b.events)+1) {
			return fmt.Errorf("event sequence gap: got %d want %d", ev.Seq, len(b.events)+1)
		}
		b.events = append(b.events, ev)
		if ev.ID != "" {
			b.ids[ev.ID] = ev.Seq
		}
		off += int64(headerSize) + int64(n)
	}
	st, err := b.f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != off {
		if err = b.f.Truncate(off); err != nil {
			return err
		}
		if err = b.f.Sync(); err != nil {
			return err
		}
	}
	_, err = b.f.Seek(0, io.SeekEnd)
	return err
}
func (b *Bus) loadOffsets() error {
	p, err := os.ReadFile(b.offsetPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(p) == 0 {
		return nil
	}
	return json.Unmarshal(p, &b.offsets)
}
func (b *Bus) persistOffsetsLocked() error {
	p, _ := json.MarshalIndent(b.offsets, "", "  ")
	tmp := b.offsetPath + ".tmp"
	f, e := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(p); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(tmp, b.offsetPath); e != nil {
		return e
	}
	d, e := os.Open(b.dir)
	if e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return e
}
func (b *Bus) Append(stream, id string, tx cdc.Transaction) (Event, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if id != "" {
		if seq, ok := b.ids[id]; ok {
			return b.events[seq-1], nil
		}
	}
	ev := Event{Seq: uint64(len(b.events) + 1), Stream: stream, ID: id, Transaction: tx}
	p, e := json.Marshal(ev)
	if e != nil {
		return Event{}, e
	}
	if len(p) > 64<<20 {
		return Event{}, fmt.Errorf("event exceeds 64MiB")
	}
	h := make([]byte, headerSize)
	binary.BigEndian.PutUint32(h[:4], uint32(len(p)))
	binary.BigEndian.PutUint32(h[4:8], crc32.ChecksumIEEE(p))
	binary.BigEndian.PutUint32(h[8:12], uint32(ev.Seq))
	if _, e = b.f.Write(h); e == nil {
		_, e = b.f.Write(p)
	}
	if e == nil {
		e = b.f.Sync()
	}
	if e != nil {
		return Event{}, e
	}
	b.events = append(b.events, ev)
	if id != "" {
		b.ids[id] = ev.Seq
	}
	return ev, nil
}
func (b *Bus) Read(group string, after uint64, max int, stream string) []Event {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if max <= 0 || max > 1000 {
		max = 100
	}
	if after == 0 && group != "" {
		after = b.offsets[group]
	}
	out := make([]Event, 0, max)
	for _, ev := range b.events {
		if ev.Seq <= after {
			continue
		}
		if stream != "" && ev.Stream != stream {
			continue
		}
		out = append(out, ev)
		if len(out) >= max {
			break
		}
	}
	return out
}
func (b *Bus) Ack(group string, seq uint64) error {
	if group == "" {
		return fmt.Errorf("consumer group required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if seq > uint64(len(b.events)) {
		return fmt.Errorf("offset %d beyond event head %d", seq, len(b.events))
	}
	if seq < b.offsets[group] {
		return fmt.Errorf("consumer offsets are monotonic: %d < %d", seq, b.offsets[group])
	}
	old := b.offsets[group]
	b.offsets[group] = seq
	if e := b.persistOffsetsLocked(); e != nil {
		b.offsets[group] = old
		return e
	}
	return nil
}
func (b *Bus) Head() uint64 { b.mu.RLock(); defer b.mu.RUnlock(); return uint64(len(b.events)) }
func (b *Bus) ConsumerOffsets() map[string]uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	m := make(map[string]uint64, len(b.offsets))
	for k, v := range b.offsets {
		m[k] = v
	}
	return m
}
func (b *Bus) Consumers() []string {
	m := b.ConsumerOffsets()
	a := make([]string, 0, len(m))
	for k := range m {
		a = append(a, k)
	}
	sort.Strings(a)
	return a
}
