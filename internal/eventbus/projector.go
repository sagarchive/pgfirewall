package eventbus

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"pgfirewall/internal/cdc"
	"pgfirewall/internal/pgoutput"
	"pgfirewall/internal/relay"
	"pgfirewall/internal/transform"
)

type Projector struct {
	Store        *relay.Store
	Bus          *Bus
	Stream       string
	Options      pgoutput.Options
	Pipeline     transform.Pipeline
	StateDir     string
	mu           sync.Mutex
	lastRelaySeq uint64
	lastLSN      uint64
	relations    map[uint32]cdc.Relation
	decoder      *cdc.Decoder
}
type projectorState struct {
	LastRelaySeq uint64                  `json:"last_relay_seq"`
	LastLSN      uint64                  `json:"last_lsn"`
	HistoryFloor uint64                  `json:"history_floor"`
	Relations    map[uint32]cdc.Relation `json:"relations"`
}

func (p *Projector) Open() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Store == nil || p.Bus == nil {
		return fmt.Errorf("store and bus required")
	}
	if p.StateDir == "" {
		return fmt.Errorf("state dir required")
	}
	if err := os.MkdirAll(p.StateDir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(p.StateDir, 0700)
	st := projectorState{}
	if b, e := os.ReadFile(filepath.Join(p.StateDir, "projector.json")); e == nil {
		_ = json.Unmarshal(b, &st)
	}
	p.lastRelaySeq = st.LastRelaySeq
	p.lastLSN = st.LastLSN
	p.relations = st.Relations
	if p.relations == nil {
		p.relations = map[uint32]cdc.Relation{}
	}
	d, e := cdc.NewDecoder(p.Options, p.relations)
	if e != nil {
		return e
	}
	p.decoder = d
	// If compaction/rebuild changed the relay sequence space, rescan the current
	// retained prefix. Event IDs make committed transactions idempotent.
	if p.lastRelaySeq > p.Store.SourceSafeSeq() {
		p.lastRelaySeq = 0
	}
	return nil
}
func (p *Projector) Pump(max int) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.decoder == nil {
		return 0, fmt.Errorf("projector not opened")
	}
	records, e := p.Store.ReadCommittedFromSeq(p.lastRelaySeq, max)
	if e != nil {
		return 0, e
	}
	count := 0
	for _, r := range records {
		txs, e := p.decoder.Process(r.Payload, r.EndLSN)
		if e != nil {
			return count, fmt.Errorf("decode relay seq %d: %w", r.Seq, e)
		}
		for _, tx := range txs {
			if tx.State == "aborted" {
				continue
			}
			out, e := p.Pipeline.Apply(tx)
			if e != nil {
				return count, e
			}
			id := eventID(p.Stream, tx)
			if _, e = p.Bus.Append(p.Stream, id, out); e != nil {
				return count, e
			}
			count++
		}
		p.lastRelaySeq = r.Seq
		if r.EndLSN > p.lastLSN {
			p.lastLSN = r.EndLSN
		}
		p.relations = p.decoder.Relations()
		if e = p.persistLocked(); e != nil {
			return count, e
		}
	}
	return count, nil
}
func eventID(stream string, tx cdc.Transaction) string {
	return fmt.Sprintf("%s:%016x:%d:%s:%s", stream, tx.EndLSN, tx.XID, tx.GID, tx.State)
}
func (p *Projector) persistLocked() error {
	st := projectorState{LastRelaySeq: p.lastRelaySeq, LastLSN: p.lastLSN, HistoryFloor: p.Store.HistoryFloor(), Relations: p.relations}
	b, _ := json.MarshalIndent(st, "", "  ")
	path := filepath.Join(p.StateDir, "projector.json")
	tmp := path + ".tmp"
	f, e := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(tmp, path)
}
func (p *Projector) Run(stop <-chan struct{}, interval time.Duration) {
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		_, _ = p.Pump(512)
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}
