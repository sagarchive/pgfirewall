package admin

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pgfirewall/internal/relay"
)

type Server struct {
	Store         *relay.Store
	Token         string
	Started       time.Time
	Ready         func() bool
	UpstreamError func() string
	Compact       func() error
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.health)
	mux.HandleFunc("/readyz", s.ready)
	mux.HandleFunc("/metrics", s.metrics)
	mux.HandleFunc("/v1/status", s.auth(s.status))
	mux.HandleFunc("/v1/slots", s.auth(s.slots))
	mux.HandleFunc("/v1/slots/", s.auth(s.slotAction))
	mux.HandleFunc("/v1/compact", s.auth(s.compact))
	return mux
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Token == "" {
			next(w, r)
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}
func (s *Server) ready(w http.ResponseWriter, _ *http.Request) {
	if s.Store == nil || (s.Ready != nil && !s.Ready()) {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready\n"))
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	st := s.Store.Stats()
	out := map[string]any{
		"base_lsn": formatLSN(st.BaseLSN), "durable_lsn": formatLSN(st.DurableLSN), "source_safe_lsn": formatLSN(st.SourceSafeLSN),
		"source_safe_seq": st.SourceSafeSeq, "entries": st.Entries, "log_bytes": st.LogBytes, "slots": slotJSON(st), "mirror_last_error": st.MirrorLastError,
	}
	if s.UpstreamError != nil {
		out["upstream_last_error"] = s.UpstreamError()
	}
	if !s.Started.IsZero() {
		out["uptime_seconds"] = int64(time.Since(s.Started).Seconds())
	}
	writeJSON(w, out)
}

func slotJSON(st relay.Stats) []map[string]any {
	names := make([]string, 0, len(st.Slots))
	for n := range st.Slots {
		names = append(names, n)
	}
	// tiny insertion sort avoids another dependency/import and keeps responses stable.
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	out := make([]map[string]any, 0, len(names))
	for _, n := range names {
		lsn := st.Slots[n]
		lag := uint64(0)
		if st.SourceSafeLSN > lsn {
			lag = st.SourceSafeLSN - lsn
		}
		out = append(out, map[string]any{"name": n, "confirmed_flush_lsn": formatLSN(lsn), "lag_bytes": lag, "active": st.Active[n] > 0})
	}
	return out
}

func (s *Server) slots(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
		return
	}
	writeJSON(w, slotJSON(s.Store.Stats()))
}

func (s *Server) slotAction(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/v1/slots/")
	parts := strings.Split(path, "/")
	if len(parts) != 2 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	name, action := parts[0], parts[1]
	switch action {
	case "rewind":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		var in struct {
			LSN string `json:"lsn"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
			http.Error(w, "invalid json", 400)
			return
		}
		lsn, err := parseLSN(in.LSN)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := s.Store.RewindSlot(name, lsn); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		writeJSON(w, map[string]any{"name": name, "confirmed_flush_lsn": formatLSN(lsn)})
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) compact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	if s.Compact == nil {
		http.Error(w, "compaction unavailable", 503)
		return
	}
	if err := s.Compact(); err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	writeJSON(w, map[string]any{"compacted": true, "base_lsn": formatLSN(s.Store.BaseLSN())})
}

func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	st := s.Store.Stats()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# HELP pgfirewall_relay_log_bytes Bytes retained in local relay log.\n# TYPE pgfirewall_relay_log_bytes gauge\npgfirewall_relay_log_bytes %d\n", st.LogBytes)
	fmt.Fprintf(w, "# HELP pgfirewall_relay_entries Frames retained in relay log.\n# TYPE pgfirewall_relay_entries gauge\npgfirewall_relay_entries %d\n", st.Entries)
	fmt.Fprintf(w, "# HELP pgfirewall_source_safe_lsn Source-safe PostgreSQL LSN represented as uint64.\n# TYPE pgfirewall_source_safe_lsn gauge\npgfirewall_source_safe_lsn %d\n", st.SourceSafeLSN)
	fmt.Fprintf(w, "# HELP pgfirewall_durable_lsn Highest durably spooled progress LSN.\n# TYPE pgfirewall_durable_lsn gauge\npgfirewall_durable_lsn %d\n", st.DurableLSN)
	up := 1
	if s.Ready != nil && !s.Ready() {
		up = 0
	}
	fmt.Fprintf(w, "# HELP pgfirewall_upstream_ready 1 when the protected source replication stream is live.\n# TYPE pgfirewall_upstream_ready gauge\npgfirewall_upstream_ready %d\n", up)
	mh := 1
	if st.MirrorLastError != "" {
		mh = 0
	}
	fmt.Fprintf(w, "# HELP pgfirewall_mirror_healthy 1 when the latest configured mirror write succeeded.\n# TYPE pgfirewall_mirror_healthy gauge\npgfirewall_mirror_healthy %d\n", mh)
	for name, lsn := range st.Slots {
		lag := uint64(0)
		if st.SourceSafeLSN > lsn {
			lag = st.SourceSafeLSN - lsn
		}
		fmt.Fprintf(w, "pgfirewall_virtual_slot_lag_bytes{slot=%s} %d\n", strconv.Quote(name), lag)
		active := 0
		if st.Active[name] > 0 {
			active = 1
		}
		fmt.Fprintf(w, "pgfirewall_virtual_slot_active{slot=%s} %d\n", strconv.Quote(name), active)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func formatLSN(v uint64) string { return fmt.Sprintf("%X/%08X", v>>32, uint32(v)) }
func parseLSN(s string) (uint64, error) {
	var hi, lo uint64
	if _, err := fmt.Sscanf(strings.TrimSpace(s), "%X/%X", &hi, &lo); err != nil || lo > 0xffffffff {
		return 0, fmt.Errorf("invalid LSN %q", s)
	}
	return hi<<32 | lo, nil
}
