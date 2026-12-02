package cdcapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pgfirewall/internal/eventbus"
)

type Server struct {
	Bus   *eventbus.Bus
	Token string
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/v1/events", s.auth(s.events))
	m.HandleFunc("/v1/consumers/", s.auth(s.consumer))
	m.HandleFunc("/v1/status", s.auth(s.status))
	return m
}
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Token != "" && r.Header.Get("Authorization") != "Bearer "+s.Token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(map[string]any{"head": s.Bus.Head(), "consumer_offsets": s.Bus.ConsumerOffsets()})
}
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	group := q.Get("group")
	stream := q.Get("stream")
	after, _ := strconv.ParseUint(q.Get("after"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	wait, _ := time.ParseDuration(q.Get("wait"))
	if wait > 30*time.Second {
		wait = 30 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		ev := s.Bus.Read(group, after, limit, stream)
		if len(ev) > 0 || wait <= 0 || time.Now().After(deadline) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"events": ev, "head": s.Bus.Head()})
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func (s *Server) consumer(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/consumers/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 || parts[1] != "ack" {
		http.Error(w, "use /v1/consumers/{group}/ack", 404)
		return
	}
	if r.Method != "POST" {
		http.Error(w, "POST required", 405)
		return
	}
	var body struct {
		Seq uint64 `json:"seq"`
	}
	if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	if e := s.Bus.Ack(parts[0], body.Seq); e != nil {
		http.Error(w, e.Error(), 409)
		return
	}
	w.WriteHeader(204)
}
func URLDoc(base string) string {
	return fmt.Sprintf("GET %s/v1/events?group=my-worker&wait=30s ; POST %s/v1/consumers/my-worker/ack", base, base)
}
