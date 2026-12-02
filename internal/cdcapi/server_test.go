package cdcapi

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"pgfirewall/internal/cdc"
	"pgfirewall/internal/eventbus"
	"testing"
)

func TestAPIReadAck(t *testing.T) {
	b, _ := eventbus.Open(t.TempDir())
	defer b.Close()
	_, _ = b.Append("s", "1", cdc.Transaction{State: "committed"})
	s := &Server{Bus: b, Token: "x"}
	r := httptest.NewRequest("GET", "/v1/events?group=g", nil)
	r.Header.Set("Authorization", "Bearer x")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	r = httptest.NewRequest("POST", "/v1/consumers/g/ack", bytes.NewBufferString(`{"seq":1}`))
	r.Header.Set("Authorization", "Bearer x")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatal(w.Code, w.Body.String())
	}
	if b.ConsumerOffsets()["g"] != 1 {
		t.Fatal(b.ConsumerOffsets())
	}
}
