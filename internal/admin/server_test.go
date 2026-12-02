package admin

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"pgfirewall/internal/relay"
	"testing"
)

func TestStatusAndRewind(t *testing.T) {
	st, err := relay.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Append(relay.Record{LSN: 100, EndLSN: 100, Payload: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSlot("dbz", 100); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(relay.Record{LSN: 200, EndLSN: 200, Payload: []byte("y")}); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st, Token: "secret"}
	h := s.Handler()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/status", nil)
	h.ServeHTTP(rr, req)
	if rr.Code != 401 {
		t.Fatalf("no auth code=%d", rr.Code)
	}
	rr = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/v1/status", nil)
	req.Header.Set("Authorization", "Bearer secret")
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("status code=%d body=%s", rr.Code, rr.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	rr = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/v1/slots/dbz/rewind", bytes.NewBufferString(`{"lsn":"0/00000064"}`))
	req.Header.Set("Authorization", "Bearer secret")
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("rewind code=%d body=%s", rr.Code, rr.Body.String())
	}
}
