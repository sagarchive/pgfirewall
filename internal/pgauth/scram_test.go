package pgauth

import "testing"

func TestSCRAMRoundTrip(t *testing.T) {
	c := &Client{User: "alice", Password: "correct horse battery staple"}
	s := &Server{User: "alice", Password: "correct horse battery staple"}
	first, err := c.Initial()
	if err != nil {
		t.Fatal(err)
	}
	sf, err := s.Begin(first)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := c.Continue(sf)
	if err != nil {
		t.Fatal(err)
	}
	fin, err := s.Finish(cf)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Final(fin); err != nil {
		t.Fatal(err)
	}
}

func TestSCRAMRejectsWrongPassword(t *testing.T) {
	c := &Client{User: "alice", Password: "wrong"}
	s := &Server{User: "alice", Password: "right"}
	first, _ := c.Initial()
	sf, _ := s.Begin(first)
	cf, _ := c.Continue(sf)
	if _, err := s.Finish(cf); err == nil {
		t.Fatal("expected wrong-password rejection")
	}
}
