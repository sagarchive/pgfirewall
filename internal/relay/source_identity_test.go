package relay

import (
	"strings"
	"testing"
)

func TestSourceIdentityPersistsRejectsClusterSwapAndAllowsTimelineAdvance(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BindSourceIdentity("sys-A", "postgres", 1); err != nil {
		t.Fatal(err)
	}
	if err := st.BindSourceIdentity("sys-A", "postgres", 2); err != nil {
		t.Fatalf("timeline advance: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sys, db, timeline, ok := st.SourceIdentity()
	if !ok || sys != "sys-A" || db != "postgres" || timeline != 2 {
		t.Fatalf("identity ok=%v sys=%q db=%q timeline=%d", ok, sys, db, timeline)
	}
	if err := st.BindSourceIdentity("sys-B", "postgres", 3); err == nil || !strings.Contains(err.Error(), "system identifier") {
		t.Fatalf("expected cluster-swap rejection, got %v", err)
	}
	if err := st.BindSourceIdentity("sys-A", "otherdb", 3); err == nil || !strings.Contains(err.Error(), "database") {
		t.Fatalf("expected database mismatch rejection, got %v", err)
	}
}
