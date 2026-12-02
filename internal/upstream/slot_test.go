package upstream

import (
	"strings"
	"testing"
)

// PostgreSQL 16's walsender answers CREATE_REPLICATION_SLOT ... FAILOVER with
// "unrecognized option: failover" and refuses to create the slot, which used to
// break slot creation on a server version the project supports.
func TestCreateSlotQueryOmitsFailoverOnServersThatRejectIt(t *testing.T) {
	q, err := createSlotQuery("dbz_firewall", CreateSlotOptions{ExportSnapshot: true}, 160015)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(strings.ToUpper(q), "FAILOVER") {
		t.Fatalf("PostgreSQL 16 rejects FAILOVER, got query %q", q)
	}
	if !strings.Contains(q, "SNAPSHOT 'export'") {
		t.Fatalf("exported snapshot clause missing: %q", q)
	}

	// PostgreSQL 17 and newer accept the clause, so an explicit request is kept.
	q17, err := createSlotQuery("dbz_firewall", CreateSlotOptions{ExportSnapshot: true, Failover: true}, 170011)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(q17, "FAILOVER true") {
		t.Fatalf("failover request dropped on PostgreSQL 17: %q", q17)
	}

	// An explicit failover request must not silently degrade on an older source.
	if _, err := createSlotQuery("dbz_firewall", CreateSlotOptions{Failover: true}, 160015); err == nil {
		t.Fatal("expected an error for failover on PostgreSQL 16")
	}

	// An unreported version cannot be checked, so the request is honoured.
	qUnknown, err := createSlotQuery("dbz_firewall", CreateSlotOptions{Failover: true}, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(qUnknown, "FAILOVER true") {
		t.Fatalf("failover dropped when the source version is unknown: %q", qUnknown)
	}

	// Defaults stay spelled out only where they differ from the server default.
	plain, err := createSlotQuery("dbz", CreateSlotOptions{}, 160015)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if plain != `CREATE_REPLICATION_SLOT "dbz" LOGICAL pgoutput (SNAPSHOT 'nothing')` {
		t.Fatalf("default query=%q", plain)
	}
	temporary, err := createSlotQuery("dbz", CreateSlotOptions{Temporary: true, TwoPhase: true}, 170011)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(temporary, "TEMPORARY") || !strings.Contains(temporary, "TWO_PHASE true") {
		t.Fatalf("temporary/two-phase query=%q", temporary)
	}
}
