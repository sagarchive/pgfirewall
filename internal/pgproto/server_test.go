package pgproto

import (
	"testing"

	"pgfirewall/internal/relay"
)

func TestSQLDropReplicationSlotClearsProtectedBinding(t *testing.T) {
	dir := t.TempDir()
	st, err := relay.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateSlot("dbz", 0); err != nil {
		t.Fatal(err)
	}
	if err := st.BindStream("dbz", "proto_version '1', publication_names 'dbz_pub'"); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st, DBName: "postgres"}
	if _, handled, err := s.virtualSQL("SELECT pg_drop_replication_slot('dbz')", nil); err != nil || !handled {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	if _, ok := st.SlotInfo("dbz"); ok {
		t.Fatal("virtual slot still exists")
	}
	if slot, opts, ok := st.StreamBinding(); ok {
		t.Fatalf("stream binding remains slot=%q opts=%q", slot, opts)
	}
}

// The firewall must only answer a virtual expression when the whole statement is
// that expression. Anything else - notably the multi-column introspection query
// Debezium's connector validation runs - has to reach the real server, which can
// return every requested column.
func TestVirtualSQLOnlyInterceptsWholeStatementVirtualExpressions(t *testing.T) {
	s := &Server{DBName: "postgres"}
	cases := []struct {
		query   string
		virtual bool
	}{
		{"SELECT current_database()", true},
		{"SELECT current_database();", true},
		{"select current_database()", true},
		{"SELECT current_database() AS db", true},
		{"SHOW server_version_num", true},
		{"SHOW server_version_num;", true},
		{"SELECT version(), current_user, current_database()", false},
		{"SELECT current_database(), version()", false},
		// Debezium's JDBC table-metadata lookup: single current_database() call
		// with an alias, followed by more projected columns.
		{`SELECT current_database() AS "TABLE_CAT", n.nspname AS "TABLE_SCHEM", c.relname AS "TABLE_NAME" FROM pg_catalog.pg_class c`, false},
		{"select current_catalog", false},
		{"SELECT 1", false},
		{"SELECT version()", false},
	}
	for _, tc := range cases {
		if got := s.isVirtualSQLQuery(tc.query); got != tc.virtual {
			t.Errorf("isVirtualSQLQuery(%q) = %v, want %v", tc.query, got, tc.virtual)
		}
		// isVirtualSQLQuery and virtualSQL must agree, otherwise a prepared
		// statement classified as virtual fails at Execute.
		_, handled, err := s.virtualSQL(tc.query, nil)
		if err != nil {
			t.Errorf("virtualSQL(%q) error: %v", tc.query, err)
		}
		if handled != tc.virtual {
			t.Errorf("virtualSQL(%q) handled = %v, want %v", tc.query, handled, tc.virtual)
		}
	}
}
