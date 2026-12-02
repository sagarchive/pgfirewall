package pgproto

import (
	"strings"
	"testing"
)

func TestPGOutputOptionsPreserveSupportedDownstreamSemantics(t *testing.T) {
	q := `START_REPLICATION SLOT "dbz" LOGICAL 0/1234 (proto_version '1', publication_names 'dbz_publication, "Case Pub"', messages 'true', binary 'false', origin 'any', streaming 'off', two_phase 'false')`
	o, err := parsePGOutputOptions(q)
	if err != nil {
		t.Fatal(err)
	}
	normalized := o.normalized()
	for _, want := range []string{
		`proto_version '1'`,
		`publication_names 'dbz_publication, "Case Pub"'`,
		`messages 'true'`, `binary 'false'`, `origin 'any'`, `streaming 'off'`, `two_phase 'false'`,
	} {
		if !strings.Contains(normalized, want) {
			t.Fatalf("normalized=%q missing %q", normalized, want)
		}
	}
}

// Debezium writes the pgoutput option names as quoted identifiers. PostgreSQL
// accepts that form, so the frontend parser must accept it too, and the command
// re-sent upstream must use bare names - PostgreSQL rejects a quoted option name
// inside START_REPLICATION with "invalid pgoutput option".
func TestPGOutputOptionsAcceptQuotedOptionNames(t *testing.T) {
	q := `START_REPLICATION SLOT "dbz_firewall" LOGICAL 0/2484038 ("proto_version" '1', "publication_names" 'dbz_publication')`
	o, err := parsePGOutputOptions(q)
	if err != nil {
		t.Fatal(err)
	}
	normalized := o.normalized()
	for _, want := range []string{`proto_version '1'`, `publication_names 'dbz_publication'`} {
		if !strings.Contains(normalized, want) {
			t.Fatalf("normalized=%q missing %q", normalized, want)
		}
	}
	if strings.Contains(normalized, `"`) {
		t.Fatalf("normalized=%q must not quote option names", normalized)
	}

	// Mixed bare and quoted names, plus an escaped quote inside a quoted name,
	// follow SQL identifier rules.
	if _, err := parsePGOutputOptions(`START_REPLICATION SLOT x LOGICAL 0/0 (proto_version '1', "publication_names" 'p')`); err != nil {
		t.Fatalf("mixed option names rejected: %v", err)
	}
	if _, err := parsePGOutputOptions(`START_REPLICATION SLOT x LOGICAL 0/0 ("proto_version" '1', "publication_names" 'p')`); err != nil {
		t.Fatalf("quoted option names rejected: %v", err)
	}
	if _, err := parsePGOutputOptions(`START_REPLICATION SLOT x LOGICAL 0/0 ("proto_version '1')`); err == nil {
		t.Fatal("unterminated quoted option name accepted")
	}
}

func TestPGOutputOptionsVersions2To4AndFeatureGates(t *testing.T) {
	accepted := []string{
		`START_REPLICATION SLOT x LOGICAL 0/0 (proto_version '2', publication_names 'p', streaming 'on')`,
		`START_REPLICATION SLOT x LOGICAL 0/0 (proto_version '3', publication_names 'p', streaming 'on', two_phase 'true')`,
		`START_REPLICATION SLOT x LOGICAL 0/0 (proto_version '4', publication_names 'p', streaming 'parallel', two_phase 'true')`,
	}
	for _, q := range accepted {
		if _, err := parsePGOutputOptions(q); err != nil {
			t.Fatalf("unexpected rejection %s: %v", q, err)
		}
	}
	cases := []string{
		`START_REPLICATION SLOT x LOGICAL 0/0 (proto_version '5', publication_names 'p')`,
		`START_REPLICATION SLOT x LOGICAL 0/0 (proto_version '1', publication_names 'p', streaming 'on')`,
		`START_REPLICATION SLOT x LOGICAL 0/0 (proto_version '2', publication_names 'p', two_phase 'true')`,
		`START_REPLICATION SLOT x LOGICAL 0/0 (proto_version '3', publication_names 'p', streaming 'parallel')`,
		`START_REPLICATION SLOT x LOGICAL 0/0 (proto_version '1', publication_names 'p', future_magic 'yes')`,
		`START_REPLICATION SLOT x LOGICAL 0/0 (publication_names 'p')`,
	}
	for _, q := range cases {
		if _, err := parsePGOutputOptions(q); err == nil {
			t.Fatalf("expected rejection: %s", q)
		}
	}
}

func TestDebeziumBareFailoverCreateOptionIsRecognized(t *testing.T) {
	if !failoverRequested(`CREATE_REPLICATION_SLOT "debezium" LOGICAL pgoutput ( FAILOVER )`) {
		t.Fatal("current Debezium bare FAILOVER option must map to true")
	}
	if failoverRequested(`CREATE_REPLICATION_SLOT "debezium" LOGICAL pgoutput ( FAILOVER false )`) {
		t.Fatal("explicit FAILOVER false must map to false")
	}
}
