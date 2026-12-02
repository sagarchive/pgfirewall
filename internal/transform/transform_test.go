package transform

import (
	"pgfirewall/internal/cdc"
	"testing"
)

func s(v string) *string { return &v }
func TestPipelineRedactHashRenameDrop(t *testing.T) {
	tx := cdc.Transaction{State: "committed", Changes: []cdc.Change{
		{Kind: "insert", Schema: "public", Table: "users", After: &cdc.Row{Values: map[string]cdc.Datum{"email": {Kind: "text", Text: s("a@b.com")}, "secret": {Kind: "text", Text: s("pw")}, "name": {Kind: "text", Text: s("A")}}}},
		{Kind: "insert", Schema: "internal", Table: "audit"},
	}}
	p := Pipeline{Rules: []Rule{{Match: "public.users", RenameTable: "people", Redact: []string{"email"}, Hash: []string{"secret"}, HashSalt: "x", Rename: map[string]string{"name": "display_name"}}, {Match: "internal.*", Drop: true}}}
	out, err := p.Apply(tx)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Changes) != 1 || out.Changes[0].Table != "people" {
		t.Fatalf("%+v", out)
	}
	v := out.Changes[0].After.Values
	if *v["email"].Text != "[REDACTED]" || v["secret"].Text == nil || *v["secret"].Text == "pw" || *v["display_name"].Text != "A" {
		t.Fatalf("%+v", v)
	}
}
