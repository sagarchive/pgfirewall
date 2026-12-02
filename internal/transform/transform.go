package transform

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"

	"pgfirewall/internal/cdc"
)

// Rule is deliberately declarative: transformations run only on the semantic
// committed CDC surface and can never mutate the raw pgoutput compatibility log.
type Rule struct {
	Match        string            `json:"match,omitempty"` // schema.table glob, default *
	Drop         bool              `json:"drop,omitempty"`
	RenameSchema string            `json:"rename_schema,omitempty"`
	RenameTable  string            `json:"rename_table,omitempty"`
	Include      []string          `json:"include_columns,omitempty"`
	Exclude      []string          `json:"exclude_columns,omitempty"`
	Rename       map[string]string `json:"rename_columns,omitempty"`
	Redact       []string          `json:"redact_columns,omitempty"`
	Hash         []string          `json:"hash_columns,omitempty"`
	HashSalt     string            `json:"hash_salt,omitempty"`
}

type Pipeline struct {
	Rules []Rule `json:"rules"`
}

func (p Pipeline) Apply(tx cdc.Transaction) (cdc.Transaction, error) {
	out := tx
	out.Changes = nil
	for _, ch := range tx.Changes {
		next, keep, err := p.applyChange(ch)
		if err != nil {
			return cdc.Transaction{}, err
		}
		if keep {
			out.Changes = append(out.Changes, next)
		}
	}
	return out, nil
}

func (p Pipeline) applyChange(ch cdc.Change) (cdc.Change, bool, error) {
	// relation/logical-message/truncate events without a single table are kept.
	key := ch.Schema + "." + ch.Table
	for _, r := range p.Rules {
		match := r.Match
		if match == "" {
			match = "*"
		}
		ok, err := path.Match(match, key)
		if err != nil {
			return cdc.Change{}, false, fmt.Errorf("invalid transform match %q: %w", match, err)
		}
		if !ok {
			continue
		}
		if r.Drop {
			return ch, false, nil
		}
		if r.RenameSchema != "" {
			ch.Schema = r.RenameSchema
		}
		if r.RenameTable != "" {
			ch.Table = r.RenameTable
		}
		if ch.Before != nil {
			row, err := transformRow(*ch.Before, r)
			if err != nil {
				return cdc.Change{}, false, err
			}
			ch.Before = &row
		}
		if ch.After != nil {
			row, err := transformRow(*ch.After, r)
			if err != nil {
				return cdc.Change{}, false, err
			}
			ch.After = &row
		}
	}
	return ch, true, nil
}

func transformRow(row cdc.Row, r Rule) (cdc.Row, error) {
	include := set(r.Include)
	exclude := set(r.Exclude)
	redact := set(r.Redact)
	hashes := set(r.Hash)
	vals := make(map[string]cdc.Datum, len(row.Values))
	for name, d := range row.Values {
		if len(include) > 0 && !include[name] {
			continue
		}
		if exclude[name] {
			continue
		}
		target := name
		if n := r.Rename[name]; n != "" {
			target = n
		}
		if redact[name] {
			x := "[REDACTED]"
			d = cdc.Datum{Kind: "text", Text: &x}
		} else if hashes[name] {
			var raw string
			switch d.Kind {
			case "text":
				if d.Text != nil {
					raw = *d.Text
				}
			case "binary":
				raw = d.BinaryBase64
			case "null":
				raw = "<null>"
			default:
				raw = d.Kind
			}
			sum := sha256.Sum256([]byte(r.HashSalt + "\x00" + raw))
			x := hex.EncodeToString(sum[:])
			d = cdc.Datum{Kind: "text", Text: &x}
		}
		if strings.TrimSpace(target) == "" {
			return cdc.Row{}, fmt.Errorf("empty renamed column for %q", name)
		}
		if _, exists := vals[target]; exists {
			return cdc.Row{}, fmt.Errorf("transform creates duplicate column %q", target)
		}
		vals[target] = d
	}
	return cdc.Row{Values: vals}, nil
}
func set(v []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range v {
		m[x] = true
	}
	return m
}
