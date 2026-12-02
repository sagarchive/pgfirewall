package pgproto

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// pgoutputOptions is the V1 compatibility contract. The firewall does not
// reinterpret row changes; therefore the hidden upstream slot must run with
// semantics compatible with the downstream START_REPLICATION request.
type pgoutputOptions struct {
	values map[string]string
}

var allowedPGOutputOptions = map[string]bool{
	"proto_version":     true,
	"publication_names": true,
	"binary":            true,
	"messages":          true,
	"streaming":         true,
	"two_phase":         true,
	"origin":            true,
}

// splitOptionName splits one pgoutput option into its name and the remaining
// text. PostgreSQL accepts the name as a bare identifier (folded to lower case)
// or as a double-quoted identifier (case preserved, "") for an embedded quote),
// and Debezium sends the quoted form - ("proto_version" '1') - so both must
// parse here.
func splitOptionName(part string) (string, string, error) {
	if !strings.HasPrefix(part, `"`) {
		i := 0
		for i < len(part) && isIdentifierByte(part[i]) {
			i++
		}
		if i == 0 {
			return "", "", fmt.Errorf("invalid pgoutput option %q", part)
		}
		return strings.ToLower(part[:i]), strings.TrimSpace(part[i:]), nil
	}
	var name strings.Builder
	i := 1
	closed := false
	for i < len(part) {
		if part[i] != '"' {
			name.WriteByte(part[i])
			i++
			continue
		}
		if i+1 < len(part) && part[i+1] == '"' {
			name.WriteByte('"')
			i += 2
			continue
		}
		i++
		closed = true
		break
	}
	if !closed {
		return "", "", fmt.Errorf("unterminated quoted pgoutput option %q", part)
	}
	return name.String(), strings.TrimSpace(part[i:]), nil
}

func isIdentifierByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func parsePGOutputOptions(q string) (pgoutputOptions, error) {
	open := strings.Index(q, "(")
	close := strings.LastIndex(q, ")")
	if open < 0 || close <= open {
		return pgoutputOptions{}, fmt.Errorf("pgoutput options are required")
	}
	body := q[open+1 : close]
	parts, err := splitOptionList(body)
	if err != nil {
		return pgoutputOptions{}, err
	}
	vals := map[string]string{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, rest, err := splitOptionName(part)
		if err != nil {
			return pgoutputOptions{}, err
		}
		if !allowedPGOutputOptions[key] {
			return pgoutputOptions{}, fmt.Errorf("unsupported pgoutput option %q", key)
		}
		if _, exists := vals[key]; exists {
			return pgoutputOptions{}, fmt.Errorf("duplicate pgoutput option %q", key)
		}
		if len(rest) < 2 || rest[0] != '\'' || rest[len(rest)-1] != '\'' {
			return pgoutputOptions{}, fmt.Errorf("pgoutput option %q must use a quoted value", key)
		}
		value, err := unquoteSQLString(rest)
		if err != nil {
			return pgoutputOptions{}, fmt.Errorf("pgoutput option %q: %w", key, err)
		}
		vals[key] = value
	}
	proto, err := strconv.Atoi(vals["proto_version"])
	if err != nil || proto < 1 || proto > 4 {
		return pgoutputOptions{}, fmt.Errorf("unsupported proto_version %q; supported values are 1-4", vals["proto_version"])
	}
	if strings.TrimSpace(vals["publication_names"]) == "" {
		return pgoutputOptions{}, fmt.Errorf("publication_names is required")
	}
	streaming := "off"
	if v, ok := vals["streaming"]; ok {
		streaming = strings.ToLower(strings.TrimSpace(v))
		switch streaming {
		case "off", "on", "parallel":
		default:
			return pgoutputOptions{}, fmt.Errorf("invalid streaming value %q", v)
		}
	}
	if streaming != "off" && proto < 2 {
		return pgoutputOptions{}, fmt.Errorf("streaming requires proto_version >= 2")
	}
	if streaming == "parallel" && proto < 4 {
		return pgoutputOptions{}, fmt.Errorf("streaming=parallel requires proto_version >= 4")
	}
	twoPhase := false
	if v, ok := vals["two_phase"]; ok {
		if !isBool(v) {
			return pgoutputOptions{}, fmt.Errorf("invalid two_phase value %q", v)
		}
		twoPhase = !isOff(v)
	}
	if twoPhase && proto < 3 {
		return pgoutputOptions{}, fmt.Errorf("two_phase requires proto_version >= 3")
	}
	if v, ok := vals["binary"]; ok && !isBool(v) {
		return pgoutputOptions{}, fmt.Errorf("invalid binary value %q", v)
	}
	if v, ok := vals["messages"]; ok && !isBool(v) {
		return pgoutputOptions{}, fmt.Errorf("invalid messages value %q", v)
	}
	if v, ok := vals["origin"]; ok {
		lv := strings.ToLower(strings.TrimSpace(v))
		if lv != "any" && lv != "none" {
			return pgoutputOptions{}, fmt.Errorf("invalid origin value %q", v)
		}
	}
	return pgoutputOptions{values: vals}, nil
}

func splitOptionList(s string) ([]string, error) {
	var out []string
	start := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if inQuote && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inQuote = !inQuote
		case ',':
			if !inQuote {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if inQuote {
		return nil, fmt.Errorf("unterminated quoted pgoutput option")
	}
	out = append(out, s[start:])
	return out, nil
}

func unquoteSQLString(s string) (string, error) {
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return "", fmt.Errorf("expected SQL string literal")
	}
	inner := s[1 : len(s)-1]
	return strings.ReplaceAll(inner, "''", "'"), nil
}

func isBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "false", "on", "off", "yes", "no", "1", "0", "t", "f":
		return true
	default:
		return false
	}
}
func isOff(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "false", "off", "no", "0", "f":
		return true
	default:
		return false
	}
}

// normalized returns deterministic SQL option syntax. It intentionally keeps
// every accepted downstream semantic option instead of silently substituting
// firewall defaults.
func (o pgoutputOptions) normalized() string {
	// Put mandatory options first for readability, then deterministic extras.
	keys := []string{"proto_version", "publication_names"}
	var extras []string
	for k := range o.values {
		if k != "proto_version" && k != "publication_names" {
			extras = append(extras, k)
		}
	}
	sort.Strings(extras)
	keys = append(keys, extras...)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v, ok := o.values[k]
		if !ok {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s '%s'", k, strings.ReplaceAll(v, "'", "''")))
	}
	return strings.Join(parts, ", ")
}

func (o pgoutputOptions) publicationNames() string { return o.values["publication_names"] }
