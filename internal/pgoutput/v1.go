package pgoutput

// ParseV1 is retained for callers/tests that need stateless protocol-v1
// validation. Protocol v2+ requires Decoder because streamed transaction state
// can span CopyData frames.
func ParseV1(b []byte) ([]Message, error) {
	d, err := NewDecoder(Options{ProtocolVersion: 1, PublicationNames: "compat", Streaming: "off", Origin: "any"})
	if err != nil {
		return nil, err
	}
	return d.Parse(b)
}

func ValidateV1(b []byte) error { _, err := ParseV1(b); return err }
