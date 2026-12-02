package pgoutput

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func cstr(b *bytes.Buffer, s string) { b.WriteString(s); b.WriteByte(0) }
func tuple(b *bytes.Buffer, vals ...string) {
	_ = binary.Write(b, binary.BigEndian, uint16(len(vals)))
	for _, v := range vals {
		b.WriteByte('t')
		_ = binary.Write(b, binary.BigEndian, uint32(len(v)))
		b.WriteString(v)
	}
}

func TestParseV1CommonMessagesAndMultiplePerPayload(t *testing.T) {
	var b bytes.Buffer
	b.WriteByte('B')
	_ = binary.Write(&b, binary.BigEndian, uint64(500))
	_ = binary.Write(&b, binary.BigEndian, int64(1))
	_ = binary.Write(&b, binary.BigEndian, uint32(7))
	b.WriteByte('O')
	_ = binary.Write(&b, binary.BigEndian, uint64(490))
	cstr(&b, "upstream")
	msgs, err := ParseV1(b.Bytes())
	if err != nil || len(msgs) != 2 || msgs[0].Kind != 'B' || msgs[1].Kind != 'O' {
		t.Fatalf("msgs=%v err=%v", msgs, err)
	}

	b.Reset()
	b.WriteByte('R')
	_ = binary.Write(&b, binary.BigEndian, uint32(42))
	cstr(&b, "public")
	cstr(&b, "events")
	b.WriteByte('d')
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	b.WriteByte(1)
	cstr(&b, "id")
	_ = binary.Write(&b, binary.BigEndian, uint32(25))
	_ = binary.Write(&b, binary.BigEndian, int32(-1))
	if err := ValidateV1(b.Bytes()); err != nil {
		t.Fatal(err)
	}

	b.Reset()
	b.WriteByte('I')
	_ = binary.Write(&b, binary.BigEndian, uint32(42))
	b.WriteByte('N')
	tuple(&b, "abc")
	if err := ValidateV1(b.Bytes()); err != nil {
		t.Fatal(err)
	}

	b.Reset()
	b.WriteByte('C')
	b.WriteByte(0)
	_ = binary.Write(&b, binary.BigEndian, uint64(500))
	_ = binary.Write(&b, binary.BigEndian, uint64(520))
	_ = binary.Write(&b, binary.BigEndian, int64(2))
	if err := ValidateV1(b.Bytes()); err != nil {
		t.Fatal(err)
	}
}

func TestParseV1RejectsStreamingKindAndTruncation(t *testing.T) {
	if err := ValidateV1([]byte{'S', 0, 0, 0, 1, 1}); err == nil {
		t.Fatal("expected protocol-v2 stream message rejection")
	}
	if err := ValidateV1([]byte{'B', 1, 2}); err == nil {
		t.Fatal("expected truncation rejection")
	}
}
