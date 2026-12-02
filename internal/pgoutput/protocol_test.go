package pgoutput

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func put64(b *bytes.Buffer, v uint64)  { _ = binary.Write(b, binary.BigEndian, v) }
func put32(b *bytes.Buffer, v uint32)  { _ = binary.Write(b, binary.BigEndian, v) }
func putstr(b *bytes.Buffer, s string) { b.WriteString(s); b.WriteByte(0) }

func TestOptionsVersionsAndFeatureGates(t *testing.T) {
	cases := []struct {
		s   string
		ok  bool
		ver int
	}{
		{"proto_version '1', publication_names 'p'", true, 1},
		{"proto_version '2', publication_names 'p', streaming 'on'", true, 2},
		{"proto_version '3', publication_names 'p', streaming 'on', two_phase 'true'", true, 3},
		{"proto_version '4', publication_names 'p', streaming 'parallel', two_phase 'true'", true, 4},
		{"proto_version '1', publication_names 'p', streaming 'on'", false, 0},
		{"proto_version '2', publication_names 'p', two_phase 'true'", false, 0},
		{"proto_version '3', publication_names 'p', streaming 'parallel'", false, 0},
	}
	for _, tc := range cases {
		o, err := ParseOptions(tc.s)
		if (err == nil) != tc.ok {
			t.Fatalf("%q err=%v", tc.s, err)
		}
		if tc.ok && o.ProtocolVersion != tc.ver {
			t.Fatalf("%q ver=%d", tc.s, o.ProtocolVersion)
		}
	}
}

func TestProtocolV2StreamedTransactionStateAcrossFrames(t *testing.T) {
	d, err := NewDecoder(Options{ProtocolVersion: 2, PublicationNames: "p", Streaming: "on", Origin: "any"})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.WriteByte('S')
	put32(&b, 99)
	b.WriteByte(1)
	msgs, err := d.Parse(b.Bytes())
	if err != nil || len(msgs) != 1 || !d.InStream() {
		t.Fatalf("msgs=%v err=%v", msgs, err)
	}
	b.Reset()
	b.WriteByte('R')
	put32(&b, 99)
	put32(&b, 42)
	putstr(&b, "public")
	putstr(&b, "t")
	b.WriteByte('d')
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	b.WriteByte(1)
	putstr(&b, "id")
	put32(&b, 23)
	put32(&b, 0xffffffff)
	msgs, err = d.Parse(b.Bytes())
	if err != nil || msgs[0].XID != 99 || msgs[0].RelationID != 42 {
		t.Fatalf("msgs=%+v err=%v", msgs, err)
	}
	b.Reset()
	b.WriteByte('I')
	put32(&b, 99)
	put32(&b, 42)
	b.WriteByte('N')
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	b.WriteByte('t')
	put32(&b, 1)
	b.WriteByte('7')
	if _, err = d.Parse(b.Bytes()); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	b.WriteByte('E')
	if _, err = d.Parse(b.Bytes()); err != nil || d.InStream() {
		t.Fatalf("err=%v inStream=%v", err, d.InStream())
	}
	b.Reset()
	b.WriteByte('S')
	put32(&b, 99)
	b.WriteByte(0)
	b.WriteByte('c')
	put32(&b, 99)
	b.WriteByte(0)
	put64(&b, 500)
	put64(&b, 520)
	put64(&b, 1)
	msgs, err = d.Parse(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	safe, ok := SafeBoundary(msgs, 530)
	if !ok || safe != 520 {
		t.Fatalf("safe=%d ok=%v msgs=%+v", safe, ok, msgs)
	}
}

func TestProtocolV3TwoPhaseBoundaries(t *testing.T) {
	d, err := NewDecoder(Options{ProtocolVersion: 3, PublicationNames: "p", Streaming: "on", TwoPhase: true, Origin: "any"})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.WriteByte('b')
	put64(&b, 700)
	put64(&b, 720)
	put64(&b, 1)
	put32(&b, 44)
	putstr(&b, "g1")
	b.WriteByte('P')
	b.WriteByte(0)
	put64(&b, 700)
	put64(&b, 720)
	put64(&b, 1)
	put32(&b, 44)
	putstr(&b, "g1")
	msgs, err := d.Parse(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	safe, ok := SafeBoundary(msgs, 999)
	if !ok || safe != 720 {
		t.Fatalf("safe=%d ok=%v", safe, ok)
	}
	b.Reset()
	b.WriteByte('K')
	b.WriteByte(0)
	put64(&b, 800)
	put64(&b, 820)
	put64(&b, 2)
	put32(&b, 44)
	putstr(&b, "g1")
	msgs, err = d.Parse(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	safe, ok = SafeBoundary(msgs, 999)
	if !ok || safe != 820 || msgs[0].Boundary != BoundaryCommitPrepared {
		t.Fatalf("%+v safe=%d", msgs, safe)
	}
	b.Reset()
	b.WriteByte('r')
	b.WriteByte(0)
	put64(&b, 720)
	put64(&b, 900)
	put64(&b, 1)
	put64(&b, 2)
	put32(&b, 44)
	putstr(&b, "g1")
	msgs, err = d.Parse(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	safe, ok = SafeBoundary(msgs, 999)
	if !ok || safe != 900 {
		t.Fatalf("safe=%d err=%v", safe, err)
	}
}

func TestProtocolV4ParallelAbortHasExplicitSafeLSN(t *testing.T) {
	d, err := NewDecoder(Options{ProtocolVersion: 4, PublicationNames: "p", Streaming: "parallel", Origin: "any"})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.WriteByte('S')
	put32(&b, 9)
	b.WriteByte(1)
	b.WriteByte('A')
	put32(&b, 9)
	put32(&b, 9)
	put64(&b, 1234)
	put64(&b, 1)
	msgs, err := d.Parse(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	safe, ok := SafeBoundary(msgs, 9999)
	if !ok || safe != 1234 {
		t.Fatalf("safe=%d msgs=%+v", safe, msgs)
	}
}

func TestProtocolV2AbortUsesTransportEnd(t *testing.T) {
	d, _ := NewDecoder(Options{ProtocolVersion: 2, PublicationNames: "p", Streaming: "on", Origin: "any"})
	var b bytes.Buffer
	b.WriteByte('S')
	put32(&b, 9)
	b.WriteByte(1)
	b.WriteByte('A')
	put32(&b, 9)
	put32(&b, 9)
	msgs, err := d.Parse(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	safe, ok := SafeBoundary(msgs, 4321)
	if !ok || safe != 4321 {
		t.Fatalf("safe=%d ok=%v", safe, ok)
	}
}
