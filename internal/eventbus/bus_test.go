package eventbus

import (
	"os"
	"pgfirewall/internal/cdc"
	"testing"
)

func TestDurableGroupsAndIdempotency(t *testing.T) {
	d := t.TempDir()
	b, e := Open(d)
	if e != nil {
		t.Fatal(e)
	}
	ev, e := b.Append("s", "10/1", cdc.Transaction{XID: 1, State: "committed", EndLSN: 10})
	if e != nil {
		t.Fatal(e)
	}
	again, e := b.Append("s", "10/1", cdc.Transaction{XID: 1})
	if e != nil || again.Seq != ev.Seq {
		t.Fatalf("%+v %v", again, e)
	}
	if e = b.Ack("g", 1); e != nil {
		t.Fatal(e)
	}
	_ = b.Close()
	b, e = Open(d)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if b.Head() != 1 || b.ConsumerOffsets()["g"] != 1 {
		t.Fatalf("head=%d offsets=%v", b.Head(), b.ConsumerOffsets())
	}
}
func TestTornTailTruncated(t *testing.T) {
	d := t.TempDir()
	b, _ := Open(d)
	_, _ = b.Append("s", "1", cdc.Transaction{State: "committed"})
	_ = b.Close()
	f, _ := os.OpenFile(d+"/events.log", os.O_APPEND|os.O_WRONLY, 0600)
	_, _ = f.Write([]byte("junk"))
	_ = f.Close()
	b, e := Open(d)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if b.Head() != 1 {
		t.Fatal(b.Head())
	}
}
