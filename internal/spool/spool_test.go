package spool

import (
	"testing"

	"github.com/gopacket/gopacket/layers"
)

func TestRecoverUnsealedSegment(t *testing.T) {
	path := t.TempDir()
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("spool opened twice")
	}
	if _, err := d.Create("eth0", layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	if p, _ := d.Pending(); len(p) != 0 {
		t.Fatalf("unsealed segment is pending: %v", p)
	}
	d.Close() // simulate a crash: never sealed

	if d, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	p, _ := d.Pending()
	if len(p) != 1 {
		t.Fatalf("pending = %v", p)
	}
	m, err := ReadMeta(p[0])
	if err != nil || m.Interface != "eth0" || m.EndedAt != nil || m.KernelDrops != nil {
		t.Errorf("meta = %+v, %v", m, err)
	}
}
