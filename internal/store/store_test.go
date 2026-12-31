package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/JorisRijs/teledomain/internal/spool"
)

func udpPacket(t *testing.T, payload string) []byte {
	t.Helper()
	b := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: make([]byte, 6), DstMAC: make([]byte, 6), EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, IHL: 5, TTL: 9, Protocol: layers.IPProtocolUDP, SrcIP: []byte{1, 2, 3, 4}, DstIP: []byte{5, 6, 7, 8}},
		&layers.UDP{SrcPort: 1, DstPort: 65535}, gopacket.Payload(payload))
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), b.Bytes()...)
}

var ts = time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)

// segment creates a spool with one sealed segment and returns its path.
func segment(t *testing.T, packets ...[]byte) string {
	t.Helper()
	dir, err := spool.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dir.Close() })
	w, err := dir.Create("eth0", layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range packets {
		if err := w.Write(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(p), Length: len(p)}, p); err != nil {
			t.Fatal(err)
		}
	}
	drops := uint64(3)
	if err := w.Seal(&drops); err != nil {
		t.Fatal(err)
	}
	pending, err := dir.Pending()
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %v, %v", pending, err)
	}
	return pending[0]
}

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "sub", "t.duckdb"), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func (s *Store) count(t *testing.T, table string) (n int) {
	t.Helper()
	if err := s.conn.QueryRowContext(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestLoadRoundTripAndIdempotence(t *testing.T) {
	ctx := context.Background()
	garbage := []byte{1, 2, 3}
	path := segment(t, udpPacket(t, "a\x00b"), garbage)
	meta, err := spool.ReadMeta(path)
	if err != nil {
		t.Fatal(err)
	}
	s := openTest(t)
	res, err := s.Load(ctx, path, "k", &meta)
	if err != nil || res.Packets != 2 || res.ReadError != nil {
		t.Fatalf("%+v, %v", res, err)
	}

	var src, payload string
	var port, ns int64
	if err := s.conn.QueryRowContext(ctx,
		`SELECT src_ip, dst_port, payload, epoch_ns(ts) FROM packet_payloads WHERE seq = 0`).Scan(&src, &port, &payload, &ns); err != nil {
		t.Fatal(err)
	}
	if src != "1.2.3.4" || port != 65535 || payload != "a\x00b" || ns != ts.UnixNano() {
		t.Errorf("got %q %d %q %d", src, port, payload, ns)
	}
	var raw []byte
	var decodeErr string
	if err := s.conn.QueryRowContext(ctx, `SELECT raw, decode_error FROM packets WHERE seq = 1`).Scan(&raw, &decodeErr); err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(garbage) || decodeErr == "" {
		t.Errorf("undecodable packet stored as %x, error %q", raw, decodeErr)
	}
	var drops int
	if err := s.conn.QueryRowContext(ctx, `SELECT kernel_drops FROM segments WHERE ended_at IS NOT NULL`).Scan(&drops); err != nil || drops != 3 {
		t.Errorf("drops = %d, %v", drops, err)
	}

	if res, err = s.Load(ctx, path, "k", &meta); err != nil || !res.AlreadyLoaded {
		t.Errorf("second load: %+v, %v", res, err)
	}
	if n := s.count(t, "packets"); n != 2 {
		t.Errorf("%d packets after loading twice", n)
	}
}

func TestTruncatedFileLoadsReadablePart(t *testing.T) {
	path := segment(t, udpPacket(t, "one"), udpPacket(t, "two"))
	info, _ := os.Stat(path)
	if err := os.Truncate(path, info.Size()-2); err != nil {
		t.Fatal(err)
	}
	s := openTest(t)
	res, err := s.Load(context.Background(), path, "k", nil)
	if err != nil || res.Packets != 1 || res.ReadError == nil {
		t.Fatalf("%+v, %v", res, err)
	}
}

// The appender must take part in the transaction, or a crash between loading
// and recording a segment would duplicate its packets.
func TestFailedLoadLeavesNothingBehind(t *testing.T) {
	path := segment(t, udpPacket(t, "one"))
	s := openTest(t)
	if _, err := s.conn.ExecContext(context.Background(), `ALTER TABLE segments ADD COLUMN extra INT`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(context.Background(), path, "k", nil); err == nil {
		t.Fatal("expected the segments insert to fail")
	}
	if n := s.count(t, "packets"); n != 0 {
		t.Errorf("%d packets left by a failed load", n)
	}
}
