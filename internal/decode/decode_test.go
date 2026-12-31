package decode

import (
	"bytes"
	"net"
	"net/netip"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

var (
	macA = net.HardwareAddr{2, 0, 0, 0, 0, 1}
	macB = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	src4 = net.IP{198, 51, 100, 7}
	dst4 = net.IP{192, 0, 2, 1}
	src6 = net.ParseIP("2001:db8::7")
	dst6 = net.ParseIP("2001:db8::1")
)

func build(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	b := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true}, ls...); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), b.Bytes()...)
}

func eth(t layers.EthernetType) *layers.Ethernet {
	return &layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: t}
}

func ip4(p layers.IPProtocol) *layers.IPv4 {
	return &layers.IPv4{Version: 4, IHL: 5, TTL: 60, Id: 54321, Protocol: p, SrcIP: src4, DstIP: dst4}
}

func checkPayload(t *testing.T, data []byte, r Record, want string) {
	t.Helper()
	if string(r.Payload) != want {
		t.Errorf("payload = %q, want %q", r.Payload, want)
	}
	if got := data[r.PayloadOffset : r.PayloadOffset+len(r.Payload)]; !bytes.Equal(got, r.Payload) {
		t.Errorf("payload offset %d points at %q", r.PayloadOffset, got)
	}
}

func eq[T comparable](t *testing.T, name string, got *T, want T) {
	t.Helper()
	if got == nil {
		t.Errorf("%s is nil, want %v", name, want)
	} else if *got != want {
		t.Errorf("%s = %v, want %v", name, *got, want)
	}
}

func TestTCPWithVLANAndPadding(t *testing.T) {
	data := build(t, eth(layers.EthernetTypeDot1Q),
		&layers.Dot1Q{VLANIdentifier: 42, Type: layers.EthernetTypeIPv4}, ip4(layers.IPProtocolTCP),
		&layers.TCP{SrcPort: 1234, DstPort: 23, SYN: true, Seq: 0xdeadbeef, Window: 1024,
			Options: []layers.TCPOption{{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{5, 180}}}},
		gopacket.Payload("hi"))
	data = append(data, 0, 0, 0, 0) // Ethernet padding is not payload

	var d Decoder
	r := d.Decode(layers.LinkTypeEthernet, data)
	if r.Err != "" {
		t.Fatal(r.Err)
	}
	eq(t, "vlan", r.VLAN, 42)
	eq(t, "ethtype", r.EthType, 0x0800)
	eq(t, "ip id", r.IPID, 54321)
	eq(t, "dst port", r.DstPort, 23)
	eq(t, "flags", r.TCPFlags, 2)
	eq(t, "seq", r.TCPSeq, 0xdeadbeef)
	if !bytes.Equal(r.TCPOptions, []byte{2, 4, 5, 180}) {
		t.Errorf("options = %x", r.TCPOptions)
	}
	if r.SrcIP.String() != "198.51.100.7" || r.EthSrc != "02:00:00:00:00:01" {
		t.Errorf("addresses = %v, %v", r.SrcIP, r.EthSrc)
	}
	checkPayload(t, data, r, "hi")

	if got := SourceIP(layers.LinkTypeEthernet, data); got != r.SrcIP {
		t.Errorf("SourceIP = %v", got)
	}
}

func TestInvalidTCPHeaderLengthKeepsPorts(t *testing.T) {
	data := build(t, eth(layers.EthernetTypeIPv4), ip4(layers.IPProtocolTCP), &layers.TCP{SrcPort: 1, DstPort: 80, SYN: true})
	data[14+20+12] = 15 << 4 // claims a 60-byte header
	var d Decoder
	r := d.Decode(layers.LinkTypeEthernet, data)
	if r.Err == "" {
		t.Error("expected a decode error")
	}
	eq(t, "dst port", r.DstPort, 80)
	eq(t, "ip proto", r.IPProto, 6)
	if r.TCPOptions != nil {
		t.Errorf("options = %x", r.TCPOptions)
	}
}

func TestIPv4Fragments(t *testing.T) {
	var d Decoder
	first := ip4(layers.IPProtocolUDP)
	first.Flags = layers.IPv4MoreFragments
	r := d.Decode(layers.LinkTypeEthernet, build(t, eth(layers.EthernetTypeIPv4), first,
		&layers.UDP{SrcPort: 53, DstPort: 9999}, gopacket.Payload("x")))
	eq(t, "dst port", r.DstPort, 9999)
	eq(t, "more frags", r.MoreFrags, true)

	later := ip4(layers.IPProtocolUDP)
	later.FragOffset = 10
	data := build(t, eth(layers.EthernetTypeIPv4), later, gopacket.Payload("not a udp header"))
	r = d.Decode(layers.LinkTypeEthernet, data)
	if r.DstPort != nil {
		t.Error("ports decoded from a non-first fragment")
	}
	eq(t, "offset", r.FragOffset, 80)
	checkPayload(t, data, r, "not a udp header")
}

func TestIPv6ExtensionHeaders(t *testing.T) {
	udp := build(t, &layers.UDP{SrcPort: 1, DstPort: 5353}, gopacket.Payload("q"))
	ext := append([]byte{17, 0, 1, 4, 0, 0, 0, 0}, udp...) // destination options -> UDP
	hbh := append([]byte{60, 0, 1, 4, 0, 0, 0, 0}, ext...) // hop-by-hop -> destination options
	data := build(t, eth(layers.EthernetTypeIPv6),
		&layers.IPv6{Version: 6, HopLimit: 50, NextHeader: layers.IPProtocolIPv6Destination, SrcIP: src6, DstIP: dst6},
		gopacket.Payload(ext))
	var d Decoder
	r := d.Decode(layers.LinkTypeEthernet, data)
	eq(t, "proto", r.IPProto, 17)
	eq(t, "dst port", r.DstPort, 5353)
	checkPayload(t, data, r, "q")

	data = append(append([]byte(nil), data[:54]...), hbh...)
	data[14+6] = 0
	data[14+5] = byte(len(hbh))
	r = d.Decode(layers.LinkTypeEthernet, data)
	eq(t, "proto after hop-by-hop", r.IPProto, 17)
	eq(t, "dst port after hop-by-hop", r.DstPort, 5353)
	checkPayload(t, data, r, "q")
}

func TestTunnelKeepsOuterHeader(t *testing.T) {
	inner := ip4(layers.IPProtocolTCP)
	inner.SrcIP = net.IP{10, 0, 0, 1}
	r := new(Decoder).Decode(layers.LinkTypeEthernet, build(t, eth(layers.EthernetTypeIPv4), ip4(layers.IPProtocolIPv4),
		inner, &layers.TCP{DstPort: 80}))
	eq(t, "proto", r.IPProto, 4)
	if r.SrcIP != netip.AddrFrom4([4]byte(src4)) || r.DstPort != nil {
		t.Errorf("inner packet leaked into outer fields: %v %v", r.SrcIP, r.DstPort)
	}
}

func TestICMPAndRawLink(t *testing.T) {
	data := build(t, ip4(layers.IPProtocolICMPv4),
		&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(8, 0), Id: 1, Seq: 2}, gopacket.Payload("ping"))
	r := new(Decoder).Decode(layers.LinkTypeRaw, data)
	eq(t, "type", r.ICMPType, 8)
	checkPayload(t, data, r, "ping")
	if got := SourceIP(layers.LinkTypeRaw, data); got != r.SrcIP {
		t.Errorf("SourceIP = %v", got)
	}
}

// Arbitrary input must neither panic nor yield an inconsistent payload range.
func FuzzDecode(f *testing.F) {
	f.Add([]byte{}, true)
	f.Add(bytes.Repeat([]byte{0x45}, 64), false)
	f.Add(append(append(append([]byte{}, macA...), macB...), 0x86, 0xdd, 0x60, 0, 0, 0, 0, 0, 0, 0), true)
	f.Fuzz(func(t *testing.T, data []byte, ethernet bool) {
		link := layers.LinkTypeRaw
		if ethernet {
			link = layers.LinkTypeEthernet
		}
		r := new(Decoder).Decode(link, data)
		if r.PayloadOffset < 0 || r.PayloadOffset+len(r.Payload) > len(data) {
			t.Fatalf("payload [%d:+%d] outside packet of %d bytes", r.PayloadOffset, len(r.Payload), len(data))
		}
		if !bytes.Equal(data[r.PayloadOffset:r.PayloadOffset+len(r.Payload)], r.Payload) {
			t.Fatal("payload offset does not match payload")
		}
		SourceIP(link, data)
	})
}
