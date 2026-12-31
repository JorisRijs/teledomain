// Package decode extracts link, network and transport header fields from raw
// packets. It deliberately stops at the transport layer: application protocols
// are left to processors that work on the stored bytes.
package decode

import (
	"fmt"
	"net/netip"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// Record holds the header fields of one packet. Nil pointers and invalid
// addresses mean "not present in this packet".
type Record struct {
	EthSrc, EthDst string
	EthType        *uint16
	VLAN           *uint16 // outermost tag

	SrcIP, DstIP netip.Addr
	IPVersion    *uint8
	IPProto      *uint8 // for IPv6: the protocol after any extension headers
	TTL          *uint8
	TOS          *uint8
	IPID         *uint32
	IPLen        *uint32 // total length as claimed by the header
	FragOffset   *uint32 // in bytes
	MoreFrags    *bool

	SrcPort, DstPort   *uint16
	TCPFlags           *uint16
	TCPSeq, TCPAck     *uint32
	TCPWindow          *uint16
	TCPOptions         []byte // aliases the packet
	ICMPType, ICMPCode *uint8

	// Payload is what follows the innermost decoded header, located at
	// PayloadOffset in the packet. It aliases the packet.
	Payload       []byte
	PayloadOffset int

	// Err is set when a header was malformed. Fields of the headers before it
	// are still filled in.
	Err string
}

// Decoder is reusable but not safe for concurrent use.
type Decoder struct {
	eth   layers.Ethernet
	vlan  layers.Dot1Q
	arp   layers.ARP
	ip4   layers.IPv4
	ip6   layers.IPv6
	frag6 layers.IPv6Fragment
	ext6  layers.IPv6ExtensionSkipper
	tcp   layers.TCP
	udp   layers.UDP
	icmp4 layers.ICMPv4
	icmp6 layers.ICMPv6
}

// Decode parses data, which starts with a header of the given link type.
func (d *Decoder) Decode(link layers.LinkType, data []byte) (r Record) {
	rest := data
	defer func() {
		// The input is hostile by definition; never let it stop the loader.
		if p := recover(); p != nil {
			r.Err = fmt.Sprintf("decoder panic: %v", p)
		}
		r.Payload = rest
		// Every payload is a tail (possibly trimmed at the end) of data.
		r.PayloadOffset = cap(data) - cap(rest)
	}()

	next := firstLayer(link, data)
	for len(rest) > 0 {
		layer := d.layerFor(next, r.IPVersion != nil)
		if layer == nil {
			return r
		}
		in := rest
		if err := layer.DecodeFromBytes(in, gopacket.NilDecodeFeedback); err != nil {
			r.Err = fmt.Sprintf("%v: %v", next, err)
			if next == layers.LayerTypeTCP && len(in) >= 20 {
				d.fillTCP(&r, in) // only the header length was invalid
			}
			return r
		}
		next = d.fill(&r, next, layer, in)
		if p := layer.LayerPayload(); len(p) > 0 {
			rest = p
		} else {
			rest = in[len(in):]
		}
	}
	return r
}

func firstLayer(link layers.LinkType, data []byte) gopacket.LayerType {
	switch link {
	case layers.LinkTypeEthernet:
		return layers.LayerTypeEthernet
	case layers.LinkTypeRaw, layers.LinkTypeIPv4, layers.LinkTypeIPv6, 12: // 12: DLT_RAW
		if len(data) > 0 && data[0]>>4 == 6 {
			return layers.LayerTypeIPv6
		}
		return layers.LayerTypeIPv4
	}
	return gopacket.LayerTypeZero
}

// layerFor returns the decoder for t, or nil where decoding should stop.
func (d *Decoder) layerFor(t gopacket.LayerType, haveIP bool) gopacket.DecodingLayer {
	switch t {
	case layers.LayerTypeEthernet:
		return &d.eth
	case layers.LayerTypeDot1Q:
		return &d.vlan
	case layers.LayerTypeARP:
		return &d.arp
	case layers.LayerTypeIPv4, layers.LayerTypeIPv6:
		if haveIP {
			return nil // IP-in-IP: keep the outer header, leave the inner as payload
		}
		if t == layers.LayerTypeIPv4 {
			return &d.ip4
		}
		return &d.ip6
	case layers.LayerTypeIPv6Fragment:
		return &d.frag6
	case layers.LayerTypeTCP:
		return &d.tcp
	case layers.LayerTypeUDP:
		return &d.udp
	case layers.LayerTypeICMPv4:
		return &d.icmp4
	case layers.LayerTypeICMPv6:
		return &d.icmp6
	}
	if layers.LayerClassIPv6Extension.Contains(t) {
		return &d.ext6
	}
	return nil
}

// fill copies the decoded layer into r and returns the next layer type.
func (d *Decoder) fill(r *Record, t gopacket.LayerType, layer gopacket.DecodingLayer, in []byte) gopacket.LayerType {
	switch t {
	case layers.LayerTypeEthernet:
		r.EthSrc, r.EthDst = d.eth.SrcMAC.String(), d.eth.DstMAC.String()
		r.EthType = ptr(uint16(d.eth.EthernetType))
	case layers.LayerTypeDot1Q:
		if r.VLAN == nil {
			r.VLAN = ptr(d.vlan.VLANIdentifier)
		}
		r.EthType = ptr(uint16(d.vlan.Type))
	case layers.LayerTypeARP:
		if len(d.arp.SourceProtAddress) == 4 && len(d.arp.DstProtAddress) == 4 {
			r.SrcIP, _ = netip.AddrFromSlice(d.arp.SourceProtAddress)
			r.DstIP, _ = netip.AddrFromSlice(d.arp.DstProtAddress)
		}
	case layers.LayerTypeIPv4:
		ip := &d.ip4
		r.IPVersion = ptr(uint8(4))
		r.SrcIP, _ = netip.AddrFromSlice(ip.SrcIP)
		r.DstIP, _ = netip.AddrFromSlice(ip.DstIP)
		r.IPProto, r.TTL, r.TOS = ptr(uint8(ip.Protocol)), ptr(ip.TTL), ptr(ip.TOS)
		r.IPID, r.IPLen = ptr(uint32(ip.Id)), ptr(uint32(in[2])<<8|uint32(in[3]))
		r.FragOffset = ptr(uint32(ip.FragOffset) * 8)
		r.MoreFrags = ptr(ip.Flags&layers.IPv4MoreFragments != 0)
		if ip.FragOffset == 0 {
			// Unlike gopacket's NextLayerType, decode the transport header of a
			// first fragment: it has the ports.
			if next := ip.Protocol.LayerType(); !layers.LayerClassIPv6Extension.Contains(next) {
				return next
			}
			return gopacket.LayerTypeZero
		}
	case layers.LayerTypeIPv6:
		ip := &d.ip6
		r.IPVersion = ptr(uint8(6))
		r.SrcIP, _ = netip.AddrFromSlice(ip.SrcIP)
		r.DstIP, _ = netip.AddrFromSlice(ip.DstIP)
		r.TTL, r.TOS = ptr(ip.HopLimit), ptr(ip.TrafficClass)
		r.IPLen = ptr(uint32(ip.Length) + 40)
		r.IPProto = ptr(uint8(ip.NextHeader))
		if ip.HopByHop != nil {
			r.IPProto = ptr(uint8(ip.HopByHop.NextHeader))
		}
	case layers.LayerTypeIPv6Fragment:
		f := &d.frag6
		r.IPProto, r.IPID = ptr(uint8(f.NextHeader)), ptr(f.Identification)
		r.FragOffset, r.MoreFrags = ptr(uint32(f.FragmentOffset)*8), ptr(f.MoreFragments)
		if f.FragmentOffset == 0 {
			return f.NextHeader.LayerType()
		}
		return gopacket.LayerTypeFragment
	case layers.LayerTypeTCP:
		d.fillTCP(r, in)
		return gopacket.LayerTypeZero
	case layers.LayerTypeUDP:
		r.SrcPort, r.DstPort = ptr(uint16(d.udp.SrcPort)), ptr(uint16(d.udp.DstPort))
		return gopacket.LayerTypeZero
	case layers.LayerTypeICMPv4:
		r.ICMPType, r.ICMPCode = ptr(d.icmp4.TypeCode.Type()), ptr(d.icmp4.TypeCode.Code())
		return gopacket.LayerTypeZero
	case layers.LayerTypeICMPv6:
		r.ICMPType, r.ICMPCode = ptr(d.icmp6.TypeCode.Type()), ptr(d.icmp6.TypeCode.Code())
		return gopacket.LayerTypeZero
	default:
		if layer == &d.ext6 {
			r.IPProto = ptr(uint8(d.ext6.NextHeader))
		}
	}
	return layer.NextLayerType()
}

// fillTCP reads the fixed header straight from the wire format, so it also
// works for segments whose header length gopacket rejects. len(in) must be >= 20.
func (d *Decoder) fillTCP(r *Record, in []byte) {
	be16 := func(i int) uint16 { return uint16(in[i])<<8 | uint16(in[i+1]) }
	be32 := func(i int) uint32 { return uint32(be16(i))<<16 | uint32(be16(i+2)) }
	r.SrcPort, r.DstPort = ptr(be16(0)), ptr(be16(2))
	r.TCPSeq, r.TCPAck = ptr(be32(4)), ptr(be32(8))
	r.TCPFlags = ptr(be16(12) & 0x1ff)
	r.TCPWindow = ptr(be16(14))
	if end := int(in[12]>>4) * 4; end > 20 && end <= len(in) {
		r.TCPOptions = in[20:end]
	}
}

func ptr[T any](v T) *T { return &v }

// SourceIP returns the IP source address without a full decode; it is cheap
// enough for the capture path. The result is invalid for non-IP packets.
func SourceIP(link layers.LinkType, data []byte) netip.Addr {
	if link == layers.LinkTypeEthernet {
		off := 12
		for {
			if len(data) < off+2 {
				return netip.Addr{}
			}
			switch uint16(data[off])<<8 | uint16(data[off+1]) {
			case 0x8100, 0x88a8:
				off += 4
				continue
			case 0x0800, 0x86dd:
			default:
				return netip.Addr{}
			}
			break
		}
		data = data[off+2:]
	}
	switch {
	case len(data) >= 20 && data[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(data[12:16]))
	case len(data) >= 40 && data[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(data[8:24]))
	}
	return netip.Addr{}
}
