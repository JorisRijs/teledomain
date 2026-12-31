// Package dns answers DNS queries with one fixed address, so that names under
// the telescope's domains lead visitors to this machine.
package dns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

const ttl = 300 // seconds

// Server is an authoritative-only responder; it never forwards queries.
type Server struct {
	conn net.PacketConn
	resp responder
}

type responder struct {
	addr    [4]byte
	domains []string // lower case, with trailing dot; empty means every name
}

// Listen binds a UDP socket on listen (for example ":53"). Queries for domains
// and everything below them are answered with ip, or all queries if domains is
// empty.
func Listen(listen string, ip netip.Addr, domains []string) (*Server, error) {
	r, err := newResponder(ip, domains)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenPacket("udp4", listen)
	if err != nil {
		return nil, fmt.Errorf("starting DNS responder: %w", err)
	}
	return &Server{conn: conn, resp: r}, nil
}

func newResponder(ip netip.Addr, domains []string) (responder, error) {
	if !ip.Is4() {
		return responder{}, fmt.Errorf("DNS answer address %s is not IPv4, which A records require", ip)
	}
	r := responder{addr: ip.As4()}
	for _, d := range domains {
		if d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), "."); d != "" {
			r.domains = append(r.domains, d+".")
		}
	}
	return r, nil
}

// Serve answers queries until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) {
	stop := context.AfterFunc(ctx, func() { s.conn.Close() })
	defer stop()
	defer s.conn.Close()

	// Reply from the address that was queried: a telescope often has several,
	// and clients ignore answers from a different one.
	pc := ipv4.NewPacketConn(s.conn)
	if err := pc.SetControlMessage(ipv4.FlagDst, true); err != nil {
		slog.Warn("DNS replies may use the wrong source address", "err", err)
	}
	slog.Info("answering DNS queries", "listen", s.conn.LocalAddr(), "ip", netip.AddrFrom4(s.resp.addr), "domains", s.resp.domains)

	buf := make([]byte, 65535)
	for {
		n, cm, from, err := pc.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			slog.Warn("reading DNS query", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		reply := s.resp.answer(buf[:n])
		if reply == nil {
			continue
		}
		var out *ipv4.ControlMessage
		if cm != nil && cm.Dst != nil {
			out = &ipv4.ControlMessage{Src: cm.Dst}
		}
		if _, err := pc.WriteTo(reply, out, from); err != nil {
			slog.Debug("sending DNS reply", "to", from, "err", err)
		}
	}
}

// answer returns the reply to a query, or nil if it should be ignored.
func (r *responder) answer(query []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response { // answering responses could cause loops
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}

	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired},
		Questions: []dnsmessage.Question{q},
	}
	rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: ttl}
	a := dnsmessage.Resource{Header: rh, Body: &dnsmessage.AResource{A: r.addr}}
	switch {
	case h.OpCode != 0:
		m.RCode = dnsmessage.RCodeNotImplemented
	case q.Class != dnsmessage.ClassINET || !r.covers(q.Name.String()):
		m.RCode = dnsmessage.RCodeRefused
	default:
		m.Authoritative = true
		switch q.Type {
		case dnsmessage.TypeA:
			m.Answers = []dnsmessage.Resource{a}
		case dnsmessage.TypeMX:
			// An MX record holds a host name, never an address. Naming the
			// queried domain itself works because its A record is our IP,
			// which is included to save the client a lookup.
			m.Answers = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.MXResource{Pref: 10, MX: q.Name}}}
			m.Additionals = []dnsmessage.Resource{a}
		}
		// Other types: the name exists, but has no such record.
	}
	reply, err := m.Pack()
	if err != nil {
		return nil
	}
	return reply
}

func (r *responder) covers(name string) bool {
	if len(r.domains) == 0 {
		return true
	}
	name = strings.ToLower(name)
	for _, d := range r.domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}
