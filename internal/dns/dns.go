// Package dns answers DNS queries with one fixed address, so that names under
// the telescope's domains lead visitors to this machine.
package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/publicsuffix"
)

const ttl = 300 // seconds

// Limits on TCP, which unlike UDP lets strangers hold on to resources.
const (
	tcpMaxConns = 64
	tcpMaxQuery = 4096
	tcpIdle     = 5 * time.Second  // to receive one query and send its reply
	tcpLifetime = 30 * time.Second // of a connection
)

// Server is an authoritative-only responder; it never forwards queries.
type Server struct {
	conn net.PacketConn
	tcp  net.Listener
	resp responder
}

type responder struct {
	addr    [4]byte
	domains []string // lower case, with trailing dot; empty means every name
}

// Listen binds UDP and TCP sockets on listen (for example ":53"). Queries for domains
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
	// Not listen itself, whose port may be 0.
	tcp, err := net.Listen("tcp4", conn.LocalAddr().String())
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("starting DNS responder: %w", err)
	}
	return &Server{conn: conn, tcp: tcp, resp: r}, nil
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

	tcpDone := make(chan struct{})
	go func() { s.serveTCP(ctx); close(tcpDone) }()
	defer func() { <-tcpDone }()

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

// serveTCP accepts connections until ctx is cancelled, then waits for them.
func (s *Server) serveTCP(ctx context.Context) {
	stop := context.AfterFunc(ctx, func() { s.tcp.Close() })
	defer stop()
	defer s.tcp.Close()

	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, tcpMaxConns)
	for {
		c, err := s.tcp.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			slog.Warn("accepting DNS connection", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
		default: // full; the client can retry
			c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			s.serveConn(c)
		}()
	}
}

// serveConn answers queries, each preceded by its length, until the client
// stops, misbehaves or has used up its time.
func (s *Server) serveConn(c net.Conn) {
	end := time.Now().Add(tcpLifetime)
	for {
		deadline := time.Now().Add(tcpIdle)
		if deadline.After(end) {
			deadline = end
		}
		if c.SetDeadline(deadline) != nil {
			return
		}
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint16(size[:])
		if n > tcpMaxQuery {
			return
		}
		query := make([]byte, n)
		if _, err := io.ReadFull(c, query); err != nil {
			return
		}
		reply := s.resp.answer(query)
		if reply == nil {
			return
		}
		out := binary.BigEndian.AppendUint16(nil, uint16(len(reply)))
		if _, err := c.Write(append(out, reply...)); err != nil {
			return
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
		z, err := r.zone(q.Name.String())
		if err != nil {
			return nil
		}
		apex := strings.EqualFold(q.Name.String(), z.name.String())
		soa := dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: z.name, Class: dnsmessage.ClassINET, TTL: ttl},
			Body: &dnsmessage.SOAResource{NS: z.ns[0], MBox: z.mbox, Serial: 1,
				Refresh: 3600, Retry: 600, Expire: 604800, MinTTL: ttl},
		}
		switch {
		case q.Type == dnsmessage.TypeA, q.Type == dnsmessage.TypeALL: // RFC 8482 allows any subset for ANY
			m.Answers = []dnsmessage.Resource{a}
		case q.Type == dnsmessage.TypeNS && apex:
			for _, ns := range z.ns {
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: rh, Body: &dnsmessage.NSResource{NS: ns}})
				glue := a
				glue.Header.Name = ns
				m.Additionals = append(m.Additionals, glue)
			}
		case q.Type == dnsmessage.TypeSOA && apex:
			m.Answers = []dnsmessage.Resource{soa}
		case q.Type == dnsmessage.TypeMX:
			// An MX record holds a host name, never an address. Naming the
			// queried domain itself works because its A record is our IP,
			// which is included to save the client a lookup.
			m.Answers = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.MXResource{Pref: 10, MX: q.Name}}}
			m.Additionals = []dnsmessage.Resource{a}
		default:
			// The name exists, but has no such record. The SOA tells
			// resolvers how long to remember that.
			m.Authorities = []dnsmessage.Resource{soa}
		}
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

type zone struct {
	name, mbox dnsmessage.Name
	ns         [2]dnsmessage.Name
}

// zone returns the zone that name belongs to: the longest configured domain
// containing it or, when answering for every name, the part one registers,
// such as example.co.uk. Its name servers are called ns1 and ns2; register
// those names at the registrar.
func (r *responder) zone(name string) (z zone, err error) {
	name = strings.ToLower(name)
	apex := ""
	for _, d := range r.domains {
		if (name == d || strings.HasSuffix(name, "."+d)) && len(d) > len(apex) {
			apex = d
		}
	}
	if apex == "" {
		apex = name // for the root and public suffixes
		if d, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(name, ".")); err == nil {
			apex = d + "."
		}
	}
	under := apex
	if apex == "." {
		under = ""
	}
	for _, n := range []struct {
		dst  *dnsmessage.Name
		name string
	}{{&z.name, apex}, {&z.ns[0], "ns1." + under}, {&z.ns[1], "ns2." + under}, {&z.mbox, "hostmaster." + under}} {
		if *n.dst, err = dnsmessage.NewName(n.name); err != nil {
			return zone{}, err
		}
	}
	return z, nil
}
