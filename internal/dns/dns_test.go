package dns

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var ip = netip.MustParseAddr("192.0.2.10")

func ask(t *testing.T, r responder, name string, typ dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 77, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
	}
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(r.answer(b)); err != nil {
		t.Fatal(err)
	}
	if m.ID != 77 || !m.Response || m.Questions[0].Name.String() != name {
		t.Errorf("bad reply header or question: %+v", m)
	}
	return m
}

func TestAnswers(t *testing.T) {
	r, err := newResponder(ip, []string{"Example.org", " example.net. "})
	if err != nil {
		t.Fatal(err)
	}
	isOurs := func(rs []dnsmessage.Resource) bool {
		if len(rs) != 1 {
			return false
		}
		a, ok := rs[0].Body.(*dnsmessage.AResource)
		return ok && a.A == ip.As4()
	}
	for _, name := range []string{"example.org.", "a.b.example.org.", "wWw.eXample.NET."} {
		if m := ask(t, r, name, dnsmessage.TypeA); !isOurs(m.Answers) || !m.Authoritative {
			t.Errorf("A %s: %+v", name, m)
		}
		m := ask(t, r, name, dnsmessage.TypeMX)
		if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.MXResource).MX.String() != name || !isOurs(m.Additionals) {
			t.Errorf("MX %s: %+v", name, m)
		}
	}
	if m := ask(t, r, "example.org.", dnsmessage.TypeAAAA); m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
		t.Errorf("AAAA: %+v", m)
	}
	for _, name := range []string{"notexample.org.", "org."} {
		if m := ask(t, r, name, dnsmessage.TypeA); m.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
			t.Errorf("%s: %+v", name, m)
		}
	}
	all, _ := newResponder(ip, nil)
	if m := ask(t, all, "anything.test.", dnsmessage.TypeA); !isOurs(m.Answers) {
		t.Errorf("without domains: %+v", m)
	}
}

func TestIgnoresResponsesAndGarbage(t *testing.T) {
	r, _ := newResponder(ip, nil)
	resp := dnsmessage.Message{Header: dnsmessage.Header{Response: true}}
	b, _ := resp.Pack()
	for _, in := range [][]byte{nil, {1, 2, 3}, make([]byte, 12), b} {
		if out := r.answer(in); out != nil {
			t.Errorf("replied to %x", in)
		}
	}
}

func TestZoneRecords(t *testing.T) {
	all, _ := newResponder(ip, nil)
	some, _ := newResponder(ip, []string{"example.org", "sub.example.org"})
	for _, c := range []struct {
		r          responder
		name, apex string
	}{
		{all, "Example.org.", "example.org."},
		{all, "a.b.example.co.uk.", "example.co.uk."},
		{all, "org.", "org."},
		{all, ".", "."},
		{some, "a.example.org.", "example.org."},
		{some, "a.sub.example.org.", "sub.example.org."},
	} {
		// No such record: the SOA of the zone goes in the authority section.
		m := ask(t, c.r, c.name, dnsmessage.TypeAAAA)
		if len(m.Answers) != 0 || len(m.Authorities) != 1 || m.Authorities[0].Header.Type != dnsmessage.TypeSOA ||
			m.Authorities[0].Header.Name.String() != c.apex {
			t.Errorf("AAAA %s: %+v", c.name, m)
		}
		// NS and SOA exist at the apex only.
		m = ask(t, c.r, c.apex, dnsmessage.TypeSOA)
		if len(m.Answers) != 1 || len(m.Authorities) != 0 {
			t.Errorf("SOA %s: %+v", c.apex, m)
		}
		m = ask(t, c.r, c.apex, dnsmessage.TypeNS)
		if len(m.Answers) != 2 || len(m.Additionals) != 2 {
			t.Fatalf("NS %s: %+v", c.apex, m)
		}
		for i, rr := range m.Answers {
			glue := m.Additionals[i]
			if ns := rr.Body.(*dnsmessage.NSResource).NS; ns != glue.Header.Name || glue.Body.(*dnsmessage.AResource).A != ip.As4() {
				t.Errorf("NS %s without glue: %+v", c.apex, m)
			}
		}
	}
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeNS, dnsmessage.TypeSOA} {
		if m := ask(t, all, "www.example.org.", typ); len(m.Answers) != 0 || len(m.Authorities) != 1 {
			t.Errorf("%v below the apex: %+v", typ, m)
		}
	}
	if m := ask(t, all, "example.org.", dnsmessage.TypeALL); len(m.Answers) != 1 {
		t.Errorf("ANY: %+v", m)
	}
}

func TestRejectsIPv6(t *testing.T) {
	if _, err := newResponder(netip.MustParseAddr("2001:db8::1"), nil); err == nil {
		t.Error("IPv6 address accepted")
	}
}

func TestServe(t *testing.T) {
	s, err := Listen("127.0.0.1:0", ip, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { s.Serve(ctx); close(done) }()
	res := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", s.conn.LocalAddr().String())
	}}
	got, err := res.LookupNetIP(ctx, "ip4", "sub.example.org.")
	if err != nil || len(got) != 1 || got[0].Unmap() != ip {
		t.Errorf("A = %v, %v", got, err)
	}
	mx, err := res.LookupMX(ctx, "example.org.")
	if err != nil || len(mx) != 1 || mx[0].Host != "example.org." {
		t.Errorf("MX = %v, %v", mx, err)
	}
	ns, err := res.LookupNS(ctx, "example.org.")
	if err != nil || len(ns) != 2 || ns[0].Host != "ns1.example.org." {
		t.Errorf("NS = %v, %v", ns, err)
	}

	tcp := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", s.tcp.Addr().String())
	}}
	got, err = tcp.LookupNetIP(ctx, "ip4", "sub.example.org.")
	if err != nil || len(got) != 1 || got[0].Unmap() != ip {
		t.Errorf("A over TCP = %v, %v", got, err)
	}

	// An oversized query closes the connection; an idle one must not delay
	// shutdown.
	dial := func() net.Conn {
		c, err := net.Dial("tcp", s.tcp.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}
	big, idle := dial(), dial()
	defer big.Close()
	defer idle.Close()
	big.Write([]byte{0xff, 0xff})
	if _, err := big.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("oversized query: %v", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Error("idle TCP connection blocks shutdown")
	}
}
