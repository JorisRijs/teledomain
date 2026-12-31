package dns

import (
	"context"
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
	cancel()
	<-done
}
