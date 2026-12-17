package secsurfacenet

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/marmutapp/superbased-observer/internal/secsurface"
)

// The real resolver path against a local DNS server: a name aliased to a
// deleted Shopify store (NXDOMAIN with the CNAME in the answer) and a name
// aliased through the person's own alias to Shopify are both listed as
// someone else's service and get no connection; the first is reported as
// dangling.
func TestRealResolverReadsTheWholeChain(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	zone := map[string][]string{ // owner -> CNAME chain to the end
		"gone.shop.example": {"deleted-store.myshopify.com"},
		"www.shop.example":  {"edge.shop.example", "shops.myshopify.com"},
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go serveDNS(pc, zone, token)

	dnsDial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		if strings.HasPrefix(network, "udp") {
			return d.DialContext(ctx, "udp", pc.LocalAddr().String())
		}
		return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
	}
	var dials atomic.Int32
	n := &Net{w: wire{
		txt:     (&net.Resolver{PreferGo: true, Dial: dnsDial}).LookupTXT,
		resolve: chainResolve(dnsDial),
		dial: func(context.Context, netip.AddrPort) (net.Conn, error) {
			dials.Add(1)
			return nil, ErrRefused
		},
	}}

	d := secsurface.Domain{Name: "shop.example", Method: secsurface.MethodDNS, Token: token}
	for _, h := range []string{"gone.shop.example", "www.shop.example"} {
		if err := d.AddHost(h, true); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res := secsurface.Run(ctx, secsurface.Input{Domain: d, Limits: secsurface.Limits{RatePerSecond: 50, PerHost: 500}, Ports: []int{80}, Now: time.Now}, n, nil)
	if !res.Proven {
		t.Fatalf("not proven through the real resolver: %s", res.ProofDetail)
	}
	for _, h := range res.Hosts {
		if h.State != secsurface.HostThirdParty || h.Provider != "Shopify" {
			t.Errorf("%s: state %s (%s), want third_party Shopify", h.Host, h.State, h.Reason)
		}
	}
	dangling := map[string]bool{}
	for _, h := range res.Hits {
		if h.Check == "surface.dns.dangling" {
			dangling[h.Host] = true
		}
	}
	if !dangling["gone.shop.example"] || dangling["www.shop.example"] {
		t.Errorf("dangling findings %v, want gone.shop.example only", dangling)
	}
	if got := dials.Load(); got != 0 {
		t.Errorf("%d connections to hosts on someone else's service", got)
	}
}

// serveDNS answers the zone: each owner's CNAME chain, then an A record for
// a chain end that exists, or NXDOMAIN (with the chain) for one that does
// not ("deleted" in the name). The proof's TXT record carries the token.
func serveDNS(pc net.PacketConn, zone map[string][]string, token string) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		name := strings.TrimSuffix(q.Name.String(), ".")
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true})
		b.EnableCompression()
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		rcode := dnsmessage.RCodeSuccess
		hdr := func(owner string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
			return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner + "."), Type: typ, Class: dnsmessage.ClassINET, TTL: 60}
		}
		switch chain, ok := zone[name]; {
		case q.Type == dnsmessage.TypeTXT && name == secsurface.TXTName("shop.example"):
			_ = b.TXTResource(hdr(name, dnsmessage.TypeTXT), dnsmessage.TXTResource{TXT: []string{secsurface.ProofValue(token)}})
		case ok:
			owner := name
			for _, c := range chain {
				_ = b.CNAMEResource(hdr(owner, dnsmessage.TypeCNAME), dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(c + ".")})
				owner = c
			}
			switch {
			case strings.Contains(owner, "deleted"):
				rcode = dnsmessage.RCodeNameError
			case q.Type == dnsmessage.TypeA:
				_ = b.AResource(hdr(owner, dnsmessage.TypeA), dnsmessage.AResource{A: [4]byte{23, 227, 38, 65}})
			}
		default:
			rcode = dnsmessage.RCodeNameError
		}
		msg, err := b.Finish()
		if err != nil {
			continue
		}
		if rcode != dnsmessage.RCodeSuccess {
			msg[3] = msg[3]&0xF0 | byte(rcode)
		}
		_, _ = pc.WriteTo(msg, from)
	}
}
