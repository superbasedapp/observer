package secsurfacenet

import (
	"context"
	"net"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/marmutapp/superbased-observer/internal/secsurface"
)

// maxChain bounds the alias chain read for one host (a loop or a very long
// chain stops there).
const maxChain = 16

// dnsDialer dials the resolver's own nameserver (Go picks it from the
// system's configuration); tests point it at a local DNS server.
type dnsDialer func(ctx context.Context, network, address string) (net.Conn, error)

// chainResolve reads a host's whole alias chain and its addresses. Go's
// LookupCNAME returns only the end of the chain, and nothing at all when the
// end does not exist (NXDOMAIN with the CNAME in the answer), which is exactly
// the dangling-name case. So the lookup runs on a resolver whose connections
// also parse every DNS answer they carry and keep each CNAME record, from an
// NXDOMAIN answer too; the chain is then walked from the host.
func chainResolve(dial dnsDialer) func(ctx context.Context, host string) (secsurface.Resolution, error) {
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	return func(ctx context.Context, host string) (secsurface.Resolution, error) {
		rec := &cnameRecorder{to: map[string]string{}}
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			c, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return rec.wrap(c), nil
		}}
		var res secsurface.Resolution
		// The trailing dot keeps the search list out: only the name itself
		// is asked.
		addrs, err := r.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".")
		switch {
		case isNotFound(err):
			res.NotFound = true
		case err != nil:
			return res, err
		}
		for _, a := range addrs {
			res.Addrs = append(res.Addrs, a.Unmap())
		}
		res.CNAMEs = rec.chain(host)
		return res, nil
	}
}

// cnameRecorder keeps every CNAME record (owner to target) the answers of
// one lookup carried. The A and AAAA lookups run at once, so it locks.
type cnameRecorder struct {
	mu sync.Mutex
	to map[string]string
}

func dnsName(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

// parse reads one DNS message and keeps its CNAME answers. A message that
// does not parse is left to the resolver, which rejects it.
func (r *cnameRecorder) parse(msg []byte) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			return
		}
		if ah.Type != dnsmessage.TypeCNAME {
			if p.SkipAnswer() != nil {
				return
			}
			continue
		}
		c, err := p.CNAMEResource()
		if err != nil {
			return
		}
		owner, target := dnsName(ah.Name.String()), dnsName(c.CNAME.String())
		if owner != "" && target != "" && owner != target {
			r.mu.Lock()
			r.to[owner] = target
			r.mu.Unlock()
		}
	}
}

// chain walks the kept records from host, in order.
func (r *cnameRecorder) chain(host string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	seen := map[string]bool{dnsName(host): true}
	for name := dnsName(host); len(out) < maxChain; {
		next, ok := r.to[name]
		if !ok || seen[next] {
			break
		}
		seen[next] = true
		out = append(out, next)
		name = next
	}
	return out
}

// wrap returns c reading through the recorder, keeping the shape the
// resolver checks: a packet connection (UDP, one message per read) stays
// one; a stream (TCP, each message after a two-byte length) is reassembled.
func (r *cnameRecorder) wrap(c net.Conn) net.Conn {
	if pc, ok := c.(net.PacketConn); ok {
		return &recPacketConn{Conn: c, pc: pc, rec: r}
	}
	return &recStreamConn{Conn: c, rec: r}
}

type recPacketConn struct {
	net.Conn
	pc  net.PacketConn
	rec *cnameRecorder
}

func (c *recPacketConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.rec.parse(b[:n])
	}
	return n, err
}

func (c *recPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.pc.ReadFrom(b)
	if n > 0 {
		c.rec.parse(b[:n])
	}
	return n, a, err
}

func (c *recPacketConn) WriteTo(b []byte, a net.Addr) (int, error) { return c.pc.WriteTo(b, a) }

type recStreamConn struct {
	net.Conn
	rec *cnameRecorder
	buf []byte
}

func (c *recStreamConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && len(c.buf) < 2+65535 {
		c.buf = append(c.buf, b[:n]...)
		for len(c.buf) >= 2 {
			l := int(c.buf[0])<<8 | int(c.buf[1])
			if len(c.buf) < 2+l {
				break
			}
			c.rec.parse(c.buf[2 : 2+l])
			c.buf = c.buf[2+l:]
		}
	}
	return n, err
}
