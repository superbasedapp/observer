package secsurfacenet

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secsurface"
)

// stand is a stand-in for the internet: names resolve from a table, and a
// dial to the one public test address lands on a local test server. Every
// dial is counted, so "no traffic" is a number.
type stand struct {
	txt   map[string][]string
	addrs map[string][]netip.Addr
	srv   *httptest.Server
	dials atomic.Int32
	// private counts dials that reached the wire for a refused address.
	private atomic.Int32
	hits    atomic.Int32
}

var public = netip.MustParseAddr("198.51.100.10")

func newStand(t *testing.T) *stand {
	s := &stand{txt: map[string][]string{}, addrs: map[string][]netip.Addr{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if r.URL.Path == "/.env" {
			_, _ = w.Write([]byte("DB_PASSWORD=planted\nAPP_KEY=planted\n"))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stand) net() *Net {
	_, port, _ := net.SplitHostPort(s.srv.Listener.Addr().String())
	return &Net{w: wire{
		txt: func(_ context.Context, name string) ([]string, error) {
			if v, ok := s.txt[name]; ok {
				return v, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		},
		resolve: func(_ context.Context, host string) (secsurface.Resolution, error) {
			v, ok := s.addrs[host]
			return secsurface.Resolution{Addrs: v, NotFound: !ok}, nil
		},
		dial: func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
			s.dials.Add(1)
			if secsurface.Refusal(ap.Addr()) != "" {
				s.private.Add(1)
				return nil, ErrRefused
			}
			if ap.Addr() != public || ap.Port() != 80 {
				return nil, errors.New("connection refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", "127.0.0.1:"+port)
		},
	}}
}

func domain(t *testing.T, hosts ...string) secsurface.Domain {
	d := secsurface.Domain{Name: "shop.example", Method: secsurface.MethodDNS, Token: "0123456789abcdef0123456789abcdef"}
	for _, h := range append([]string{d.Name}, hosts...) {
		if err := d.AddHost(h, true); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func run(s *stand, d secsurface.Domain) secsurface.Result {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	in := secsurface.Input{
		Domain:       d,
		Limits:       secsurface.Limits{RatePerSecond: 50, PerHost: 500},
		Ports:        []int{80},
		NotFoundPath: "/observer-check-test",
		Now:          time.Now,
	}
	return secsurface.Run(ctx, in, s.net(), nil)
}

// A planted exposed file on a proven host is found.
func TestPlantedExposureFound(t *testing.T) {
	s := newStand(t)
	d := domain(t)
	s.txt[secsurface.TXTName(d.Name)] = []string{secsurface.ProofValue(d.Token)}
	s.addrs[d.Name] = []netip.Addr{public}
	res := run(s, d)
	if !res.Proven {
		t.Fatalf("not proven: %s", res.ProofDetail)
	}
	found := false
	for _, h := range res.Hits {
		if h.Check == "dast.exposed.env" && h.Path == "/.env" && h.Port == 80 {
			found = true
		}
	}
	if !found {
		t.Fatalf("the planted /.env was not found; hits: %+v", res.Hits)
	}
	if s.hits.Load() == 0 {
		t.Fatal("the server saw no request")
	}
}

// A domain whose proof is not published gets no connection at all: not to
// the domain, not to any of its hosts.
func TestUnprovenDomainSendsNoRequest(t *testing.T) {
	s := newStand(t)
	d := domain(t, "www.shop.example")
	s.txt[secsurface.TXTName(d.Name)] = []string{"superbased-verify=someone-elses-token"}
	s.addrs[d.Name] = []netip.Addr{public}
	s.addrs["www.shop.example"] = []netip.Addr{public}
	res := run(s, d)
	if res.Proven {
		t.Fatal("proven without the token")
	}
	if n := s.dials.Load(); n != 0 {
		t.Fatalf("%d dials for an unproven domain", n)
	}
	if n := s.hits.Load(); n != 0 {
		t.Fatalf("the server saw %d requests for an unproven domain", n)
	}
	for _, h := range res.Hosts {
		if h.State != secsurface.HostNotProven {
			t.Errorf("%s: state %s, want not_proven", h.Host, h.State)
		}
	}
	if cov := res.Coverage(secsurface.Driver); cov.Outcome == "clean" {
		t.Fatal("an unproven domain reads clean")
	}
}

// A proven name that resolves to a private, loopback, link-local or
// metadata address is refused: no dial, and never clean.
func TestProvenPrivateAddressRefused(t *testing.T) {
	for _, a := range []string{"10.0.0.5", "127.0.0.1", "169.254.169.254", "fd00::1", "::ffff:192.168.1.1", "64:ff9b::a00:5"} {
		t.Run(a, func(t *testing.T) {
			s := newStand(t)
			d := domain(t, "db.shop.example")
			s.txt[secsurface.TXTName(d.Name)] = []string{secsurface.ProofValue(d.Token)}
			s.addrs[d.Name] = []netip.Addr{public}
			s.addrs["db.shop.example"] = []netip.Addr{netip.MustParseAddr(a)}
			res := run(s, d)
			if !res.Proven {
				t.Fatalf("not proven: %s", res.ProofDetail)
			}
			for _, h := range res.Hosts {
				if h.Host == "db.shop.example" && h.State != secsurface.HostRefused {
					t.Fatalf("db.shop.example: state %s, want refused", h.State)
				}
			}
			if n := s.private.Load(); n != 0 {
				t.Fatalf("%d dials reached the wire for %s", n, a)
			}
			if _, err := s.net().Host("db.shop.example", netip.MustParseAddr(a), secsurface.NewBudget(10, 10)); err == nil {
				t.Fatal("Host bound a private address")
			}
			if cov := res.Coverage(secsurface.Driver); cov.Outcome == "clean" {
				t.Fatalf("a run with a refused host reads clean (%s)", strconv.Quote(cov.Reason))
			}
		})
	}
}
