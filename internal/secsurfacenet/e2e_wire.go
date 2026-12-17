//go:build sbo_surface_e2e

package secsurfacenet

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"

	"github.com/marmutapp/superbased-observer/internal/secsurface"
)

// e2e_wire.go is compiled only into a build carrying the sbo_surface_e2e
// tag, never into a shipped one. With SBO_SURFACE_E2E naming a JSON file it
// answers DNS from that file and carries a dial of a checked public address
// to the local port the file maps it to, so the whole feature runs end to
// end against a web server on this machine without touching anyone else's
// host. The address refusal is unchanged: it runs on the address the
// stand-in DNS answered, exactly as on the real network.

type e2eSpec struct {
	TXT      map[string][]string `json:"txt"`
	CNAME    map[string]string   `json:"cname"`
	IP       map[string][]string `json:"ip"`
	NotFound []string            `json:"notfound"`
	Dial     map[string]string   `json:"dial"`
	// Drop are public address:port pairs that never answer (a timeout).
	Drop []string `json:"drop"`
	// CertSpotter are the names the stand-in certificate log answers.
	CertSpotter []string `json:"certspotter"`
}

func init() {
	path := os.Getenv("SBO_SURFACE_E2E")
	if path == "" {
		return
	}
	defaultWire = func() wire {
		b, err := os.ReadFile(path) //nolint:gosec // G304: the e2e build's own stand-in file
		var s e2eSpec
		if err == nil {
			err = json.Unmarshal(b, &s)
		}
		if err != nil {
			bad := fmt.Errorf("SBO_SURFACE_E2E: %w", err)
			return wire{
				txt:         func(context.Context, string) ([]string, error) { return nil, bad },
				resolve:     func(context.Context, string) (secsurface.Resolution, error) { return secsurface.Resolution{}, bad },
				dial:        func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, bad },
				certspotter: func(context.Context, string, string) ([]string, bool, error) { return nil, false, bad },
			}
		}
		notFound := func(n string) error { return &net.DNSError{Err: "no such host", Name: n, IsNotFound: true} }
		gone := map[string]bool{}
		for _, n := range s.NotFound {
			gone[n] = true
		}
		return wire{
			txt: func(_ context.Context, name string) ([]string, error) {
				if r, ok := s.TXT[name]; ok {
					return r, nil
				}
				return nil, notFound(name)
			},
			// resolve walks the stand-in's CNAME map as a chain, the way the
			// real resolver reads every CNAME in the answers.
			resolve: func(_ context.Context, host string) (secsurface.Resolution, error) {
				var res secsurface.Resolution
				name := host
				for i := 0; i < maxChain; i++ {
					c, ok := s.CNAME[name]
					if !ok {
						break
					}
					res.CNAMEs = append(res.CNAMEs, c)
					name = c
				}
				for _, a := range s.IP[name] {
					res.Addrs = append(res.Addrs, netip.MustParseAddr(a).Unmap())
				}
				res.NotFound = gone[name] || len(res.Addrs) == 0
				if gone[name] {
					res.Addrs = nil
				}
				return res, nil
			},
			dial: func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
				if why := secsurface.Refusal(ap.Addr()); why != "" {
					return nil, fmt.Errorf("%w: %s is a %s", ErrRefused, ap.Addr(), why)
				}
				for _, d := range s.Drop {
					if d == ap.String() {
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
					}
				}
				to, ok := s.Dial[ap.String()]
				if !ok || !strings.HasPrefix(to, "127.0.0.1:") {
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
				}
				var d net.Dialer
				return d.DialContext(ctx, "tcp", to)
			},
			certspotter: func(_ context.Context, domain, key string) ([]string, bool, error) {
				if key == "" {
					return nil, false, fmt.Errorf("no Cert Spotter key is set")
				}
				var out []string
				for _, n := range s.CertSpotter {
					if h, err := secsurface.ValidateHost(n, domain); err == nil {
						out = append(out, h)
					}
				}
				return out, false, nil
			},
		}
	}
}
