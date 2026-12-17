package secsurfacenet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secsurface"
)

// ErrRefused wraps every refusal of the lane.
var ErrRefused = errors.New("secsurfacenet: refused")

// RequestTimeout bounds one DNS lookup, connection or request.
const RequestTimeout = 8 * time.Second

// wire is the lane's two primitives: DNS and the dial of one checked
// address. Production uses the system resolver and a dialer whose hook
// refuses any address secsurface.Refusal refuses; tests and the
// sbo_surface_e2e build supply their own.
type wire struct {
	txt func(ctx context.Context, name string) ([]string, error)
	// resolve reads a host's whole alias chain and its addresses.
	resolve func(ctx context.Context, host string) (secsurface.Resolution, error)
	dial    func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	// certspotter lists the names Cert Spotter saw under a domain, with the
	// person's own key; more reports names past the page cap.
	certspotter func(ctx context.Context, domain, key string) (names []string, more bool, err error)
}

// productionWire is the real network.
func productionWire() wire {
	r := &net.Resolver{PreferGo: true}
	d := &net.Dialer{Timeout: RequestTimeout, Control: refuseControl}
	return wire{
		txt:     r.LookupTXT,
		resolve: chainResolve(nil),
		dial: func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
			if why := secsurface.Refusal(ap.Addr()); why != "" {
				return nil, fmt.Errorf("%w: %s is a %s", ErrRefused, ap.Addr(), why)
			}
			return d.DialContext(ctx, "tcp", ap.String())
		},
		certspotter: certSpotterNames,
	}
}

// defaultWire is what New uses. Only a build carrying the sbo_surface_e2e
// tag replaces it (e2e_wire.go, never in a shipped build).
var defaultWire = productionWire

// refuseControl is the socket-level check: TCP only, and never an address
// secsurface.Refusal refuses, whatever the name resolved to.
func refuseControl(network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return fmt.Errorf("%w: refusing network %q", ErrRefused, network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: unparseable dial address %q", ErrRefused, address)
	}
	if why := secsurface.Refusal(ap.Addr()); why != "" {
		return fmt.Errorf("%w: %s is a %s", ErrRefused, ap.Addr(), why)
	}
	return nil
}

// Net is the lane's secsurface.Net.
type Net struct{ w wire }

// New is the lane over the real network.
func New() *Net { return &Net{w: defaultWire()} }

var _ secsurface.Net = (*Net)(nil)

// TXT reads name's TXT records.
func (n *Net) TXT(ctx context.Context, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	recs, err := n.w.txt(ctx, name)
	if isNotFound(err) {
		return nil, nil
	}
	return recs, err
}

// Resolve reads host's whole alias chain and its addresses.
func (n *Net) Resolve(ctx context.Context, host string) (secsurface.Resolution, error) {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	return n.w.resolve(ctx, host)
}

// Host binds host to addr. It refuses an address Refusal refuses.
func (n *Net) Host(host string, addr netip.Addr, b *secsurface.Budget) (secsurface.HostNet, error) {
	if why := secsurface.Refusal(addr); why != "" {
		return nil, fmt.Errorf("%w: %s resolves to a %s", ErrRefused, host, why)
	}
	return &hostNet{name: host, addr: addr.Unmap(), b: b, w: n.w}, nil
}

// CertSpotterNames lists the names under domain that Cert Spotter has seen
// in certificate logs, asked with the person's own key (never logged, sent
// only to api.certspotter.com). The names are listed, never checked until
// the person enters them.
func (n *Net) CertSpotterNames(ctx context.Context, domain, key string) ([]string, bool, error) {
	if n.w.certspotter == nil {
		return nil, false, errors.New("certificate logs are not available")
	}
	return n.w.certspotter(ctx, domain, key)
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}
