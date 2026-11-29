package secassessnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// Dialer opens a connection to a resolved address. It is injected: tests never
// touch a network, and the production value (NewDialer) applies the address
// class rule on every dial.
type Dialer interface {
	// DialContext opens a connection to address ("host:port") on network
	// ("tcp", "tcp4" or "tcp6").
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// ErrAddressRefused is what the production dialer returns for an address its
// class rule refuses. The Sender reads it as the failure word
// secassess.SendAddressRefused. The error text carries no address.
var ErrAddressRefused = errors.New("secassessnet: address refused")

// errUnresolved is returned when a host name gave no usable address; errBadDial
// when a dial address or network is malformed. Neither text carries the host.
var (
	errUnresolved = errors.New("secassessnet: host did not resolve")
	errBadDial    = errors.New("secassessnet: bad dial address")
)

// addrKind is one row of the table of address kinds the org and allowed_host
// classes never dial, whatever the developer typed. Name is the closed word the
// rule reports (checkAddr).
type addrKind struct {
	Name string
	Is   func(netip.Addr) bool
}

// refusedKinds is walked top-down; the first row that holds names the reason.
// Metadata comes before link_local so the cloud metadata address reads as what
// it is.
var refusedKinds = []addrKind{
	{"unspecified", netip.Addr.IsUnspecified},
	{"multicast", netip.Addr.IsMulticast},
	{"metadata", isMetadataAddr},
	{"link_local", netip.Addr.IsLinkLocalUnicast},
}

// metadataAddrs are the instance-metadata service addresses of the common
// clouds: the link-local one every cloud answers on (169.254.169.254, also
// refused by the link_local row), AWS's IPv6 one (fd00:ec2::254), Alibaba's
// (100.100.100.200), Azure's wire server (168.63.129.16, which is not link-local
// and so only this row refuses it) and Google's IPv6 one (fd20:ce::254). A
// gateway is never at one of them.
var metadataAddrs = []netip.Addr{
	netip.AddrFrom4([4]byte{169, 254, 169, 254}),
	netip.AddrFrom16([16]byte{0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54}),
	netip.AddrFrom4([4]byte{100, 100, 100, 200}),
	netip.AddrFrom4([4]byte{168, 63, 129, 16}),
	netip.MustParseAddr("fd20:ce::254"),
}

// isMetadataAddr reports whether a is one of metadataAddrs.
func isMetadataAddr(a netip.Addr) bool {
	for _, m := range metadataAddrs {
		if a == m {
			return true
		}
	}
	return false
}

// classRule is one row of the address class table: what an address class
// accepts.
type classRule struct {
	Class string
	// LoopbackOnly: the class accepts loopback addresses and nothing else (a
	// name that resolves to anything else is refused, even when one of several
	// answers is loopback).
	LoopbackOnly bool
}

// classRules lists the declared classes. A class that is not a row is refused
// for every address.
var classRules = []classRule{
	{Class: secassess.AddrLoopback, LoopbackOnly: true},
	{Class: secassess.AddrOrg},
	{Class: secassess.AddrAllowedHost},
}

// checkAddr applies the allow rule of class to one address. It returns "" when
// the address is accepted and otherwise a closed word naming why it is not:
// "invalid", "zone", "unknown_class", "not_loopback", or a refusedKinds name.
// An IPv4-mapped IPv6 address is judged as the IPv4 address it carries.
func checkAddr(class string, a netip.Addr) string {
	if !a.IsValid() {
		return "invalid"
	}
	if a.Zone() != "" {
		return "zone"
	}
	a = a.Unmap()
	rule, ok := classRuleFor(class)
	if !ok {
		return "unknown_class"
	}
	if rule.LoopbackOnly {
		if a.IsLoopback() {
			return ""
		}
		return "not_loopback"
	}
	for _, k := range refusedKinds {
		if k.Is(a) {
			return k.Name
		}
	}
	return ""
}

// classRuleFor returns the row of class.
func classRuleFor(class string) (classRule, bool) {
	for _, r := range classRules {
		if r.Class == class {
			return r, true
		}
	}
	return classRule{}, false
}

// connectFunc opens one connection to a checked IP address. The production
// value is a net.Dialer whose Control re-checks the peer; tests inject a fake.
type connectFunc func(ctx context.Context, network, address string) (net.Conn, error)

// classDialer is the production Dialer: it resolves, applies the class rule to
// every answer, and dials the checked IP.
type classDialer struct {
	class   string
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	connect connectFunc
}

// NewDialer is the production dialer for one address class
// (secassess.AddrLoopback, AddrOrg or AddrAllowedHost; any other class refuses
// every address). It resolves the host with resolve (nil: the system resolver,
// net.DefaultResolver.LookupNetIP), requires EVERY answer to meet the class
// rule, and dials the checked address by IP, never the name again, so the
// connection cannot go to a different address than the one the rule accepted. The
// rule runs on every DialContext, so a name that resolves to a loopback address
// for one request and to a public one for the next is refused on the second. A
// literal IP host skips resolution but not the rule. The connected peer is
// verified once more through net.Dialer.Control.
//
// Class loopback accepts loopback addresses only. Classes org and allowed_host
// accept any address except unspecified, multicast, link-local (169.254.0.0/16
// and fe80::/10, including 169.254.169.254) and the cloud metadata addresses;
// an IPv4-mapped form is judged as the IPv4 address it carries.
func NewDialer(class string, resolve func(ctx context.Context, host string) ([]netip.Addr, error)) Dialer {
	if resolve == nil {
		resolve = systemResolve
	}
	d := &net.Dialer{ControlContext: controlFor(class)}
	return newClassDialer(class, resolve, d.DialContext)
}

// newClassDialer builds a classDialer with an injected connect step (tests).
func newClassDialer(class string, resolve func(ctx context.Context, host string) ([]netip.Addr, error), connect connectFunc) *classDialer {
	return &classDialer{class: class, resolve: resolve, connect: connect}
}

// systemResolve resolves host with the system resolver.
func systemResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// controlFor is the net.Dialer control that re-checks the peer address of the
// socket about to connect (the address is an IP literal by then). It never
// reads the socket.
func controlFor(class string) func(ctx context.Context, network, address string, c syscall.RawConn) error {
	return func(_ context.Context, _, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || checkAddr(class, ap.Addr()) != "" {
			return ErrAddressRefused
		}
		return nil
	}
}

// DialContext implements Dialer.
func (d *classDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, errBadDial
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || !validPort(port) {
		return nil, errBadDial
	}
	addrs, err := d.candidates(ctx, host)
	if err != nil {
		return nil, err
	}
	// Every answer must pass before anything is dialed: a mixed answer set is
	// refused whole, so a name cannot hide one acceptable address among others.
	for i, a := range addrs {
		if checkAddr(d.class, a) != "" {
			return nil, ErrAddressRefused
		}
		addrs[i] = a.Unmap()
	}
	last := errUnresolved
	for _, a := range addrs {
		if !familyOK(network, a) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c, err := d.connect(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// candidates returns the addresses a host stands for: the literal itself, or
// what the resolver answers (an error or no answer is errUnresolved).
func (d *classDialer) candidates(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	got, err := d.resolve(ctx, host)
	if err != nil || len(got) == 0 {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, errUnresolved
	}
	// Copy: the rule loop rewrites the slice and the resolver's slice is not ours.
	return append([]netip.Addr(nil), got...), nil
}

// familyOK reports whether a is in the address family network asks for.
func familyOK(network string, a netip.Addr) bool {
	switch network {
	case "tcp4":
		return a.Is4()
	case "tcp6":
		return a.Is6()
	}
	return true
}

// validPort reports whether s is a numeric TCP port, 1 to 65535.
func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}
