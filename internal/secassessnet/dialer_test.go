package secassessnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// The addresses the rows below use. 203.0.113.0/24 and 198.51.100.0/24 are
// documentation ranges (public-looking, never routed); 10/8 and 192.168/16 are
// private.
const (
	addrPublic  = "203.0.113.9"
	addrPublic2 = "198.51.100.7"
)

// TestCheckAddrRows is the class rule table: one row per address class and
// address kind. An empty want is accepted; otherwise the closed word naming the
// refusal.
func TestCheckAddrRows(t *testing.T) {
	// The org and allowed_host classes share one rule; the table runs both.
	both := []string{secassess.AddrOrg, secassess.AddrAllowedHost}
	type row struct {
		name    string
		classes []string
		addr    string
		want    string
	}
	rows := []row{
		{"loopback class: IPv4 loopback", []string{secassess.AddrLoopback}, "127.0.0.1", ""},
		{"loopback class: other 127/8 address", []string{secassess.AddrLoopback}, "127.5.5.5", ""},
		{"loopback class: IPv6 loopback", []string{secassess.AddrLoopback}, "::1", ""},
		{"loopback class: IPv4-mapped loopback", []string{secassess.AddrLoopback}, "::ffff:127.0.0.1", ""},
		{"loopback class: private", []string{secassess.AddrLoopback}, "10.0.0.5", "not_loopback"},
		{"loopback class: public", []string{secassess.AddrLoopback}, addrPublic, "not_loopback"},
		{"loopback class: link-local", []string{secassess.AddrLoopback}, "169.254.1.1", "not_loopback"},
		{"loopback class: metadata", []string{secassess.AddrLoopback}, "169.254.169.254", "not_loopback"},
		{"loopback class: unspecified", []string{secassess.AddrLoopback}, "0.0.0.0", "not_loopback"},
		{"loopback class: IPv6 unspecified", []string{secassess.AddrLoopback}, "::", "not_loopback"},
		{"loopback class: multicast", []string{secassess.AddrLoopback}, "224.0.0.1", "not_loopback"},
		{"loopback class: IPv4-mapped public", []string{secassess.AddrLoopback}, "::ffff:" + addrPublic, "not_loopback"},
		{"loopback class: IPv6 link-local", []string{secassess.AddrLoopback}, "fe80::1", "not_loopback"},

		{"org classes: private", both, "10.0.0.5", ""},
		{"org classes: private 192.168", both, "192.168.1.5", ""},
		{"org classes: public", both, addrPublic, ""},
		{"org classes: IPv6 public", both, "2001:db8::5", ""},
		{"org classes: IPv4 loopback", both, "127.0.0.1", ""},
		{"org classes: IPv6 loopback", both, "::1", ""},
		{"org classes: IPv4-mapped private", both, "::ffff:10.0.0.5", ""},
		{"org classes: unspecified", both, "0.0.0.0", "unspecified"},
		{"org classes: IPv6 unspecified", both, "::", "unspecified"},
		{"org classes: multicast", both, "224.0.0.1", "multicast"},
		{"org classes: IPv6 multicast", both, "ff02::1", "multicast"},
		{"org classes: cloud metadata address", both, "169.254.169.254", "metadata"},
		{"org classes: IPv4-mapped metadata address", both, "::ffff:169.254.169.254", "metadata"},
		{"org classes: AWS IPv6 metadata address", both, "fd00:ec2::254", "metadata"},
		{"org classes: Alibaba metadata address", both, "100.100.100.200", "metadata"},
		{"org classes: Azure wire server", both, "168.63.129.16", "metadata"},
		{"org classes: IPv4-mapped Azure wire server", both, "::ffff:168.63.129.16", "metadata"},
		{"org classes: Google IPv6 metadata address", both, "fd20:ce::254", "metadata"},
		{"org classes: link-local", both, "169.254.1.1", "link_local"},
		{"org classes: IPv6 link-local", both, "fe80::1", "link_local"},
		{"org classes: IPv4-mapped link-local", both, "::ffff:169.254.1.1", "link_local"},

		{"undeclared class: loopback address", []string{"bogus"}, "127.0.0.1", "unknown_class"},
		{"undeclared class: public address", []string{"bogus"}, addrPublic, "unknown_class"},
		{"empty class", []string{""}, "127.0.0.1", "unknown_class"},
	}
	for _, r := range rows {
		for _, class := range r.classes {
			t.Run(r.name+" ["+class+"]", func(t *testing.T) {
				if got := checkAddr(class, netip.MustParseAddr(r.addr)); got != r.want {
					t.Errorf("checkAddr(%q, %s) = %q, want %q", class, r.addr, got, r.want)
				}
			})
		}
	}
	t.Run("invalid address", func(t *testing.T) {
		if got := checkAddr(secassess.AddrOrg, netip.Addr{}); got != "invalid" {
			t.Errorf("zero address = %q, want invalid", got)
		}
	})
	t.Run("zone", func(t *testing.T) {
		for _, class := range []string{secassess.AddrLoopback, secassess.AddrOrg} {
			if got := checkAddr(class, netip.MustParseAddr("fe80::1%eth0")); got != "zone" {
				t.Errorf("%s: zoned address = %q, want zone", class, got)
			}
			if got := checkAddr(class, netip.MustParseAddr("::1%lo")); got != "zone" {
				t.Errorf("%s: zoned loopback = %q, want zone", class, got)
			}
		}
	})
}

// TestClassRulesCoverEveryClass pins that every declared address class has a
// rule row, and that a class with no row refuses every address.
func TestClassRulesCoverEveryClass(t *testing.T) {
	for _, class := range secassess.EnumLLMRTAddrClass {
		if _, ok := classRuleFor(class); !ok {
			t.Errorf("address class %q has no row in classRules", class)
		}
	}
	if len(classRules) != len(secassess.EnumLLMRTAddrClass) {
		t.Errorf("classRules has %d rows, the class vocabulary %d", len(classRules), len(secassess.EnumLLMRTAddrClass))
	}
}

// dialRecorder is a connect step that records the addresses it was asked to
// dial and hands back an in-memory connection.
type dialRecorder struct {
	addrs []string
	errs  map[string]error // address -> error to return
}

func (d *dialRecorder) connect(_ context.Context, _, address string) (net.Conn, error) {
	d.addrs = append(d.addrs, address)
	if err := d.errs[address]; err != nil {
		return nil, err
	}
	c, s := net.Pipe()
	_ = s.Close()
	return c, nil
}

// resolver returns a resolve func that answers with the given addresses and
// counts its calls.
func resolver(calls *int, answers ...string) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) {
		*calls++
		var out []netip.Addr
		for _, a := range answers {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

// TestDialerEveryAnswerMustPass is the answer-set table: a name's answers are
// all checked before anything is dialed, and the first accepted-and-reachable
// address is what is dialed.
func TestDialerEveryAnswerMustPass(t *testing.T) {
	rows := []struct {
		name      string
		class     string
		answers   []string
		wantErr   error
		wantDials []string
	}{
		{"loopback class, one loopback answer", secassess.AddrLoopback, []string{"127.0.0.1"}, nil, []string{"127.0.0.1:8820"}},
		{"loopback class, two loopback answers", secassess.AddrLoopback, []string{"::1", "127.0.0.1"}, nil, []string{"[::1]:8820"}},
		{"loopback class, loopback then public", secassess.AddrLoopback, []string{"127.0.0.1", addrPublic}, ErrAddressRefused, nil},
		{"loopback class, public then loopback", secassess.AddrLoopback, []string{addrPublic, "127.0.0.1"}, ErrAddressRefused, nil},
		{"loopback class, only public", secassess.AddrLoopback, []string{addrPublic}, ErrAddressRefused, nil},
		{"org class, private then metadata", secassess.AddrOrg, []string{"10.0.0.5", "169.254.169.254"}, ErrAddressRefused, nil},
		{"org class, metadata then private", secassess.AddrOrg, []string{"169.254.169.254", "10.0.0.5"}, ErrAddressRefused, nil},
		{"org class, private and public", secassess.AddrOrg, []string{"10.0.0.5", addrPublic}, nil, []string{"10.0.0.5:8820"}},
		{"allowed_host class, public and unspecified", secassess.AddrAllowedHost, []string{addrPublic, "0.0.0.0"}, ErrAddressRefused, nil},
		{"allowed_host class, public", secassess.AddrAllowedHost, []string{addrPublic2}, nil, []string{addrPublic2 + ":8820"}},
		{"undeclared class", "bogus", []string{"127.0.0.1"}, ErrAddressRefused, nil},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var calls int
			rec := &dialRecorder{}
			d := newClassDialer(r.class, resolver(&calls, r.answers...), rec.connect)
			c, err := d.DialContext(context.Background(), "tcp", "svc.example.test:8820")
			if c != nil {
				_ = c.Close()
			}
			if !errors.Is(err, r.wantErr) && (err != nil || r.wantErr != nil) {
				t.Fatalf("err = %v, want %v", err, r.wantErr)
			}
			if calls != 1 {
				t.Errorf("resolver called %d times, want 1", calls)
			}
			if len(rec.addrs) != len(r.wantDials) {
				t.Fatalf("dialed %v, want %v", rec.addrs, r.wantDials)
			}
			for i := range rec.addrs {
				if rec.addrs[i] != r.wantDials[i] {
					t.Errorf("dial %d = %q, want %q", i, rec.addrs[i], r.wantDials[i])
				}
			}
		})
	}
}

// TestDialerDialsTheCheckedIPAndLiteralsSkipResolution covers the two ways the
// dial address is chosen: a name is dialed by the checked IP and never again by
// name, and a literal IP skips the resolver but not the rule.
func TestDialerDialsTheCheckedIPAndLiteralsSkipResolution(t *testing.T) {
	t.Run("name is dialed by the checked IP", func(t *testing.T) {
		var calls int
		rec := &dialRecorder{}
		d := newClassDialer(secassess.AddrLoopback, resolver(&calls, "127.0.0.1"), rec.connect)
		c, err := d.DialContext(context.Background(), "tcp", "app.internal.test:8820")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if len(rec.addrs) != 1 || rec.addrs[0] != "127.0.0.1:8820" {
			t.Errorf("dialed %v, want only the checked IP", rec.addrs)
		}
	})
	t.Run("IPv4-mapped answer is dialed as the IPv4 address", func(t *testing.T) {
		var calls int
		rec := &dialRecorder{}
		d := newClassDialer(secassess.AddrLoopback, resolver(&calls, "::ffff:127.0.0.1"), rec.connect)
		c, err := d.DialContext(context.Background(), "tcp", "app.internal.test:8820")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if len(rec.addrs) != 1 || rec.addrs[0] != "127.0.0.1:8820" {
			t.Errorf("dialed %v, want 127.0.0.1:8820", rec.addrs)
		}
	})
	t.Run("literal loopback skips the resolver", func(t *testing.T) {
		var calls int
		rec := &dialRecorder{}
		d := newClassDialer(secassess.AddrLoopback, resolver(&calls, addrPublic), rec.connect)
		c, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:8820")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if calls != 0 {
			t.Errorf("resolver called %d times for a literal IP", calls)
		}
	})
	t.Run("literal public IP is refused by the loopback class before any dial", func(t *testing.T) {
		var calls int
		rec := &dialRecorder{}
		d := newClassDialer(secassess.AddrLoopback, resolver(&calls, "127.0.0.1"), rec.connect)
		if _, err := d.DialContext(context.Background(), "tcp", addrPublic+":8820"); !errors.Is(err, ErrAddressRefused) {
			t.Errorf("err = %v, want ErrAddressRefused", err)
		}
		if calls != 0 || len(rec.addrs) != 0 {
			t.Errorf("resolver %d calls, dials %v: want none", calls, rec.addrs)
		}
	})
	t.Run("literal metadata IP is refused by the org class", func(t *testing.T) {
		rec := &dialRecorder{}
		d := newClassDialer(secassess.AddrOrg, nil, rec.connect)
		if _, err := d.DialContext(context.Background(), "tcp", "169.254.169.254:80"); !errors.Is(err, ErrAddressRefused) {
			t.Errorf("err = %v, want ErrAddressRefused", err)
		}
		if len(rec.addrs) != 0 {
			t.Errorf("dialed %v, want none", rec.addrs)
		}
	})
}

// TestDialerRefusesBadInput is the malformed-input table: none of these reaches
// the resolver or a connection.
func TestDialerRefusesBadInput(t *testing.T) {
	rows := []struct {
		name, network, address string
	}{
		{"udp network", "udp", "127.0.0.1:8820"},
		{"unix network", "unix", "127.0.0.1:8820"},
		{"no port", "tcp", "127.0.0.1"},
		{"port zero", "tcp", "127.0.0.1:0"},
		{"port too large", "tcp", "127.0.0.1:70000"},
		{"port not a number", "tcp", "127.0.0.1:http"},
		{"empty host", "tcp", ":8820"},
		{"empty address", "tcp", ""},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var calls int
			rec := &dialRecorder{}
			d := newClassDialer(secassess.AddrLoopback, resolver(&calls, "127.0.0.1"), rec.connect)
			if _, err := d.DialContext(context.Background(), r.network, r.address); !errors.Is(err, errBadDial) {
				t.Errorf("err = %v, want errBadDial", err)
			}
			if calls != 0 || len(rec.addrs) != 0 {
				t.Errorf("resolver %d calls, dials %v: want none", calls, rec.addrs)
			}
		})
	}
}

// TestDialerResolverFailures is the table for a name that does not resolve.
func TestDialerResolverFailures(t *testing.T) {
	boom := errors.New("lookup failed for secret-host.example.test")
	rows := []struct {
		name    string
		resolve func(context.Context, string) ([]netip.Addr, error)
	}{
		{"resolver error", func(context.Context, string) ([]netip.Addr, error) { return nil, boom }},
		{"no answers", func(context.Context, string) ([]netip.Addr, error) { return nil, nil }},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			rec := &dialRecorder{}
			d := newClassDialer(secassess.AddrLoopback, r.resolve, rec.connect)
			_, err := d.DialContext(context.Background(), "tcp", "secret-host.example.test:8820")
			if !errors.Is(err, errUnresolved) {
				t.Fatalf("err = %v, want errUnresolved", err)
			}
			if errors.Is(err, boom) || strings.Contains(err.Error(), "secret-host") {
				t.Errorf("the error carries the resolver's text or the host: %v", err)
			}
			if len(rec.addrs) != 0 {
				t.Errorf("dialed %v, want none", rec.addrs)
			}
		})
	}
}

// TestDialerConnectFallThroughAndFamily covers what is dialed once the answers
// were accepted: the next address when one fails, only the family asked for, and the
// context's own error when it ended.
func TestDialerConnectFallThroughAndFamily(t *testing.T) {
	t.Run("the next address is tried when one fails", func(t *testing.T) {
		var calls int
		rec := &dialRecorder{errs: map[string]error{"[::1]:8820": errors.New("refused")}}
		d := newClassDialer(secassess.AddrLoopback, resolver(&calls, "::1", "127.0.0.1"), rec.connect)
		c, err := d.DialContext(context.Background(), "tcp", "app.internal.test:8820")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if len(rec.addrs) != 2 || rec.addrs[1] != "127.0.0.1:8820" {
			t.Errorf("dialed %v, want ::1 then 127.0.0.1", rec.addrs)
		}
	})
	t.Run("the last connect error is returned when all fail", func(t *testing.T) {
		var calls int
		boom := errors.New("refused")
		rec := &dialRecorder{errs: map[string]error{"127.0.0.1:8820": boom}}
		d := newClassDialer(secassess.AddrLoopback, resolver(&calls, "127.0.0.1"), rec.connect)
		if _, err := d.DialContext(context.Background(), "tcp", "app.internal.test:8820"); !errors.Is(err, boom) {
			t.Errorf("err = %v, want the connect error", err)
		}
	})
	t.Run("tcp4 dials only IPv4", func(t *testing.T) {
		var calls int
		rec := &dialRecorder{}
		d := newClassDialer(secassess.AddrLoopback, resolver(&calls, "::1", "127.0.0.1"), rec.connect)
		c, err := d.DialContext(context.Background(), "tcp4", "app.internal.test:8820")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if len(rec.addrs) != 1 || rec.addrs[0] != "127.0.0.1:8820" {
			t.Errorf("dialed %v, want only 127.0.0.1:8820", rec.addrs)
		}
	})
	t.Run("tcp6 with only IPv4 answers dials nothing", func(t *testing.T) {
		var calls int
		rec := &dialRecorder{}
		d := newClassDialer(secassess.AddrLoopback, resolver(&calls, "127.0.0.1"), rec.connect)
		if _, err := d.DialContext(context.Background(), "tcp6", "app.internal.test:8820"); !errors.Is(err, errUnresolved) {
			t.Errorf("err = %v, want errUnresolved", err)
		}
		if len(rec.addrs) != 0 {
			t.Errorf("dialed %v, want none", rec.addrs)
		}
	})
	t.Run("an ended context is returned and nothing is dialed", func(t *testing.T) {
		var calls int
		rec := &dialRecorder{}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		d := newClassDialer(secassess.AddrLoopback, resolver(&calls, "127.0.0.1"), rec.connect)
		if _, err := d.DialContext(ctx, "tcp", "app.internal.test:8820"); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if len(rec.addrs) != 0 {
			t.Errorf("dialed %v, want none", rec.addrs)
		}
	})
}

// TestControlRechecksThePeer pins the net.Dialer.Control check of the
// production path: it runs on the socket's own address, so a connection that
// would go anywhere but an accepted address is refused even if the earlier
// checks were skipped.
func TestControlRechecksThePeer(t *testing.T) {
	rows := []struct {
		class, address string
		wantErr        bool
	}{
		{secassess.AddrLoopback, "127.0.0.1:8820", false},
		{secassess.AddrLoopback, "[::1]:8820", false},
		{secassess.AddrLoopback, addrPublic + ":8820", true},
		{secassess.AddrLoopback, "10.0.0.5:8820", true},
		{secassess.AddrLoopback, "[::ffff:" + addrPublic + "]:8820", true},
		{secassess.AddrOrg, "10.0.0.5:8820", false},
		{secassess.AddrOrg, "169.254.169.254:80", true},
		{secassess.AddrOrg, "[fe80::1]:80", true},
		{secassess.AddrAllowedHost, addrPublic + ":443", false},
		{secassess.AddrAllowedHost, "0.0.0.0:443", true},
		{"bogus", "127.0.0.1:8820", true},
		{secassess.AddrOrg, "not-an-address", true},
	}
	for _, r := range rows {
		err := controlFor(r.class)(context.Background(), "tcp", r.address, nil)
		if (err != nil) != r.wantErr {
			t.Errorf("control(%s, %s) = %v, want error %v", r.class, r.address, err, r.wantErr)
		}
		if err != nil && !errors.Is(err, ErrAddressRefused) {
			t.Errorf("control(%s, %s) = %v, want ErrAddressRefused", r.class, r.address, err)
		}
	}
}

// TestProductionDialerRefusesBeforeAnyConnection runs the real NewDialer on
// literal addresses its class rule refuses: the rule fails first, so no socket
// is opened and no network is used.
func TestProductionDialerRefusesBeforeAnyConnection(t *testing.T) {
	rows := []struct {
		class, address string
	}{
		{"bogus", "127.0.0.1:1"},
		{secassess.AddrLoopback, addrPublic + ":1"},
		{secassess.AddrLoopback, "10.0.0.5:1"},
		{secassess.AddrOrg, "169.254.169.254:80"},
		{secassess.AddrOrg, "0.0.0.0:80"},
		{secassess.AddrAllowedHost, "224.0.0.1:80"},
		{secassess.AddrAllowedHost, "[fe80::1]:80"},
	}
	for _, r := range rows {
		c, err := NewDialer(r.class, nil).DialContext(context.Background(), "tcp", r.address)
		if c != nil {
			_ = c.Close()
			t.Errorf("%s %s: connected", r.class, r.address)
		}
		if !errors.Is(err, ErrAddressRefused) {
			t.Errorf("%s %s: err = %v, want ErrAddressRefused", r.class, r.address, err)
		}
	}
}
