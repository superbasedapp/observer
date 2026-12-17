package secsurface

import (
	"net"
	"net/netip"

	"github.com/marmutapp/superbased-observer/internal/ipclass"
)

// extraRefused are ranges internal/ipclass calls public that are still never
// a web host on the internet.
var extraRefused = []struct {
	prefix netip.Prefix
	reason string
}{
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved address"},
	{netip.MustParsePrefix("fec0::/10"), "site-local address"},
	{netip.MustParsePrefix("100::/64"), "discard address"},
}

// Refusal says why an address must never be connected to, or "" when it
// may be. Private, loopback, link-local, cloud metadata, carrier-NAT,
// unique-local, unspecified, multicast and reserved addresses are refused,
// also when carried inside an IPv6 form (NAT64, 6to4, Teredo, IPv4-mapped).
// There is no switch that turns this off.
func Refusal(a netip.Addr) string {
	if !a.IsValid() {
		return "not an address"
	}
	a = a.Unmap()
	for _, r := range extraRefused {
		if r.prefix.Contains(a) {
			return r.reason
		}
	}
	if k := ipclass.Detail(net.IP(a.AsSlice())); k != ipclass.KindPublic {
		return k.String() + " address"
	}
	return ""
}
