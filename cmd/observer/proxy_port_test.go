package main

import (
	"os"
	"strings"
	"testing"
)

// TestEffectiveProxyPort pins U-05: the port the daemon binds and the port the
// dashboard reports (sidebar footer, Setup route writers) come from one rule,
// so `observer start --port N` is reported as N, not [proxy].port.
func TestEffectiveProxyPort(t *testing.T) {
	cases := []struct {
		name             string
		configured, flag int
		want             int
	}{
		{"no override uses config", 8820, 0, 8820},
		{"override wins", 8820, 18820, 18820},
		{"negative override ignored", 8820, -1, 8820},
		{"zero config with override", 0, 18820, 18820},
	}
	for _, c := range cases {
		if got := effectiveProxyPort(c.configured, c.flag); got != c.want {
			t.Errorf("%s: effectiveProxyPort(%d, %d) = %d, want %d", c.name, c.configured, c.flag, got, c.want)
		}
	}
}

// TestLLMRTProxyPort (ES-4) pins the one rule for the port the LLM red team's
// app lane target may name: the port of the address the proxy is bound to
// (start.go reads it with proxyPortFromAddr), and 0 when nothing binds it (the
// proxy loop is off, or the address has no usable port). The core refuses a plan
// for 0, so each 0 row fails closed.
func TestLLMRTProxyPort(t *testing.T) {
	cases := []struct {
		name   string
		loopOn bool
		addr   string
		want   int
	}{
		{"loop on, bound address", true, "127.0.0.1:36203", 36203},
		{"loop on, IPv6 bound address", true, "[::1]:8820", 8820},
		{"loop on, default port", true, "127.0.0.1:8820", 8820},
		{"loop off, bound address", false, "127.0.0.1:36203", 0},
		{"loop off, default port", false, "127.0.0.1:8820", 0},
		{"loop on, no port", true, "127.0.0.1", 0},
		{"loop on, empty address", true, "", 0},
		{"loop on, port zero", true, "127.0.0.1:0", 0},
		{"loop on, port out of range", true, "127.0.0.1:70000", 0},
		{"loop on, port not a number", true, "127.0.0.1:http", 0},
	}
	for _, c := range cases {
		bound, _ := proxyPortFromAddr(c.addr)
		if got := llmrtProxyPort(c.loopOn, bound); got != c.want {
			t.Errorf("%s: llmrtProxyPort(%v, port of %q = %d) = %d, want %d", c.name, c.loopOn, c.addr, bound, got, c.want)
		}
	}
	// A port that is not usable is refused whatever produced it.
	for _, bound := range []int{0, -1, 65536, 70000} {
		if got := llmrtProxyPort(true, bound); got != 0 {
			t.Errorf("llmrtProxyPort(true, %d) = %d, want 0", bound, got)
		}
	}
}

// TestStartNamesTheBoundProxyPortToTheDashboard (ES-1) pins where start.go gets
// the port the dashboard hands the LLM red team and the Setup route writers: the
// address the proxy is bound to (the one buildProxy returned), never a second
// derivation from the dashboard block's own config load, which a [proxy].port
// change after the bind would leave naming a port this daemon does not bind.
// The proxy loop gate is the one loopAllowed(comps, "proxy") the gated group
// starts the loop by.
func TestStartNamesTheBoundProxyPortToTheDashboard(t *testing.T) {
	raw, err := os.ReadFile("start.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, want := range []string{
		"proxyPort, _ := proxyPortFromAddr(addr)",
		`ProxyPort: llmrtProxyPort(loopAllowed(comps, "proxy"), proxyPort)`,
		"opts.ProxyPort = proxyPort",
	} {
		if strings.Count(src, want) != 1 {
			t.Errorf("start.go must hold %q exactly once", want)
		}
	}
	if strings.Contains(src, "effectiveProxyPort(") {
		t.Error("start.go derives the dashboard's proxy port from config again (effectiveProxyPort); it must use the bound address")
	}
}
