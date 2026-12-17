package secassessapi

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Base is the address the test sends to: a loopback host with a port, and an
// optional path prefix.
type Base struct {
	// Origin is "http://host:port", the form the sender dials.
	Origin string `json:"origin"`
	// Host is the host as typed (localhost, an address in 127.0.0.0/8, or ::1) and
	// Port its port.
	Host string `json:"host"`
	Port int    `json:"port"`
	// Prefix is the path in front of every path of the file ("" none), without a
	// trailing slash.
	Prefix string `json:"prefix,omitempty"`
}

var prefixOK = regexp.MustCompile(`^[A-Za-z0-9._~/%-]*$`)

// ParseBase checks a base address. Only a loopback address with a port is
// accepted, over plain http: the test sends requests to the person's own
// machine and nowhere else. Every refusal says why in plain words.
func ParseBase(s string) (Base, *Refusal) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Base{}, &Refusal{CodeBaseBad, "Give the base address of the app, such as http://127.0.0.1:8080."}
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return Base{}, &Refusal{CodeBaseBad, "The base address is not an address. Write it like http://127.0.0.1:8080."}
	}
	switch {
	case u.User != nil:
		return Base{}, &Refusal{CodeBaseBad, "The base address must not hold a name or a password."}
	case u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
		return Base{}, &Refusal{CodeBaseBad, "The base address must not hold a query or a fragment. Leave them out."}
	case u.Scheme != "http":
		return Base{}, &Refusal{CodeBaseBad, "The base address must start with http://. The test sends to this machine only and does not use https."}
	}
	host := u.Hostname()
	if strings.Contains(host, "%") {
		return Base{}, &Refusal{CodeNotLoopback, "A scoped address (with a % zone) is not accepted. Use localhost, 127.0.0.1 or ::1."}
	}
	if !loopbackHost(host) {
		return Base{}, &Refusal{CodeNotLoopback, "The base address must be on this machine: use localhost, 127.0.0.1 or ::1. " + clip(oneLine(host), 40) + " is not."}
	}
	ps := u.Port()
	if ps == "" {
		return Base{}, &Refusal{CodeBaseNoPort, "The base address needs a port, such as http://127.0.0.1:8080."}
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port < 1 || port > 65535 {
		return Base{}, &Refusal{CodeBaseBad, "The port of the base address is not a port number from 1 to 65535."}
	}
	prefix := strings.TrimRight(u.EscapedPath(), "/")
	if prefix != "" && (!strings.HasPrefix(prefix, "/") || !prefixOK.MatchString(prefix) || len(prefix) > 120 || strings.Contains(prefix, "//")) {
		return Base{}, &Refusal{CodeBaseBad, "The path after the port holds a character the test does not send. Leave it out or keep to letters, digits and . _ - ~ /."}
	}
	hostPort := host + ":" + ps
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]:" + ps
	}
	return Base{Origin: "http://" + hostPort, Host: host, Port: port, Prefix: prefix}, nil
}

// RefuseOwnPort refuses a base whose port is one Observer itself listens on (own:
// the dashboard, the proxy and the other listeners of the daemon). The test sends
// from inside the daemon, from loopback, with no browser and no cookie, so aimed
// at one of those ports it would be Observer testing itself with its own
// context. nil when the port is not one of them.
func RefuseOwnPort(b Base, own []int) *Refusal {
	for _, p := range own {
		if p == b.Port {
			return &Refusal{CodeBaseObserver, "Port " + strconv.Itoa(b.Port) + " is one Observer itself listens on (its dashboard, its proxy or another part of it), so that address is not your app. Give the address your app's own server uses, such as http://127.0.0.1:8080."}
		}
	}
	return nil
}

// loopbackHost reports whether host is localhost, an address in 127.0.0.0/8 or ::1.
func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return false
	}
	if ip.Is4() {
		return ip.As4()[0] == 127
	}
	return ip == netip.IPv6Loopback()
}

// Label is the base as shown: the origin and the prefix, nothing else.
func (b Base) Label() string { return b.Origin + b.Prefix }
