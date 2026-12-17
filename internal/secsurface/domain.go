package secsurface

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// ComponentID is the component this package belongs to.
const ComponentID = "security.surface"

// The size limits of what a person can add.
const (
	// MaxDomains is the most domains one machine keeps.
	MaxDomains = 50
	// MaxHosts is the most hosts one domain keeps (entered and found).
	MaxHosts = 200
	// maxName is the DNS limit on a whole name.
	maxName = 253
)

// The refusals a name can get, in plain words.
var (
	ErrBadName      = errors.New("not a valid host name")
	ErrPublicSuffix = errors.New("this is a public suffix (a name anyone can register under, like com or github.io): add the name you own under it")
	ErrNotPublic    = errors.New("this name is never public (localhost, .local, .internal and similar): only public names can be checked")
	ErrNotInDomain  = errors.New("the host is not the domain or a name under it")
)

// neverPublic are the names and suffixes that never resolve on the public
// internet. A host under them is refused before any lookup.
var neverPublic = []string{"localhost", "local", "internal", "home.arpa", "arpa", "lan", "intranet", "corp", "invalid"}

// NormalizeName lowercases s, drops one trailing dot and checks it is a DNS
// host name with at least two labels (letters, digits and hyphens). An
// address, a URL, a port or a wildcard is refused.
func NormalizeName(s string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(s))
	n = strings.TrimSuffix(n, ".")
	if n == "" || len(n) > maxName {
		return "", ErrBadName
	}
	if _, err := netip.ParseAddr(strings.Trim(n, "[]")); err == nil {
		return "", fmt.Errorf("%w: enter a name, not an address", ErrBadName)
	}
	labels := strings.Split(n, ".")
	if len(labels) < 2 {
		return "", ErrBadName
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", ErrBadName
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", ErrBadName
			}
		}
	}
	for _, s := range neverPublic {
		if n == s || strings.HasSuffix(n, "."+s) {
			return "", ErrNotPublic
		}
	}
	return n, nil
}

// ValidateDomain normalizes a domain the person adds and refuses a public
// suffix: com, co.uk and github.io cannot be proved by one owner.
func ValidateDomain(s string) (string, error) {
	n, err := NormalizeName(s)
	if err != nil {
		return "", err
	}
	if suffix, _ := publicsuffix.PublicSuffix(n); suffix == n {
		return "", ErrPublicSuffix
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(n); err != nil {
		return "", ErrPublicSuffix
	}
	return n, nil
}

// InDomain reports whether host is domain or a name under it.
func InDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// ValidateHost normalizes a host the person enters for domain.
func ValidateHost(s, domain string) (string, error) {
	n, err := NormalizeName(s)
	if err != nil {
		return "", err
	}
	if !InDomain(n, domain) {
		return "", ErrNotInDomain
	}
	return n, nil
}

// Domain is one domain the person added: its proof and its hosts.
type Domain struct {
	// Name is the normalized domain.
	Name string `json:"name"`
	// Method is how ownership is proved (MethodDNS or MethodFile).
	Method Method `json:"method"`
	// Token is the random value the proof must carry.
	Token string `json:"token"`
	// Hosts are the names the person entered (always including Name),
	// sorted.
	Hosts []string `json:"hosts"`
	// Ticked are the hosts the person ticked for checking, a subset of
	// Hosts, sorted.
	Ticked []string `json:"ticked"`
}

// Ticks reports whether host is ticked.
func (d Domain) Ticks(host string) bool {
	i := sort.SearchStrings(d.Ticked, host)
	return i < len(d.Ticked) && d.Ticked[i] == host
}

// AddHost adds host (validated) to d, ticked when tick is set, and keeps the
// lists sorted and within MaxHosts.
func (d *Domain) AddHost(host string, tick bool) error {
	h, err := ValidateHost(host, d.Name)
	if err != nil {
		return err
	}
	if !contains(d.Hosts, h) {
		if len(d.Hosts) >= MaxHosts {
			return fmt.Errorf("a domain keeps at most %d hosts", MaxHosts)
		}
		d.Hosts = insertSorted(d.Hosts, h)
	}
	if tick && !contains(d.Ticked, h) {
		d.Ticked = insertSorted(d.Ticked, h)
	}
	if !tick {
		d.Ticked = remove(d.Ticked, h)
	}
	return nil
}

// RemoveHost removes host from d. The domain name itself stays.
func (d *Domain) RemoveHost(host string) {
	if host == d.Name {
		d.Ticked = remove(d.Ticked, host)
		return
	}
	d.Hosts = remove(d.Hosts, host)
	d.Ticked = remove(d.Ticked, host)
}

func contains(s []string, v string) bool {
	i := sort.SearchStrings(s, v)
	return i < len(s) && s[i] == v
}

func insertSorted(s []string, v string) []string {
	s = append(s, v)
	sort.Strings(s)
	return s
}

func remove(s []string, v string) []string {
	out := s[:0:0]
	for _, x := range s {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}
