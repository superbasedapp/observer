package secassess

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// MaxLaunchJSON is the most bytes of a .claude/launch.json read for
// candidates.
const MaxLaunchJSON = 256 << 10

// MaxLaunchTargetBytes is the longest target address (as Target.String() writes
// it) a launch accepts. ParseTarget takes up to 2048 bytes, as secdast's does,
// but the address stands in the prompt twice (the target line and the result
// example), and a prompt with every optional section at its cap and a longer
// address would pass the argument cap (MaxPromptBytes); TestPromptBudget holds
// the longest address to it.
const MaxLaunchTargetBytes = 512

// MaxTargets is the most local addresses one penetration test takes (for
// example the front end, the API and the admin app of one project). It is the
// ONE place the limit lives: the eligibility rules, the prompt, the plan (which
// hands it to the web form as max_targets) and the tests all read it, so the
// limit is changed here and nowhere else. It is a constant and not a setting on
// purpose: every address is also in the prompt, the helper's configuration and
// the confirmation the developer reads in full, and a setting would put a
// second number in each of them. TestPromptBudget holds the largest prompt of
// MaxTargets addresses to the prompt's pin.
const MaxTargets = 3

// MaxSeveralTargetBytes is the longest address (as Target.String() writes it) a
// run of several addresses accepts. Each address stands in the prompt twice (the
// list and its start line) and in the confirmation, so a longer one would pass
// the argument cap with the other sections at their caps; one address keeps its
// own, wider bound (MaxLaunchTargetBytes).
const MaxSeveralTargetBytes = 160

// MaxTargetNameRunes is the longest name of an address.
const MaxTargetNameRunes = 24

// TooManyTargetsWords says, in plain words, why a pen test takes at most
// MaxTargets addresses. The refusal of a longer list carries it, and the plan
// hands it to the form, so the person reads the reason at the point they try to
// add one more. The number in it is written from MaxTargets, so the words
// cannot disagree with the limit.
var TooManyTargetsWords = fmt.Sprintf("A pen test covers up to %s local addresses of one project (for example its front end, its API and its admin app). The limit is there because every address shares one time box and one request budget, so each extra address thins the testing of the others, and because you confirm every address by name before the run starts and the confirmation has to stay short enough to read in full. To test another address, run a second pen test for it.", numberWord(MaxTargets))

// numberWord writes a small count as an English word for the plain-words
// reasons; a count beyond the table is written in digits.
func numberWord(n int) string {
	words := []string{"no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"}
	if n >= 0 && n < len(words) {
		return words[n]
	}
	return strconv.Itoa(n)
}

// ErrNotLoopback is the refusal of a target whose host is not a loopback
// literal or "localhost".
var ErrNotLoopback = errors.New("secassess: the target must be localhost, 127.0.0.0/8 or ::1")

// Target is the one loopback address a pen test or red team exercise is
// scoped to.
//
// ParseTarget and LaunchCandidates are small standard-library copies of
// internal/secdast's rules of the same names. They are copies, not imports,
// because secdast belongs to the optional security.dast component and an
// import from a package that stays in the omit build breaks the component
// fence; secassesssvc's test pins the two against one shared case table.
type Target struct {
	// Scheme is "http" or "https".
	Scheme string
	// Host is "localhost", an IPv4 address in 127.0.0.0/8 or an IPv6
	// loopback address, lower case, without brackets.
	Host string
	// Port is the explicit port, decimal.
	Port string
	// Path is the page path, "/" when none was typed; RawQuery is kept and
	// the fragment dropped.
	Path     string
	RawQuery string
}

// isLoopbackHost reports whether host is "localhost" or a loopback IP
// literal. A name that merely resolves to 127.0.0.1 does not count.
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsValid() && a.Zone() == "" && a.IsLoopback()
}

// ParseTarget validates a typed URL: http or https, a loopback host, an
// explicit port, no user information.
func ParseTarget(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, errors.New("secassess: no target URL")
	}
	if len(raw) > 2048 {
		return Target{}, errors.New("secassess: the URL is over 2048 bytes")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Target{}, fmt.Errorf("secassess: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Target{}, fmt.Errorf("secassess: %q is not an http or https URL (type it as http://localhost:<port>/)", raw)
	}
	if u.Opaque != "" || u.Host == "" {
		return Target{}, fmt.Errorf("secassess: %q has no host", raw)
	}
	if u.User != nil {
		return Target{}, errors.New("secassess: a URL with user information is refused (no credential is ever sent)")
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, "%") || !isLoopbackHost(host) {
		return Target{}, fmt.Errorf("%w (got %q)", ErrNotLoopback, u.Hostname())
	}
	port := u.Port()
	if port == "" {
		return Target{}, fmt.Errorf("secassess: %q has no port: name the development server's port (for example http://localhost:3000/)", raw)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return Target{}, fmt.Errorf("secassess: %q is not a port", port)
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		return Target{}, fmt.Errorf("secassess: %q is not an absolute path", path)
	}
	return Target{Scheme: scheme, Host: host, Port: port, Path: path, RawQuery: u.RawQuery}, nil
}

// AddressInput is one address as the person typed it: the name they gave it
// ("" takes a default) and the URL.
type AddressInput struct {
	Name string
	URL  string
}

// NamedTarget is one address of a run with the name it is shown by.
type NamedTarget struct {
	Name   string
	Target Target
}

// DefaultTargetName is the name an address that has none gets: "address 1",
// "address 2" (the position, counted from 1).
func DefaultTargetName(position int) string {
	return "address " + strconv.Itoa(position)
}

// CleanTargetName makes a name safe to show, to store and to place in the
// prompt: letters, digits, space, dot, underscore and dash only, a single space
// between words, at most MaxTargetNameRunes characters. Anything else is
// dropped, not replaced; a name with nothing left is "".
func CleanTargetName(raw string) string {
	var b strings.Builder
	space := false
	n := 0
	for _, r := range raw {
		switch {
		case r == ' ' || r == '\t':
			space = b.Len() > 0
			continue
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			continue
		}
		if n >= MaxTargetNameRunes {
			break
		}
		if space {
			if n+1 >= MaxTargetNameRunes {
				break
			}
			b.WriteByte(' ')
			n++
			space = false
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// The typed refusals of ParseTargets.
var (
	// ErrTooManyTargets: more addresses than MaxTargets.
	ErrTooManyTargets = errors.New("secassess: more addresses than a pen test takes")
	// ErrTargetsConflict: two addresses share a port or a name, or they mix
	// loopback families.
	ErrTargetsConflict = errors.New("secassess: the addresses conflict")
)

// targetFamily is the loopback family of a host: "ipv6" for an IPv6 literal,
// "ipv4" for localhost and every IPv4 loopback address.
func targetFamily(host string) string {
	if strings.Contains(host, ":") {
		if a, err := netip.ParseAddr(host); err == nil && a.Unmap().Is4() {
			return "ipv4"
		}
		return "ipv6"
	}
	return "ipv4"
}

// ParseTargets validates a person's list of addresses: at least one and at most
// MaxTargets, each a loopback http(s) address with an explicit port (ParseTarget's
// rules), no two on the same port, all in one loopback family, and every name
// different. An address without a name takes its position's default. The first
// address is the primary: the one the single-address fields of a run, the
// finding's target and the retest keep reading. An error is ErrTooManyTargets,
// ErrTargetsConflict, or the first address's own parse error naming its
// position when there are several.
func ParseTargets(in []AddressInput) ([]NamedTarget, error) {
	if len(in) == 0 {
		return nil, errors.New("secassess: no target URL")
	}
	if len(in) > MaxTargets {
		return nil, fmt.Errorf("%w (%d, at most %d)", ErrTooManyTargets, len(in), MaxTargets)
	}
	out := make([]NamedTarget, 0, len(in))
	for i, a := range in {
		t, err := ParseTarget(a.URL)
		if err != nil {
			if len(in) > 1 {
				return nil, fmt.Errorf("address %d: %w", i+1, err)
			}
			return nil, err
		}
		if len(in) > 1 && len(t.String()) > MaxSeveralTargetBytes {
			return nil, fmt.Errorf("address %d: the address is over %d characters", i+1, MaxSeveralTargetBytes)
		}
		name := CleanTargetName(a.Name)
		if name == "" {
			name = DefaultTargetName(i + 1)
		}
		out = append(out, NamedTarget{Name: name, Target: t})
	}
	for i := range out {
		for j := range out[:i] {
			switch {
			case out[i].Target.Port == out[j].Target.Port:
				return nil, fmt.Errorf("%w: %s and %s are both on port %s", ErrTargetsConflict, out[j].Name, out[i].Name, out[i].Target.Port)
			case strings.EqualFold(out[i].Name, out[j].Name):
				return nil, fmt.Errorf("%w: two addresses are named %s", ErrTargetsConflict, out[i].Name)
			case targetFamily(out[i].Target.Host) != targetFamily(out[j].Target.Host):
				return nil, fmt.Errorf("%w: %s and %s use different loopback families (IPv4 and IPv6)", ErrTargetsConflict, out[j].Name, out[i].Name)
			}
		}
	}
	return out, nil
}

// ConfirmText is what the person confirms for a list of addresses: for one the
// address itself (as it always was), for several every address by name, in
// order: "frontend: http://localhost:3000/; API: http://localhost:4000/". The
// plan hands it to the form and the launch compares the echo with it, so a
// person confirms every address they saw.
func ConfirmText(ts []NamedTarget) string {
	if len(ts) == 1 {
		return ts[0].Target.String()
	}
	parts := make([]string, len(ts))
	for i, t := range ts {
		parts[i] = t.Name + ": " + t.Target.String()
	}
	return strings.Join(parts, "; ")
}

// TargetNames returns the names of the addresses, in order.
func TargetNames(ts []NamedTarget) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Name
	}
	return out
}

// PortNumber is the port as an int (ParseTarget guarantees it parses).
func (t Target) PortNumber() int {
	n, _ := strconv.Atoi(t.Port)
	return n
}

// Origin is scheme://host:port.
func (t Target) Origin() string {
	h := t.Host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	return t.Scheme + "://" + h + ":" + t.Port
}

// String is the page URL.
func (t Target) String() string {
	if t.RawQuery != "" {
		return t.Origin() + t.Path + "?" + t.RawQuery
	}
	return t.Origin() + t.Path
}

// Candidate is one dev server URL the developer may pick (from a project's
// dev-server files, never a remote host).
type Candidate struct {
	URL  string `json:"url"`
	Name string `json:"name,omitempty"`
	// Source names the file kind the candidate came from (the StartSource*
	// values); LaunchCandidates leaves it empty.
	Source string `json:"source,omitempty"`
}

type launchFile struct {
	Configurations []struct {
		Name string          `json:"name"`
		Port json.RawMessage `json:"port"`
		URL  string          `json:"url"`
	} `json:"configurations"`
}

// LaunchCandidates reads .claude/launch.json bytes: a configuration's url when
// it is a loopback URL with a port, else http://localhost:<port>/. Anything
// malformed is skipped; nothing is resolved or dialed here.
func LaunchCandidates(data []byte) []Candidate {
	if len(data) == 0 || len(data) > MaxLaunchJSON {
		return nil
	}
	var lf launchFile
	if json.Unmarshal(data, &lf) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Candidate
	add := func(u, name string) {
		t, err := ParseTarget(u)
		if err != nil || seen[t.String()] {
			return
		}
		seen[t.String()] = true
		out = append(out, Candidate{URL: t.String(), Name: clean(name, 80)})
	}
	for _, c := range lf.Configurations {
		if c.URL != "" {
			add(c.URL, c.Name)
			continue
		}
		if p, ok := launchPort(c.Port); ok {
			add("http://localhost:"+strconv.Itoa(p)+"/", c.Name)
		}
	}
	return out
}

// launchPort accepts a JSON number or a numeric string.
func launchPort(raw json.RawMessage) (int, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var n int
	if json.Unmarshal(raw, &n) != nil {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return 0, false
		}
		v, err := strconv.Atoi(s)
		if err != nil {
			return 0, false
		}
		n = v
	}
	return n, n >= 1 && n <= 65535
}
