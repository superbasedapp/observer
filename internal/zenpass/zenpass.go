package zenpass

import (
	"encoding/base64"
	"strconv"
	"strings"
)

// Host is one destination the pass-through may open a tunnel to.
type Host struct {
	// Name is the host name, lower case, no trailing dot.
	Name string
	// Port is the only port the tunnel may reach.
	Port int
	// Call says a tunnel to this host carries Zen model requests and is
	// recorded as a free Zen call; the catalogue host is passed through but
	// not recorded.
	Call bool
	// Why grounds the row.
	Why string
}

// Hosts is the pass-through table. Grounded 2026-12-02: OpenCode 2.4.3 with no
// key and HTTPS_PROXY set opened CONNECT tunnels to exactly these two hosts
// for `opencode run -m opencode/big-pickle` (models.opencode.ai for the model
// catalogue, opencode.ai for /zen/v1).
var Hosts = []Host{
	{Name: "opencode.ai", Port: 443, Call: true, Why: "the Zen API (https://opencode.ai/zen/v1), the same host as the proxy's opencode-zen lane"},
	{Name: "models.opencode.ai", Port: 443, Why: "OpenCode's model catalogue, read at start"},
}

// Lane is the lane name a recorded free call carries, the same as the keyed
// route's proxy lane (config.OpenCodeZenLane), so both read as Zen.
const Lane = "opencode-zen"

// Provider is the provider a recorded free call names.
const Provider = "opencode"

// StopReason marks a recorded call as passed through unopened: Observer saw
// the connection, not the request.
const StopReason = "pass_through"

// UnknownModel is the model a recorded call names when the launch named none
// (OpenCode then picks its own default, which Observer cannot see).
const UnknownModel = "unknown"

// Allow reports the table row for a CONNECT target ("host:port"). Only an
// exact name and port match is allowed: no IP literal, no other port, no
// suffix match.
func Allow(authority string) (Host, bool) {
	i := strings.LastIndexByte(authority, ':')
	if i <= 0 {
		return Host{}, false
	}
	name := strings.TrimSuffix(strings.ToLower(authority[:i]), ".")
	port, err := strconv.Atoi(authority[i+1:])
	if err != nil {
		return Host{}, false
	}
	for _, h := range Hosts {
		if h.Name == name && h.Port == port {
			return h, true
		}
	}
	return Host{}, false
}

// KeyFacts are what a launch knows about a Zen key, each read by the caller
// from the place OpenCode reads it.
type KeyFacts struct {
	// Env is OPENCODE_API_KEY in the launch's environment.
	Env string
	// Connection says OpenCode's auth.json holds an entry for the opencode
	// provider (a key saved by `opencode auth login`).
	Connection bool
	// ConfigKeys are the provider.opencode.options.apiKey values of the
	// launch's config layers (files and OPENCODE_CONFIG_CONTENT).
	ConfigKeys []string
}

// publicKey is the placeholder OpenCode itself sets when no key is
// configured.
const publicKey = "public"

// Keyed applies OpenCode's own rule (2.4.3, read from the binary on
// 2026-12-02: `Boolean(process.env.OPENCODE_API_KEY || connection ||
// settings.apiKey && settings.apiKey !== "public")`): a Zen key is
// configured when any of the three holds. It returns which one.
func Keyed(f KeyFacts) (bool, string) {
	if strings.TrimSpace(f.Env) != "" {
		return true, "OPENCODE_API_KEY is set"
	}
	if f.Connection {
		return true, "OpenCode's auth.json holds a key for the opencode provider"
	}
	for _, k := range f.ConfigKeys {
		if k = strings.TrimSpace(k); k != "" && k != publicKey {
			return true, "an OpenCode config sets provider.opencode.options.apiKey"
		}
	}
	return false, ""
}

// labelMax bounds a label.
const labelMax = 96

// Label is the proxy user name the launcher writes for a model: the model
// without its "opencode/" provider prefix, or UnknownModel. Only letters,
// digits and "._-:" are kept, so the label is safe in a URL's user part and
// in a record.
func Label(model string) string {
	m := strings.TrimPrefix(strings.TrimSpace(model), Provider+"/")
	var b strings.Builder
	for _, c := range m {
		if b.Len() >= labelMax {
			break
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == ':' {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return UnknownModel
	}
	return b.String()
}

// ParseProxyAuth reads a Proxy-Authorization header (Basic): the label the
// launcher wrote as the user name (UnknownModel when absent or not a label)
// and the password ("" when none).
func ParseProxyAuth(header string) (label, password string) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "basic") {
		return UnknownModel, ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return UnknownModel, ""
	}
	user, pass, _ := strings.Cut(string(raw), ":")
	if l := Label(user); l == user {
		return l, pass
	}
	return UnknownModel, pass
}

// NoProxy is the NO_PROXY a host launch adds beside HTTPS_PROXY: this machine
// and the other hosts OpenCode may call (providerHosts: the provider API hosts
// a caller passes, plus the package and catalogue hosts below), so only Zen
// goes through the pass-through and the rest stays direct as before. A box
// has no other network, so it needs none. existing is the caller's NO_PROXY,
// kept first.
func NoProxy(existing string, providerHosts []string) string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" || seen[strings.ToLower(h)] {
			return
		}
		seen[strings.ToLower(h)] = true
		out = append(out, h)
	}
	for _, h := range strings.Split(existing, ",") {
		add(h)
	}
	for _, h := range []string{"127.0.0.1", "localhost", "::1"} {
		add(h)
	}
	for _, h := range providerHosts {
		add(h)
	}
	for _, h := range directHosts {
		add(h)
	}
	return strings.Join(out, ",")
}

// directHosts are the non-provider hosts OpenCode is known to call on a host
// launch: npm for provider packages and models.dev for the open catalogue.
var directHosts = []string{"registry.npmjs.org", "models.dev"}
