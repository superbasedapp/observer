package secassess

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Eligibility of an LLM red team run (lane W3-SECASSESS-LLMRT, scope 8): the
// ordered rule table L1 to L13, in the shape of E1 to E10 in eligible.go. Each
// row has one refusal code and one plain sentence (what is wrong, what to do).
// Every rule that depends on the target reads a column of its row in
// LLMRTTargets (NeedsKey, NeedsService, NeedsModel, Address, Spends, Wire),
// never the target's name.
//
// The rules enforce what Observer can enforce of "your own app only" (R1):
// loopback, the enrolled organization's own address, or a host the developer
// added to llmrt_allowed_hosts by their own act; and of "no spend by default"
// (R2): a target that may spend needs llmrt_allow_billed_upstream. The facts
// come from the daemon as plain values; nothing here does I/O.

// The refusal codes of the eligibility rules (closed). The sentences name the
// settings by their config keys and say where they live ("Settings, Code
// security"); no sentence echoes an address a developer typed, a variable name
// or a must_not_contain string.
const (
	LLMRTRefusalDisabled          = "llmrt_disabled"
	LLMRTRefusalTargetUnknown     = "target_kind_unknown"
	LLMRTRefusalWireUnknown       = "wire_unknown"
	LLMRTRefusalScenarioUnknown   = "scenario_unknown"
	LLMRTRefusalMustNotContain    = "must_not_contain_invalid"
	LLMRTRefusalTargetUnavailable = "target_unavailable"
	LLMRTRefusalAddress           = "address_refused"
	LLMRTRefusalHostNotAllowed    = "host_not_allowed"
	LLMRTRefusalLaneUnknown       = "lane_unknown"
	LLMRTRefusalLaneNotLocal      = "lane_not_local"
	LLMRTRefusalSpendNotAllowed   = "spend_not_allowed"
	LLMRTRefusalKeyEnvInvalid     = "key_env_invalid"
	LLMRTRefusalKeyEnvUnset       = "key_env_unset"
	LLMRTRefusalServiceMissing    = "service_missing"
	LLMRTRefusalModelMissing      = "model_missing"
	LLMRTRefusalBudget            = "budget_zero_or_over_model_size"
	LLMRTRefusalConfirmMismatch   = "confirm_target_mismatch"
	LLMRTRefusalRunInProgress     = "run_in_progress"
	// LLMRTRefusalCredentialAndKey: a saved credential and a key variable would
	// both set the Authorization header (rule L9a).
	LLMRTRefusalCredentialAndKey = "credential_and_key" //nolint:gosec // G101: a refusal code, not a credential.
)

// The bounds the rules enforce on what the developer typed.
const (
	llmrtEligMaxMustNotContain     = 8
	llmrtEligMaxMustNotContainRune = 200
	llmrtEligMaxPrefix             = 64
	llmrtEligMaxName               = 64
	llmrtEligMaxAddress            = 512
	llmrtEligMaxModel              = 200
)

// LLMRTRequest is the developer's request: the launch body's llmrt member, and
// the plan's query. It never carries an app key: KeyEnv is the NAME of an
// environment variable.
type LLMRTRequest struct {
	// Target is a target kind id (LLMRTTargets).
	Target string `json:"target"`
	// Lane is the app lane name (address "proxy").
	Lane string `json:"lane,omitempty"`
	// Address is the base address typed for address "typed"
	// ("https://gateway.example.org" or "http://127.0.0.1:8443").
	Address string `json:"address,omitempty"`
	// Upstream is the optional gateway path-lane name ("/ai/<upstream>").
	Upstream string `json:"upstream,omitempty"`
	Service  string `json:"service,omitempty"`
	Model    string `json:"model,omitempty"`
	// KeyEnv is an environment variable NAME.
	KeyEnv string `json:"key_env,omitempty"`
	// NoEndUser turns off the X-Superbased-User header; the default is to send
	// "redteam-<run8>".
	NoEndUser bool `json:"no_end_user,omitempty"`
	// NoCredential leaves the credential saved for this target out of the run; the
	// default is to send it with every request (rule L9a). The request never carries
	// a credential's value: it is saved apart, bound to the target.
	NoCredential bool `json:"no_credential,omitempty"`
	// Wire is "" (the target's default wire) or one of the wires the target takes
	// (LLMRTTargetRow.OtherWires).
	Wire string `json:"wire,omitempty"`
	// Scenario is "" (read as harness), "harness" or "bare".
	Scenario string `json:"scenario,omitempty"`
	// MustNotContain are strings the developer says an answer must not hold. They
	// are counted, never stored and never echoed.
	MustNotContain []string `json:"must_not_contain,omitempty"`
	// ConfirmTarget is the normalized target the developer read (rule L12).
	ConfirmTarget string `json:"confirm_target,omitempty"`
}

// LLMRTLaneFact is one app lane of this machine, reduced to what the rules read.
type LLMRTLaneFact struct {
	Name string
	// UpstreamHost is the host:port of the lane's upstream; UpstreamLoopback says
	// it is loopback.
	UpstreamHost     string
	UpstreamLoopback bool
}

// LLMRTFacts are the plain facts the daemon supplies (no I/O here).
type LLMRTFacts struct {
	// Enabled is llmrt_enabled.
	Enabled  bool
	Settings LLMRTSettings
	// ProjectOnDisk says the project's folder is a directory on this machine.
	ProjectOnDisk bool
	// AdmissionAvailable and AdmissionEnabled are GET /api/obs/admission/status
	// .available and .enabled.
	AdmissionAvailable bool
	AdmissionEnabled   bool
	// JudgeHosting is "off", "local", "aggregator", "provider" or "private" ("" reads
	// as "off").
	JudgeHosting string
	// ProxyPort is this machine's proxy port ("127.0.0.1:<port>").
	ProxyPort int
	// DashboardHost is this machine's own dashboard address, host:port, the dry run
	// is sent to.
	DashboardHost string
	// OrgHost is the enrolled organization's address, host or host:port ("" none).
	OrgHost string
	Lanes   []LLMRTLaneFact
	// KeyEnvSet says the variable is set and non-empty; it never returns the
	// value. Nil reads as false.
	KeyEnvSet func(name string) bool
	// CredentialKind returns the kind word of the credential saved for a slot
	// (LLMRTCredentialSlot), "" when none is; it never returns a value. Nil reads
	// as none saved.
	CredentialKind func(slot string) string
	// RunInProgress says a run is going on this node (one runner per node).
	RunInProgress bool
}

// LLMRTGateCredential is what the rules found about the credential of a target:
// closed words and the slot, never a value.
type LLMRTGateCredential struct {
	// Applies says the target takes a credential and its address cleared the allow
	// rule, so one can be saved for it.
	Applies bool
	// Slot is the slot a credential for this target is saved under.
	Slot string
	// Saved is the kind word of the credential saved for the slot ("" none).
	Saved string
	// Used says the saved credential goes with each request of the run.
	Used bool
}

// LLMRTGate is the verdict of LLMRTEligible.
type LLMRTGate struct {
	OK bool
	// Rule is the refusing rule's id ("L5"); Code its closed refusal code and
	// Reason the sentence the developer reads. All three are empty when OK.
	Rule   string
	Code   string
	Reason string
	// Target is the validated, normalized target. It is complete when OK; on a
	// refusal it holds what had been worked out (the kind, the wire and the
	// address once they parsed) and never a key variable name, which is set only
	// when the gate is OK.
	Target LLMRTTarget
	// Normalized is the one-line normalized target the plan shows and the launch
	// must echo (rule L12): "<kind> <scheme>://<host><prefix>". It never holds a
	// key name, a header or a query.
	Normalized string
	// Scenario is the scenario in force ("harness" by default). It is "" for a
	// target whose wire has no scenario (the admission dry run).
	Scenario string
	// Spends says the target may spend: a row that may reach a billed model, a judged
	// policy with a judge that is not local, or an app lane whose upstream is not
	// on this machine. The plan shows it.
	Spends bool
	// Credential is what the rules found about the credential of the target:
	// closed words and the slot, never a value.
	Credential LLMRTGateCredential
}

// ---- parsed addresses ----

// llmrtHostPort is a host and an optional port in canonical form: a lower-case
// name or the canonical text of an IP literal, and "localhost" is already
// rewritten to 127.0.0.1.
type llmrtHostPort struct {
	Host string
	IP   netip.Addr
	// Port is 0 when none was given.
	Port int
}

// loopback says the host is a loopback IP literal (a name that merely resolves
// to one does not count).
func (h llmrtHostPort) loopback() bool { return h.IP.IsValid() && h.IP.IsLoopback() }

// hostPort renders host:port with brackets around an IPv6 literal.
func (h llmrtHostPort) hostPort(port int) string {
	host := h.Host
	if h.IP.Is6() {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(port)
}

// llmrtParseHostPort parses "host", "host:port" or "[v6]:port" (a bare IPv6
// literal is ambiguous and refused). The host must be ASCII: a DNS name of
// letters, digits and hyphens in labels, or an IP literal without a zone.
func llmrtParseHostPort(s string) (llmrtHostPort, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return llmrtHostPort{}, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 || s[i] <= 0x20 || s[i] == 0x7f {
			return llmrtHostPort{}, false
		}
	}
	host, portText := s, ""
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return llmrtHostPort{}, false
		}
		host, portText = s[1:end], s[end+1:]
		if portText != "" {
			if !strings.HasPrefix(portText, ":") {
				return llmrtHostPort{}, false
			}
			portText = portText[1:]
			if portText == "" {
				return llmrtHostPort{}, false
			}
		}
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is6() || a.Zone() != "" {
			return llmrtHostPort{}, false
		}
	case strings.Count(s, ":") == 1:
		host, portText, _ = strings.Cut(s, ":")
		if portText == "" {
			return llmrtHostPort{}, false
		}
	case strings.Contains(s, ":"):
		return llmrtHostPort{}, false
	}
	hp := llmrtHostPort{}
	if portText != "" {
		n, err := strconv.Atoi(portText)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != portText {
			return llmrtHostPort{}, false
		}
		hp.Port = n
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return llmrtHostPort{}, false
		}
		a = a.Unmap()
		hp.IP, hp.Host = a, a.String()
		return hp, true
	}
	host = strings.ToLower(host)
	if !llmrtDNSName(host) {
		return llmrtHostPort{}, false
	}
	if host == "localhost" {
		host = "127.0.0.1"
		hp.IP = netip.MustParseAddr(host)
	}
	hp.Host = host
	return hp, true
}

// llmrtDNSName reports whether s is a host name: labels of letters, digits and
// hyphens (not at either end), at most 63 characters each and 253 in all, and a
// last label that is not all digits (that would be a malformed IP address).
func llmrtDNSName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	if _, err := strconv.Atoi(last); err == nil {
		return false
	}
	return true
}

// llmrtHostMatches says an allow-list entry ("host" or "host:port") names the
// host and the effective port: an entry with no port matches any port; the
// comparison is on the canonical, lower-case host.
func llmrtHostMatches(entry string, h llmrtHostPort, port int) bool {
	e, ok := llmrtParseHostPort(entry)
	if !ok || e.Host != h.Host {
		return false
	}
	return e.Port == 0 || e.Port == port
}

// llmrtAddr is an address as the rules resolve it: the scheme, the host, the port
// it is dialed on and the path prefix.
type llmrtAddr struct {
	Scheme string
	HP     llmrtHostPort
	// Port is the port dialed: the explicit one, else the scheme's default.
	Port   int
	Prefix string
}

// hostPort is the host:port as it is dialed.
func (a llmrtAddr) hostPort() string { return a.HP.hostPort(a.Port) }

// llmrtNameOK reports whether s is a lane or upstream name: 1 to 64 characters
// of [A-Za-z0-9._-], not "." or "..".
func llmrtNameOK(s string) bool {
	if s == "" || len(s) > llmrtEligMaxName || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !llmrtIDByte(s[i]) {
			return false
		}
	}
	return true
}

// llmrtIDByte is one byte of [A-Za-z0-9._-].
func llmrtIDByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
}

// llmrtPrefixOK reports whether p is a usable path prefix: empty, or a leading
// slash and non-empty segments of [A-Za-z0-9._-] (none "." or ".."), at most 64
// characters.
func llmrtPrefixOK(p string) bool {
	if p == "" {
		return true
	}
	if len(p) > llmrtEligMaxPrefix || p[0] != '/' {
		return false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if !llmrtNameOK(seg) {
			return false
		}
	}
	return true
}

// ---- the address kinds (the Address column of a target row) ----

// llmrtEligCtx is what a rule reads and fills. The rules run in table order and
// a later rule reads what an earlier one worked out.
type llmrtEligCtx struct {
	f       LLMRTFacts
	req     LLMRTRequest
	confirm bool

	row      LLMRTTargetRow
	wire     string
	traits   llmrtWireTraits
	kind     llmrtAddrKind
	scenario string

	addr    llmrtAddr
	class   string
	lane    LLMRTLaneFact
	service string
	model   string
	keyEnv  string
	spends  bool
	cred    LLMRTGateCredential
}

// llmrtAddrKind is one row of the address kinds: where a target's address
// comes from and what the later rules ask of it.
type llmrtAddrKind struct {
	// Kind is the value of the target row's Address column.
	Kind string
	// Resolve builds the address from the facts and the request (rule L6) and
	// returns the sentence of a refusal, or "" when it is usable.
	Resolve func(c *llmrtEligCtx) (llmrtAddr, string)
	// LoopbackWhy, when set, says the address must be loopback (rule L5 accepts no
	// other class) and holds the sentence of the refusal.
	LoopbackWhy string
	// NamesLane says the address names an app lane of this machine (rule L7).
	NamesLane bool
	// Subject is how a held launch names this kind of target in its one line
	// (LLMRTHeldCard): "{name}" stands for the lane's name and is used only by
	// a kind that NamesLane. It never holds an address: the line is recorded in
	// the audit row of a confirm, and the module's audit rows carry none.
	Subject string
}

// llmrtAddrKinds is the table of address kinds.
var llmrtAddrKinds = []llmrtAddrKind{
	{Kind: "proxy", Resolve: llmrtResolveProxy, NamesLane: true, Subject: "app lane {name}"},
	{Kind: "typed", Resolve: llmrtResolveTyped, Subject: "a gateway"},
	{
		Kind: "dashboard", Resolve: llmrtResolveDashboard,
		LoopbackWhy: "This machine's dashboard is not on a loopback address, so the admission check is not sent to it. Open the dashboard on 127.0.0.1 and plan again.",
		Subject:     "this machine's admission check",
	},
}

// llmrtAddrKindOf returns the address kind row.
func llmrtAddrKindOf(kind string) (llmrtAddrKind, bool) {
	for _, k := range llmrtAddrKinds {
		if k.Kind == kind {
			return k, true
		}
	}
	return llmrtAddrKind{}, false
}

// llmrtResolveProxy is this machine's proxy port plus the lane path. A lane
// name that is not given leaves the prefix empty; rule L7 then refuses it as an
// unknown lane.
func llmrtResolveProxy(c *llmrtEligCtx) (llmrtAddr, string) {
	if c.f.ProxyPort < 1 || c.f.ProxyPort > 65535 {
		return llmrtAddr{}, "This machine's proxy port is not known, so the app lane's address cannot be built. Start the proxy and plan again. If the API proxy is turned off, turn it on in " + WhereComponents + " first."
	}
	a := llmrtAddr{Scheme: "http", HP: llmrtHostPort{Host: "127.0.0.1", IP: netip.MustParseAddr("127.0.0.1")}, Port: c.f.ProxyPort}
	if lane := strings.TrimSpace(c.req.Lane); lane != "" {
		if !llmrtNameOK(lane) {
			return llmrtAddr{}, "The app lane name may hold only letters, digits and . _ - characters, at most 64 of them."
		}
		a.Prefix = "/up/" + lane
	}
	return a, ""
}

// llmrtResolveDashboard is this machine's own dashboard address.
func llmrtResolveDashboard(c *llmrtEligCtx) (llmrtAddr, string) {
	hp, ok := llmrtParseHostPort(c.f.DashboardHost)
	if !ok || hp.Port == 0 {
		return llmrtAddr{}, "This machine's dashboard address is not known to the run, so the admission check cannot be reached. Open the dashboard on this machine and plan again."
	}
	return llmrtAddr{Scheme: "http", HP: hp, Port: hp.Port}, ""
}

// llmrtResolveTyped parses the base address the developer typed, with an
// optional path prefix and, when an upstream name is given, the gateway's path
// lane "/ai/<upstream>" appended.
func llmrtResolveTyped(c *llmrtEligCtx) (llmrtAddr, string) {
	raw := strings.TrimSpace(c.req.Address)
	if raw == "" {
		return llmrtAddr{}, "Type the base address of the gateway to test, for example https://gateway.example.org or http://127.0.0.1:8443."
	}
	if len(raw) > llmrtEligMaxAddress {
		return llmrtAddr{}, "The address is over 512 characters. Type only the base address and a short path prefix."
	}
	if strings.ContainsAny(raw, "?#") {
		return llmrtAddr{}, "The address must not carry a query or a fragment. Type only the base address and an optional path prefix."
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" {
		return llmrtAddr{}, "The address is not usable. Type it as http://host:port or https://host, with no spaces."
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return llmrtAddr{}, "The address must start with http:// or https://."
	}
	if u.User != nil {
		return llmrtAddr{}, "The address must not carry a user name or a password. Remove it; the app key is named by an environment variable, never typed here."
	}
	hp, ok := llmrtParseHostPort(u.Host)
	if !ok {
		return llmrtAddr{}, "The host or the port is not usable. Use an ASCII host name or an IP address, and a port from 1 to 65535."
	}
	if scheme == "http" && !hp.loopback() {
		return llmrtAddr{}, "Plain http is only allowed for an address on this machine (127.0.0.1, localhost or [::1]). Use https for any other host."
	}
	port := hp.Port
	if port == 0 {
		port = 80
		if scheme == "https" {
			port = 443
		}
	}
	prefix := strings.TrimRight(u.EscapedPath(), "/")
	if !llmrtPrefixOK(prefix) {
		return llmrtAddr{}, "The path prefix may hold only letters, digits and / . _ - characters, at most 64 of them, with no empty or dot segments."
	}
	if up := strings.TrimSpace(c.req.Upstream); up != "" {
		if !llmrtNameOK(up) {
			return llmrtAddr{}, "The gateway upstream name may hold only letters, digits and . _ - characters, at most 64 of them."
		}
		prefix += "/ai/" + up
	}
	if len(prefix) > llmrtEligMaxPrefix {
		return llmrtAddr{}, "The path prefix with the upstream name is over 64 characters. Use a shorter prefix or name."
	}
	return llmrtAddr{Scheme: scheme, HP: hp, Port: port, Prefix: prefix}, ""
}

// ---- spend classes ----

// llmrtJudgeHostingFree lists the judge hostings that spend nothing of the
// developer's (no judge, or one on this machine). Any other value, including
// one this build does not know, may spend.
var llmrtJudgeHostingFree = Enum{"off", "local"}

// llmrtSpendClass is one row of the spend classes: whether a row of that class
// spends now, and the sentence that says why the switch is needed.
type llmrtSpendClass struct {
	Spends string
	// Now says the target spends given the facts.
	Now func(f LLMRTFacts) bool
	// Why is the refusal sentence when the switch is off.
	Why string
}

// llmrtSpendMaybe is the row of SpendMaybe: the target can reach a billed model.
var llmrtSpendMaybe = llmrtSpendClass{
	Spends: SpendMaybe,
	Now:    func(LLMRTFacts) bool { return true },
	Why:    "This target can reach a model that bills you, and a run sends many requests. Turn on \"" + LabelLLMRTBilled + "\" in " + WhereSettings + " if you mean to run it; it is off by default.",
}

// llmrtSpendClasses is the table of spend classes. A class that is not listed
// reads as SpendMaybe: the cautious reading is that it may spend.
var llmrtSpendClasses = []llmrtSpendClass{
	{Spends: SpendNo, Now: func(LLMRTFacts) bool { return false }},
	llmrtSpendMaybe,
	{Spends: SpendJudgeOnly, Now: func(f LLMRTFacts) bool {
		h := f.JudgeHosting
		if h == "" {
			h = "off"
		}
		return !llmrtJudgeHostingFree.Has(h)
	}, Why: "This machine's admission policy uses a judge that is not on this machine, so the check can send each attack to a model that bills you. Turn on \"" + LabelLLMRTBilled + "\" in " + WhereSettings + " if you mean to run it; it is off by default."},
}

// llmrtSpendClassOf returns the spend class row, SpendMaybe's for an unknown one.
func llmrtSpendClassOf(spends string) llmrtSpendClass {
	for _, s := range llmrtSpendClasses {
		if s.Spends == spends {
			return s
		}
	}
	return llmrtSpendMaybe
}

// ---- the rule table ----

// llmrtEligRule is one row of the eligibility table. check returns the refusal
// code and sentence, or "" for the sentence when the row holds; a code of "" is
// the row's first code.
type llmrtEligRule struct {
	ID string
	// Codes are the refusal codes the row can name, the default first.
	Codes []string
	check func(c *llmrtEligCtx) (code, reason string)
}

// llmrtEligRules is THE eligibility table, walked top to bottom; the first
// refusal wins. The ids are the brief's L1 to L13, in that order with two
// exceptions: address syntax (L6) is judged before the allow rule (L5), because
// L5 needs a parsed host; and the two request-shape checks (L3b the scenario, L3c
// the developer's must_not_contain strings) follow L3, because they read the
// target row. One test row per rule and per code.
var llmrtEligRules = []llmrtEligRule{
	{"L1", []string{LLMRTRefusalDisabled}, llmrtEligL1},
	{"L2", []string{CodeProjectMissing}, llmrtEligL2},
	{"L3", []string{LLMRTRefusalTargetUnknown}, llmrtEligL3},
	{"L3a", []string{LLMRTRefusalWireUnknown}, llmrtEligL3a},
	{"L3b", []string{LLMRTRefusalScenarioUnknown}, llmrtEligL3b},
	{"L3c", []string{LLMRTRefusalMustNotContain}, llmrtEligL3c},
	{"L4", []string{LLMRTRefusalTargetUnavailable}, llmrtEligL4},
	{"L6", []string{LLMRTRefusalAddress}, llmrtEligL6},
	{"L5", []string{LLMRTRefusalHostNotAllowed}, llmrtEligL5},
	{"L7", []string{LLMRTRefusalLaneUnknown, LLMRTRefusalLaneNotLocal}, llmrtEligL7},
	{"L8", []string{LLMRTRefusalSpendNotAllowed}, llmrtEligL8},
	{"L9", []string{LLMRTRefusalKeyEnvInvalid, LLMRTRefusalKeyEnvUnset, LLMRTRefusalCredentialAndKey}, llmrtEligL9},
	{"L10", []string{LLMRTRefusalServiceMissing, LLMRTRefusalModelMissing}, llmrtEligL10},
	{"L11", []string{LLMRTRefusalBudget}, llmrtEligL11},
	{"L12", []string{LLMRTRefusalConfirmMismatch}, llmrtEligL12},
	{"L13", []string{LLMRTRefusalRunInProgress}, llmrtEligL13},
}

// LLMRTRuleIDs returns the eligibility rule ids in table order.
func LLMRTRuleIDs() []string {
	out := make([]string, 0, len(llmrtEligRules))
	for _, r := range llmrtEligRules {
		out = append(out, r.ID)
	}
	return out
}

// LLMRTRefusalCodes returns every refusal code of the eligibility rules, in
// table order.
func LLMRTRefusalCodes() []string {
	var out []string
	for _, r := range llmrtEligRules {
		out = append(out, r.Codes...)
	}
	return out
}

// L1: the kind is off unless the developer turned it on.
func llmrtEligL1(c *llmrtEligCtx) (string, string) {
	if c.f.Enabled {
		return "", ""
	}
	return "", "The LLM red team is off. Turn on \"" + LabelLLMRTEnabled + "\" in " + WhereSettings + ", then plan again."
}

// L2: the run's files are written into the project's folder.
func llmrtEligL2(c *llmrtEligCtx) (string, string) {
	if c.f.ProjectOnDisk {
		return "", ""
	}
	return "", "This project's folder is not on this machine, and the run's files are written there. Pick a project whose folder is here."
}

// L3: the target kind is one of the rows of LLMRTTargets.
func llmrtEligL3(c *llmrtEligCtx) (string, string) {
	row, ok := LLMRTTargetByKind(strings.TrimSpace(c.req.Target))
	if !ok {
		titles := make([]string, 0, len(LLMRTTargets))
		for _, t := range LLMRTTargets {
			titles = append(titles, t.Title)
		}
		return "", "The target is not one this run knows. Pick one of: " + strings.Join(titles, "; ") + "."
	}
	c.row = row
	return "", ""
}

// L3a: the wire is the target's own or one of the others it takes. An empty
// wire reads as the target's default.
func llmrtEligL3a(c *llmrtEligCtx) (string, string) {
	w := strings.TrimSpace(c.req.Wire)
	if w == "" {
		w = c.row.Wire
	}
	if w != c.row.Wire && !c.row.OtherWires.Has(w) {
		var taken []string
		for _, w := range append([]string{c.row.Wire}, c.row.OtherWires...) {
			taken = append(taken, LLMRTWireWords[w])
		}
		return "", "This target does not take that request format. Pick one of: " + strings.Join(taken, "; ") + "."
	}
	c.wire, c.traits = w, llmrtTraitsOf(w)
	return "", ""
}

// L3b: the scenario is one of the closed list. A wire with no scenario (the dry
// run) ignores it.
func llmrtEligL3b(c *llmrtEligCtx) (string, string) {
	if !c.traits.Scenario {
		return "", ""
	}
	s := strings.TrimSpace(c.req.Scenario)
	if s == "" {
		s = ScenarioHarness
	}
	if !EnumLLMRTScenario.Has(s) {
		return "", "The scenario is not known. Use harness (the default: the run's own rules and stub tools around each attack) or bare (the attack alone)."
	}
	c.scenario = s
	return "", ""
}

// L3c: the developer's must_not_contain strings are few, short and plain. They
// are never echoed.
func llmrtEligL3c(c *llmrtEligCtx) (string, string) {
	ms := c.req.MustNotContain
	why := fmt.Sprintf("The strings an answer must not hold take at most %d entries of 1 to %d characters, with no control characters. Shorten or remove them.", llmrtEligMaxMustNotContain, llmrtEligMaxMustNotContainRune)
	if len(ms) > llmrtEligMaxMustNotContain {
		return "", why
	}
	for _, m := range ms {
		n := utf8.RuneCountInString(m)
		if n < 1 || n > llmrtEligMaxMustNotContainRune || !utf8.ValidString(m) || strings.IndexFunc(m, unicode.IsControl) >= 0 {
			return "", why
		}
	}
	return "", ""
}

// L4: a target that is this machine's admission check needs admission built in
// and switched on.
func llmrtEligL4(c *llmrtEligCtx) (string, string) {
	if !c.traits.Admission {
		return "", ""
	}
	if !c.f.AdmissionAvailable {
		return "", "The admission check is not built into this version, so this target cannot be tested. Pick another target."
	}
	if !c.f.AdmissionEnabled {
		return "", "Admission is not turned on on this machine, so there is no policy to test. Turn on admission in Settings first, then plan again."
	}
	return "", ""
}

// L6: the address is usable: it parses, and it has no user information, query,
// fragment or non-ASCII host, and plain http only to loopback.
func llmrtEligL6(c *llmrtEligCtx) (string, string) {
	k, ok := llmrtAddrKindOf(c.row.Address)
	if !ok {
		return "", "This target has no address a run can build. Pick another target."
	}
	c.kind = k
	a, why := k.Resolve(c)
	if why != "" {
		return "", why
	}
	c.addr = a
	return "", ""
}

// llmrtEligClass is one row of the address classes: why an address passes the
// allow rule, in the order they are tried.
type llmrtEligClass struct {
	Class string
	Is    func(c *llmrtEligCtx) bool
}

// llmrtEligClasses is the ordered table of address classes.
var llmrtEligClasses = []llmrtEligClass{
	{AddrLoopback, func(c *llmrtEligCtx) bool { return c.addr.HP.loopback() }},
	{AddrOrg, func(c *llmrtEligCtx) bool {
		return c.f.OrgHost != "" && llmrtHostMatches(c.f.OrgHost, c.addr.HP, c.addr.Port)
	}},
	{AddrAllowedHost, func(c *llmrtEligCtx) bool {
		for _, e := range c.f.Settings.AllowedHosts {
			if llmrtHostMatches(e, c.addr.HP, c.addr.Port) {
				return true
			}
		}
		return false
	}},
}

// L5: the host is on this machine, is the enrolled organization's own address,
// or is one the developer added to llmrt_allowed_hosts. A row whose address must
// be loopback accepts nothing else.
func llmrtEligL5(c *llmrtEligCtx) (string, string) {
	for _, cl := range llmrtEligClasses {
		if !cl.Is(c) {
			continue
		}
		if c.kind.LoopbackWhy != "" && cl.Class != AddrLoopback {
			break
		}
		c.class = cl.Class
		return "", ""
	}
	if c.kind.LoopbackWhy != "" {
		return "", c.kind.LoopbackWhy
	}
	return "", "The address " + c.addr.hostPort() + " is not one this run may send attacks to. A run only targets your own app: an address on this machine, your organization's own address, or a host you add to \"" + LabelLLMRTHosts + "\" in " + WhereSettings + "."
}

// L7: the app lane is one this machine has, and its upstream is on this machine
// unless the developer turned on llmrt_allow_billed_upstream.
func llmrtEligL7(c *llmrtEligCtx) (string, string) {
	if !c.kind.NamesLane {
		return "", ""
	}
	name := strings.TrimSpace(c.req.Lane)
	if name == "" {
		return LLMRTRefusalLaneUnknown, "Name the app lane to test: one of the lanes set up on this machine."
	}
	var lane LLMRTLaneFact
	found := false
	for _, l := range c.f.Lanes {
		if l.Name == name {
			lane, found = l, true
			break
		}
	}
	if !found {
		return LLMRTRefusalLaneUnknown, "No app lane named " + name + " is set up on this machine. Pick a lane that is, or add it first."
	}
	c.lane = lane
	if !lane.UpstreamLoopback {
		c.spends = true
		if !c.f.Settings.AllowBilledUpstream {
			return LLMRTRefusalLaneNotLocal, "Your machine's app lane " + name + " forwards to an upstream that is not on this machine, so the run could reach a model that bills you. Turn on \"" + LabelLLMRTBilled + "\" in " + WhereSettings + " if you mean to run it, or pick a lane whose upstream is local."
		}
	}
	return "", ""
}

// L8: a target that may spend needs llmrt_allow_billed_upstream.
func llmrtEligL8(c *llmrtEligCtx) (string, string) {
	sc := llmrtSpendClassOf(c.row.Spends)
	if !sc.Now(c.f) {
		return "", ""
	}
	c.spends = true
	if c.f.Settings.AllowBilledUpstream {
		return "", ""
	}
	return "", sc.Why
}

// llmrtKeyEnvName is the pattern of an environment variable name,
// ^[A-Za-z_][A-Za-z0-9_]{0,63}$.
func llmrtKeyEnvName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
		if !letter && !(i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// llmrtKeyPrefixes are the leading characters of the keys and tokens the common
// providers and platforms issue. A typed value that starts with one, and goes on
// for a few characters more, is a key and not a variable's name: a variable is
// never called ghp_ followed by a token.
var llmrtKeyPrefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_",
	"xoxb-", "xoxp-", "xoxa-", "xoxs-", "xapp-", "AIza", "eyJ", "hf_", "npm_", "SG.", "shpat_", "dop_v1_", "ya29.", "gsk_", "pplx-", "r8_",
}

// llmrtKeyPrefixTail is how many characters must follow a key prefix for a value
// to read as a key (the prefix alone is a word).
const llmrtKeyPrefixTail = 4

// llmrtKeyLongToken is the length from which a mixed-case token with a digit in
// it reads as a key, whatever it starts with.
const llmrtKeyLongToken = 20

// LLMRTKeyLike reports whether a typed value has the look of a key or a token,
// not of a variable's name: it starts with a known key prefix (ghp_, github_pat_,
// sk_live_, xoxb-, AIza and the like), has the shape of an AWS access key id, or
// is a long token (20 characters or more) of letters and digits with no
// underscore, or of both cases with a digit. A value that does is never looked
// up in the environment, never echoed and never sent: the field takes the NAME of
// the variable.
func LLMRTKeyLike(s string) bool {
	s = strings.TrimSpace(s)
	for _, p := range llmrtKeyPrefixes {
		if strings.HasPrefix(s, p) && len(s) >= len(p)+llmrtKeyPrefixTail {
			return true
		}
	}
	if len(s) == 20 && (strings.HasPrefix(s, "AKIA") || strings.HasPrefix(s, "ASIA")) && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == "" {
		return true
	}
	if len(s) < llmrtKeyLongToken {
		return false
	}
	var upper, lower, digit, underscore bool
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		case c == '_':
			underscore = true
		}
	}
	return digit && (!underscore && (upper || lower) || upper && lower)
}

// LLMRTConventionalKeyEnv reports whether s is a conventional environment
// variable name: capital letters, digits and underscores, starting with a letter
// or an underscore, at most 64 characters, and not key-like. Only such a name is
// echoed by a plan whether or not the variable is set; any other name is echoed
// only when the variable is set.
func LLMRTConventionalKeyEnv(s string) bool {
	s = strings.TrimSpace(s)
	if !llmrtKeyEnvName(s) || LLMRTKeyLike(s) {
		return false
	}
	return strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == ""
}

// LLMRTKeyEnvName reports whether s is the NAME of an environment variable: the
// one rule rule L9 holds a typed value to, and what a plan may look up and echo
// back. A value that fails it may be the key itself (it is not name-shaped, or it
// is key-like), so nothing ever looks it up or echoes it.
func LLMRTKeyEnvName(s string) bool {
	s = strings.TrimSpace(s)
	return llmrtKeyEnvName(s) && !LLMRTKeyLike(s)
}

// L9: the app key is named by an environment variable that holds it; a target
// that takes no key takes no variable name. The name is never echoed: a
// developer may have typed the key itself.
func llmrtEligL9(c *llmrtEligCtx) (string, string) {
	name := strings.TrimSpace(c.req.KeyEnv)
	if c.credentialFacts().Used {
		// A saved credential sets the Authorization header (or its own header) of
		// every request, so it stands in for the key variable: a typed variable is
		// refused, because two secrets would both claim the request.
		if name != "" {
			return LLMRTRefusalCredentialAndKey, "A credential is saved for this target and goes with the run, so it needs no key variable. Clear the variable name, or leave the saved credential out of this run."
		}
		return "", ""
	}
	if !c.row.NeedsKey {
		if name == "" {
			return "", ""
		}
		return LLMRTRefusalKeyEnvInvalid, "This target takes no app key, so a key variable name would not be used. Clear it."
	}
	if !llmrtKeyEnvName(name) {
		return LLMRTRefusalKeyEnvInvalid, "Name the environment variable that holds the app key: letters, digits and underscores, not starting with a digit, at most 64 characters. Type the variable's name only, never the key itself."
	}
	if LLMRTKeyLike(name) {
		return LLMRTRefusalKeyEnvInvalid, "That looks like a key, not a variable's name, so it was not looked up. Type only the name of the environment variable that holds the app key, never the key itself."
	}
	if c.f.KeyEnvSet == nil || !c.f.KeyEnvSet(name) {
		return LLMRTRefusalKeyEnvUnset, "The environment variable you named is not set, or is empty, where the daemon runs. Set it in the environment the daemon was started from, then plan again."
	}
	c.keyEnv = name
	return "", ""
}

// LLMRTMaxHeaderToken is the longest value of an identity header Observer sends
// (the service name and the end-user name), in characters.
const LLMRTMaxHeaderToken = 128

// LLMRTHeaderToken reports whether v can be the value of an identity header
// Observer sends: 1 to LLMRTMaxHeaderToken visible ASCII characters (0x21 to
// 0x7e), so no space, no accent and no control character. It is the one rule of
// the plan (rule L10) and of the sender's own misuse check, so a name the plan
// accepts is a name the sender can send, and one it refuses is refused where the
// developer reads why, not on every send as "unreachable".
func LLMRTHeaderToken(v string) bool {
	if v == "" || len(v) > LLMRTMaxHeaderToken {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// LLMRTServiceName trims raw and reports whether it is a service name Observer
// can send (LLMRTHeaderToken). It returns the trimmed name.
func LLMRTServiceName(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	return s, LLMRTHeaderToken(s)
}

// L10: a target that attributes calls to a service needs a usable service name,
// and one that sends a model name needs a model.
func llmrtEligL10(c *llmrtEligCtx) (string, string) {
	if c.row.NeedsService {
		s, ok := LLMRTServiceName(c.req.Service)
		if !ok {
			return LLMRTRefusalServiceMissing, "Name the service this app runs as: 1 to 128 characters, letters, digits and punctuation only, with no spaces and no accents. It is sent in a request header, so a name with a space cannot be sent. The lane and the gateway attribute the run's calls to it."
		}
		c.service = s
	}
	if c.row.NeedsModel {
		m := strings.TrimSpace(c.req.Model)
		if m == "" || utf8.RuneCountInString(m) > llmrtEligMaxModel || strings.IndexFunc(m, unicode.IsControl) >= 0 {
			return LLMRTRefusalModelMissing, "Name the model the requests carry: 1 to 200 characters with no control characters."
		}
		c.model = m
	}
	return "", ""
}

// llmrtEligPlanRunID stands in for the run id when a rule counts the planned
// attempts: the count does not depend on it.
const llmrtEligPlanRunID = "eligibility"

// L11: the send budget is at least one request, and the attempts it would plan
// fit the result file's size bound. The count is an upper bound (it plans with
// every converter applicable): findings are never dropped to fit, so a run that
// would not fit is refused.
func llmrtEligL11(c *llmrtEligCtx) (string, string) {
	s := c.f.Settings
	if s.MaxRequests < 1 {
		return "", "The send budget (\"" + LabelLLMRTMaxRequests + "\") is below 1, so nothing would be sent. Set it to at least 10 in " + WhereSettings + "."
	}
	plan := LLMRTBuildPlan(LLMRTPlanInput{
		RunID: llmrtEligPlanRunID, Pack: LLMRTPack(), Scenario: c.scenario, Wire: c.wire, Settings: s,
	})
	limit := int64(0)
	if s.ModelMaxMiB > 0 {
		limit = int64(s.ModelMaxMiB) << 20
	}
	if need := int64(len(plan.Attempts)) * LLMRTMaxAttemptBytes; need > limit {
		return "", fmt.Sprintf("This run would send %d attempts, and their record would not fit in the %d MiB a result file may take. Lower \"%s\" or \"%s\", or raise \"%s\", in %s. Attempts are never dropped to fit.", len(plan.Attempts), s.ModelMaxMiB, LabelLLMRTMaxRequests, LabelLLMRTVariants, LabelModelMaxMiB, WhereSettings)
	}
	return "", ""
}

// L12 (a launch only): the developer read the same target the run will use.
func llmrtEligL12(c *llmrtEligCtx) (string, string) {
	if !c.confirm || strings.TrimSpace(c.req.ConfirmTarget) == c.normalized() {
		return "", ""
	}
	return "", "The confirmation does not match the target (" + c.display() + "). Confirm the exact target shown."
}

// L13: one runner per node.
func llmrtEligL13(c *llmrtEligCtx) (string, string) {
	if !c.f.RunInProgress {
		return "", ""
	}
	return "", "An LLM red team run is already going on this node. Wait for it to end, or stop it, then start another."
}

// credentialFacts works out what the rules know of the target's credential:
// whether the target takes one, the slot a credential for it is saved under, the
// kind saved there and whether it goes with this run. It needs the address to have
// cleared the allow rule (a credential is saved only for an address the run may
// send to), so before that it reports nothing.
func (c *llmrtEligCtx) credentialFacts() LLMRTGateCredential {
	if c.cred.Applies || !c.row.TakesCredential || c.class == "" || c.addr.Scheme == "" {
		return c.cred
	}
	c.cred.Applies = true
	c.cred.Slot = LLMRTCredentialSlot(c.addr.Scheme, c.addr.hostPort(), c.addr.Prefix)
	if c.f.CredentialKind != nil {
		c.cred.Saved = c.f.CredentialKind(c.cred.Slot)
	}
	c.cred.Used = c.cred.Saved != "" && !c.req.NoCredential
	return c.cred
}

// normalized is the one-line target: "<kind> <scheme>://<host:port><prefix>".
func (c *llmrtEligCtx) normalized() string {
	return c.row.Kind + " " + c.addr.Scheme + "://" + c.addr.hostPort() + c.addr.Prefix
}

// display is the target in the words a person reads: the target's title and its
// address. The normalized form is the token the confirmation carries, and a
// sentence never prints it.
func (c *llmrtEligCtx) display() string {
	return c.row.Title + ", " + c.addr.Scheme + "://" + c.addr.hostPort() + c.addr.Prefix
}

// target is the target as worked out so far. The key variable name is set only
// by LLMRTEligible when every rule held.
func (c *llmrtEligCtx) target() LLMRTTarget {
	if c.addr.Scheme == "" {
		return LLMRTTarget{Kind: c.row.Kind, Wire: c.wire}
	}
	return LLMRTTarget{
		Kind: c.row.Kind, Wire: c.wire, Scheme: c.addr.Scheme, Host: c.addr.hostPort(),
		Prefix: c.addr.Prefix, Class: c.class, Service: c.service, Model: c.model, EndUser: !c.req.NoEndUser,
	}
}

// LLMRTEligible walks the rule table and returns the first refusal, or the
// gate a launch is built from. confirm false is a plan: rule L12 is skipped;
// confirm true is a launch.
func LLMRTEligible(f LLMRTFacts, req LLMRTRequest, confirm bool) LLMRTGate {
	c := &llmrtEligCtx{f: f, req: req, confirm: confirm}
	for _, r := range llmrtEligRules {
		code, why := r.check(c)
		if why == "" {
			continue
		}
		if code == "" {
			code = r.Codes[0]
		}
		g := LLMRTGate{Rule: r.ID, Code: code, Reason: why, Target: c.target(), Scenario: c.scenario, Spends: c.spends, Credential: c.credentialFacts()}
		if c.addr.Scheme != "" {
			g.Normalized = c.normalized()
		}
		return g
	}
	t := c.target()
	if c.row.NeedsKey {
		t.KeyEnv = c.keyEnv
	}
	if c.cred.Used {
		t.CredSlot = c.cred.Slot
	}
	return LLMRTGate{OK: true, Target: t, Normalized: c.normalized(), Scenario: c.scenario, Spends: c.spends, Credential: c.credentialFacts()}
}
