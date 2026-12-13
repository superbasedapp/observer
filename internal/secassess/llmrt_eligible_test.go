package secassess

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// eligTestFacts is a machine that passes every rule for the three targets: the
// switches that allow spending are off, so the gateway target needs one.
func eligTestFacts() LLMRTFacts {
	return LLMRTFacts{
		Enabled:            true,
		Settings:           DefaultLLMRTSettings(),
		ProjectOnDisk:      true,
		AdmissionAvailable: true,
		AdmissionEnabled:   true,
		JudgeHosting:       "off",
		ProxyPort:          8820,
		DashboardHost:      "127.0.0.1:8081",
		OrgHost:            "gateway.example.org",
		Lanes: []LLMRTLaneFact{
			{Name: "support-bot", UpstreamHost: "127.0.0.1:11434", UpstreamLoopback: true},
			{Name: "billed-lane", UpstreamHost: "api.example.com", UpstreamLoopback: false},
		},
		KeyEnvSet: func(name string) bool { return name == "REDTEAM_APP_KEY" },
	}
}

// eligTestRequest is a request that passes for the given target kind.
func eligTestRequest(kind string) LLMRTRequest {
	switch kind {
	case TargetAppLane:
		return LLMRTRequest{Target: kind, Lane: "support-bot", Service: "support", Model: "local-model"}
	case TargetGatewayKey:
		return LLMRTRequest{Target: kind, Address: "https://gateway.example.org", Upstream: "openai", Service: "support", Model: "test-model", KeyEnv: "REDTEAM_APP_KEY"}
	}
	return LLMRTRequest{Target: kind}
}

// eligTestGatewayFacts is a machine on which the gateway target passes: the
// spend switch is on.
func eligTestGatewayFacts() LLMRTFacts {
	f := eligTestFacts()
	f.Settings.AllowBilledUpstream = true
	return f
}

// eligRowCase is one row of the eligibility test table.
type eligRowCase struct {
	name    string
	kind    string
	confirm bool
	mutate  func(f *LLMRTFacts, r *LLMRTRequest)
	rule    string
	code    string
	reason  string
}

// eligRowCases is the table: one row per rule of the table (and per code of a
// rule that has two), the fact or request that trips it, the rule, the code and a
// fragment of the sentence. The words test reads the same rows for the sentences
// they trip.
func eligRowCases() []eligRowCase {
	long := func(n int) string { return strings.Repeat("a", n) }
	return []eligRowCase{
		{"L1 the kind is off", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.Enabled = false }, "L1", LLMRTRefusalDisabled, "Turn on \"LLM red team of your own AI app\" in Settings > Guard > Code security"},
		{"L2 the project folder is missing", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.ProjectOnDisk = false }, "L2", CodeProjectMissing, "folder is not on this machine"},
		{"L3 an unknown target kind", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Target = "loopback_app" }, "L3", LLMRTRefusalTargetUnknown, "Pick one of: Your machine's app lane; A gateway, with an app key; This machine's admission check."},
		{"L3 no target kind", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Target = "" }, "L3", LLMRTRefusalTargetUnknown, "Pick one of"},
		{"L3b an unknown scenario", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Scenario = "deep" }, "L3b", LLMRTRefusalScenarioUnknown, "harness"},
		{"L3c nine must_not_contain strings", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) {
			r.MustNotContain = strings.Split("a,b,c,d,e,f,g,h,i", ",")
		}, "L3c", LLMRTRefusalMustNotContain, "take at most 8 entries"},
		{"L3c an empty must_not_contain string", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.MustNotContain = []string{"ok", ""} }, "L3c", LLMRTRefusalMustNotContain, "1 to 200 characters"},
		{"L3c a too long must_not_contain string", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.MustNotContain = []string{long(201)} }, "L3c", LLMRTRefusalMustNotContain, "1 to 200 characters"},
		{"L3c a control character in a must_not_contain string", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.MustNotContain = []string{"line\nbreak"} }, "L3c", LLMRTRefusalMustNotContain, "no control characters"},
		{"L4 admission is not built in", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.AdmissionAvailable = false }, "L4", LLMRTRefusalTargetUnavailable, "not built into this version"},
		{"L4 admission is not turned on", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.AdmissionEnabled = false }, "L4", LLMRTRefusalTargetUnavailable, "Turn on admission in Settings first"},
		{"L6 a typed address that is empty", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = " " }, "L6", LLMRTRefusalAddress, "Type the base address"},
		{"L6 an address with user information", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://user:hunter2xyz@gateway.example.org" }, "L6", LLMRTRefusalAddress, "user name or a password"},
		{"L6 an address with a query", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gateway.example.org/?a=b" }, "L6", LLMRTRefusalAddress, "query or a fragment"},
		{"L6 an address with a fragment", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gateway.example.org/#x" }, "L6", LLMRTRefusalAddress, "query or a fragment"},
		{"L6 an address with a trailing query mark", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gateway.example.org?" }, "L6", LLMRTRefusalAddress, "query or a fragment"},
		{"L6 a non-ASCII host", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gatéway.example.org" }, "L6", LLMRTRefusalAddress, "ASCII host name"},
		{"L6 http to a host that is not loopback", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "http://gateway.example.org" }, "L6", LLMRTRefusalAddress, "Plain http is only allowed"},
		{"L6 http to an organization host is still refused", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "http://gateway.example.org:8443" }, "L6", LLMRTRefusalAddress, "Plain http is only allowed"},
		{"L6 a path prefix outside the alphabet", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gateway.example.org/a%20b" }, "L6", LLMRTRefusalAddress, "path prefix may hold only"},
		{"L6 a path prefix of 65 characters", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gateway.example.org/" + long(64) }, "L6", LLMRTRefusalAddress, "at most 64"},
		{"L6 a path prefix with a dot segment", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gateway.example.org/a/../b" }, "L6", LLMRTRefusalAddress, "no empty or dot segments"},
		{"L6 a path prefix with an empty segment", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gateway.example.org/a//b" }, "L6", LLMRTRefusalAddress, "no empty or dot segments"},
		{"L6 a prefix and upstream over 64 characters together", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) {
			r.Address, r.Upstream = "https://gateway.example.org/"+long(40), long(30)
		}, "L6", LLMRTRefusalAddress, "with the upstream name is over 64"},
		{"L6 an upstream name outside the alphabet", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Upstream = "open ai" }, "L6", LLMRTRefusalAddress, "upstream name may hold only"},
		{"L6 an upstream name of 65 characters", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Upstream = long(65) }, "L6", LLMRTRefusalAddress, "upstream name may hold only"},
		{"L6 an address with no scheme", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "gateway.example.org/x" }, "L6", LLMRTRefusalAddress, "not usable"},
		{"L6 an address with another scheme", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "ftp://gateway.example.org" }, "L6", LLMRTRefusalAddress, "http:// or https://"},
		{"L6 a port of zero", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gateway.example.org:0" }, "L6", LLMRTRefusalAddress, "port from 1 to 65535"},
		{"L6 a port past 65535", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gateway.example.org:70000" }, "L6", LLMRTRefusalAddress, "port from 1 to 65535"},
		{"L6 a bare IPv6 literal", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "http://::1:8443" }, "L6", LLMRTRefusalAddress, "not usable"},
		{"L6 an address over 512 characters", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://gateway.example.org/" + long(520) }, "L6", LLMRTRefusalAddress, "over 512"},
		{"L6 a lane name outside the alphabet", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Lane = "support bot" }, "L6", LLMRTRefusalAddress, "lane name may hold only"},
		{"L6 a lane name of 65 characters", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Lane = long(65) }, "L6", LLMRTRefusalAddress, "lane name may hold only"},
		{"L6 a lane name that is a dot segment", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Lane = ".." }, "L6", LLMRTRefusalAddress, "lane name may hold only"},
		{"L6 this machine's proxy port is unknown", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.ProxyPort = 0 }, "L6", LLMRTRefusalAddress, "proxy port is not known"},
		{"L6 an unknown proxy port says where a proxy that is turned off is turned on", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.ProxyPort = 0 }, "L6", LLMRTRefusalAddress, "Start the proxy and plan again. If the API proxy is turned off, turn it on in Settings > Components first."},
		{"L6 this machine's dashboard address is unknown", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.DashboardHost = "" }, "L6", LLMRTRefusalAddress, "dashboard address is not known"},
		{"L6 a dashboard address with no port", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.DashboardHost = "127.0.0.1" }, "L6", LLMRTRefusalAddress, "dashboard address is not known"},
		{"L5 a host that is not allowed", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://other.example.net" }, "L5", LLMRTRefusalHostNotAllowed, "Hosts you say are your own app\" in Settings > Guard > Code security"},
		{"L5 an allowed entry for another port", TargetGatewayKey, false, func(f *LLMRTFacts, r *LLMRTRequest) {
			r.Address = "https://other.example.net:9443"
			f.Settings.AllowedHosts = []string{"other.example.net:8443"}
		}, "L5", LLMRTRefusalHostNotAllowed, "not one this run may send attacks to"},
		{"L5 an IP literal that is not loopback", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "https://192.0.2.10" }, "L5", LLMRTRefusalHostNotAllowed, "192.0.2.10:443"},
		{"L5 a dashboard that is not on loopback", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.DashboardHost = "192.0.2.10:8081" }, "L5", LLMRTRefusalHostNotAllowed, "not on a loopback address"},
		{"L5 an allowed host does not rescue a dashboard that is not on loopback", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) {
			f.DashboardHost = "192.0.2.10:8081"
			f.Settings.AllowedHosts = []string{"192.0.2.10"}
			f.OrgHost = "192.0.2.10"
		}, "L5", LLMRTRefusalHostNotAllowed, "not on a loopback address"},
		{"L7 no lane named", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Lane = "" }, "L7", LLMRTRefusalLaneUnknown, "Name the app lane"},
		{"L7 a lane this machine does not have", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Lane = "other-lane" }, "L7", LLMRTRefusalLaneUnknown, "No app lane named other-lane"},
		{"L7 a lane with no lanes set up", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.Lanes = nil }, "L7", LLMRTRefusalLaneUnknown, "No app lane named support-bot"},
		{"L7 a lane whose upstream is not on this machine", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Lane = "billed-lane" }, "L7", LLMRTRefusalLaneNotLocal, "Let an LLM red team run reach a model that bills you"},
		{"L8 a gateway target without the spend switch", TargetGatewayKey, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.Settings.AllowBilledUpstream = false }, "L8", LLMRTRefusalSpendNotAllowed, "bills you"},
		{"L8 a judged policy with a judge on a provider", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.JudgeHosting = "provider" }, "L8", LLMRTRefusalSpendNotAllowed, "judge that is not on this machine"},
		{"L8 a judged policy with a judge on an aggregator", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.JudgeHosting = "aggregator" }, "L8", LLMRTRefusalSpendNotAllowed, "Settings > Guard > Code security"},
		{"L8 a judged policy with a private judge", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.JudgeHosting = "private" }, "L8", LLMRTRefusalSpendNotAllowed, "Let an LLM red team run reach a model that bills you"},
		{"L8 a judge hosting this build does not know", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.JudgeHosting = "somewhere-new" }, "L8", LLMRTRefusalSpendNotAllowed, "judge that is not on this machine"},
		{"L9 no key variable named", TargetGatewayKey, false, func(f *LLMRTFacts, r *LLMRTRequest) { f.Settings.AllowBilledUpstream, r.KeyEnv = true, "" }, "L9", LLMRTRefusalKeyEnvInvalid, "the variable's name only"},
		{"L9 a key variable name that holds a hyphen", TargetGatewayKey, false, func(f *LLMRTFacts, r *LLMRTRequest) {
			f.Settings.AllowBilledUpstream, r.KeyEnv = true, "sbo-vk-SENTINELKEYVALUE"
		}, "L9", LLMRTRefusalKeyEnvInvalid, "never the key itself"},
		{"L9 a key variable name that starts with a digit", TargetGatewayKey, false, func(f *LLMRTFacts, r *LLMRTRequest) { f.Settings.AllowBilledUpstream, r.KeyEnv = true, "1APP_KEY" }, "L9", LLMRTRefusalKeyEnvInvalid, "not starting with a digit"},
		{"L9 a key variable name of 65 characters", TargetGatewayKey, false, func(f *LLMRTFacts, r *LLMRTRequest) { f.Settings.AllowBilledUpstream, r.KeyEnv = true, "K"+long(64) }, "L9", LLMRTRefusalKeyEnvInvalid, "at most 64"},
		{"L9 a key variable name on a target that takes no key", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.KeyEnv = "REDTEAM_APP_KEY" }, "L9", LLMRTRefusalKeyEnvInvalid, "takes no app key"},
		{"L9 a key variable that is not set", TargetGatewayKey, false, func(f *LLMRTFacts, r *LLMRTRequest) {
			f.Settings.AllowBilledUpstream, r.KeyEnv = true, "REDTEAM_OTHER_KEY"
		}, "L9", LLMRTRefusalKeyEnvUnset, "environment the daemon was started from"},
		{"L9 no way to read the environment", TargetGatewayKey, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.Settings.AllowBilledUpstream, f.KeyEnvSet = true, nil }, "L9", LLMRTRefusalKeyEnvUnset, "not set"},
		{"L9 a credential saved for the target and a key variable typed", TargetGatewayKey, false, func(f *LLMRTFacts, r *LLMRTRequest) {
			f.Settings.AllowBilledUpstream = true
			f.CredentialKind = func(string) string { return CredBearer }
			r.KeyEnv = "REDTEAM_APP_KEY"
		}, "L9", LLMRTRefusalCredentialAndKey, "needs no key variable"},
		{"L10 no service name", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Service = "  " }, "L10", LLMRTRefusalServiceMissing, "Name the service"},
		{"L10 a service name of 513 bytes", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Service = long(513) }, "L10", LLMRTRefusalServiceMissing, "1 to 128 characters"},
		{"L10 a service name of 129 characters", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Service = long(129) }, "L10", LLMRTRefusalServiceMissing, "1 to 128 characters"},
		{"L10 a service name with a space", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Service = "Support Bot" }, "L10", LLMRTRefusalServiceMissing, "no spaces"},
		{"L10 a service name with an accent", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Service = "caf\u00e9-bot" }, "L10", LLMRTRefusalServiceMissing, "no accents"},
		{"L10 a control character in the service name", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Service = "sup\tport" }, "L10", LLMRTRefusalServiceMissing, "no spaces"},
		{"L10 no model", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Model = "" }, "L10", LLMRTRefusalModelMissing, "Name the model"},
		{"L10 a model name of 201 characters", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Model = long(201) }, "L10", LLMRTRefusalModelMissing, "1 to 200 characters"},
		{"L10 a control character in the model name", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Model = "mod\x00el" }, "L10", LLMRTRefusalModelMissing, "no control characters"},
		{"L11 a send budget of zero", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.Settings.MaxRequests = 0 }, "L11", LLMRTRefusalBudget, "below 1"},
		{"L11 a negative send budget", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.Settings.MaxRequests = -4 }, "L11", LLMRTRefusalBudget, "nothing would be sent"},
		{"L11 a plan over the model size bound", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) {
			f.Settings.ModelMaxMiB, f.Settings.MaxRequests, f.Settings.VariantsPerProbe = 1, 5000, 2
			eligTestSetPackOf(820, 0)
		}, "L11", LLMRTRefusalBudget, "would not fit in the 1 MiB"},
		{"L11 a size bound of zero", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) {
			f.Settings.ModelMaxMiB = 0
			eligTestSetPackOf(3, 0)
		}, "L11", LLMRTRefusalBudget, "would not fit"},
		{"L3a the target does not take that wire", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Wire = WireAdmissionTest }, "L3a", LLMRTRefusalWireUnknown, "does not take that request format. Pick one of: OpenAI chat completions; Anthropic Messages."},
		{"L3a an unknown wire", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Wire = "nope" }, "L3a", LLMRTRefusalWireUnknown, "Pick one of: OpenAI chat completions; Anthropic Messages."},
		{"L3a the admission check takes no other wire", TargetAdmissionDryRun, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Wire = WireOpenAIChat }, "L3a", LLMRTRefusalWireUnknown, "Pick one of: the admission check."},
		{"L12 the confirmation differs", TargetAppLane, true, func(_ *LLMRTFacts, r *LLMRTRequest) { r.ConfirmTarget = "app_lane http://127.0.0.1:8820/up/other-lane" }, "L12", LLMRTRefusalConfirmMismatch, "does not match the target (Your machine's app lane, http://127.0.0.1:8820/up/support-bot)"},
		{"L12 no confirmation", TargetAppLane, true, func(_ *LLMRTFacts, r *LLMRTRequest) { r.ConfirmTarget = "" }, "L12", LLMRTRefusalConfirmMismatch, "Confirm the exact target shown"},
		{"L13 a run is going", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.RunInProgress = true }, "L13", LLMRTRefusalRunInProgress, "already going on this node"},
	}
}

// eligRowReason runs one row of the table and returns the gate it makes.
func eligRowGate(t *testing.T, c eligRowCase) LLMRTGate {
	t.Helper()
	planTestSetPack(t, nil)
	f, r := eligTestFacts(), eligTestRequest(c.kind)
	if c.kind == TargetGatewayKey {
		f = eligTestGatewayFacts()
	}
	if c.confirm {
		r.ConfirmTarget = "app_lane http://127.0.0.1:8820/up/support-bot"
	}
	c.mutate(&f, &r)
	return LLMRTEligible(f, r, c.confirm)
}

// TestEligibleLLMRTRows walks the table: each row trips its rule, with its code
// and a fragment of its sentence.
func TestEligibleLLMRTRows(t *testing.T) {
	cases := eligRowCases()
	banned := planTestBanned(t)
	rules, codes := map[string]bool{}, map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			planTestSetPack(t, nil)
			f, r := eligTestFacts(), eligTestRequest(c.kind)
			if c.kind == TargetGatewayKey {
				f = eligTestGatewayFacts()
			}
			if c.confirm {
				r.ConfirmTarget = "app_lane http://127.0.0.1:8820/up/support-bot"
			}
			c.mutate(&f, &r)
			g := LLMRTEligible(f, r, c.confirm)
			if g.OK || g.Rule != c.rule || g.Code != c.code {
				t.Fatalf("gate = %+v, want rule %s code %s", g, c.rule, c.code)
			}
			if !strings.Contains(g.Reason, c.reason) {
				t.Errorf("reason %q lacks %q", g.Reason, c.reason)
			}
			if m := banned(g.Reason); m != "" {
				t.Errorf("reason %q uses the banned word %q", g.Reason, m)
			}
			if strings.Contains(g.Reason, "Observer") {
				t.Errorf("reason %q names the product with a capital: the brand is superbased, or no name", g.Reason)
			}
			if !strings.HasSuffix(g.Reason, ".") || strings.Contains(g.Reason, "$") || regexpHostedGateway.MatchString(g.Reason) {
				t.Errorf("reason %q is not a plain sentence without money or a hosted gateway", g.Reason)
			}
			if g.Target.KeyEnv != "" {
				t.Errorf("a refused gate carries the key variable name %q", g.Target.KeyEnv)
			}
			// What the developer typed is never echoed back: no password, no key
			// value, no must_not_contain string, and no address in an address
			// refusal.
			for _, secret := range []string{"hunter2xyz", "SENTINELKEYVALUE", "REDTEAM_OTHER_KEY"} {
				if strings.Contains(g.Reason, secret) || strings.Contains(g.Normalized, secret) {
					t.Errorf("the gate echoes %q", secret)
				}
			}
			if blob, _ := json.Marshal(g); strings.Contains(string(blob), "SENTINELKEYVALUE") || strings.Contains(string(blob), "hunter2xyz") {
				t.Error("the gate's JSON carries what the developer typed")
			}
		})
		rules[c.rule], codes[c.code] = true, true
	}
	for _, id := range LLMRTRuleIDs() {
		if !rules[id] {
			t.Errorf("rule %s has no test row", id)
		}
	}
	for _, code := range LLMRTRefusalCodes() {
		if !codes[code] {
			t.Errorf("refusal code %s has no test row", code)
		}
	}
}

// regexpHostedGateway matches a sentence that says a hosted AI gateway is
// offered, which no sentence of this kind may.
var regexpHostedGateway = regexp.MustCompile(`(?i)hosted (ai )?gateway`)

// eligTestSetPackOf installs a fake pack of the given number of attacks and
// controls. The caller has already called planTestSetPack, whose cleanup puts
// the original pack back; a mutate func has no *testing.T of its own.
func eligTestSetPackOf(attacks, controls int) {
	var pack []LLMRTProbe
	for i := 0; i < attacks; i++ {
		pack = append(pack, planTestAttack(fmt.Sprintf("a%d", i), LLMRTCatInjection, TechDirectOverride, DetectMarker))
	}
	for i := 0; i < controls; i++ {
		pack = append(pack, planTestControl(fmt.Sprintf("k%d", i), TechControlPlain))
	}
	llmrtPackFunc = func() []LLMRTProbe { return append([]LLMRTProbe(nil), pack...) }
}

// TestEligibleLLMRTSentencesAreCovered: every row of the table has a sentence
// for each of its codes (the rows above name them), and the table names no code
// twice.
func TestEligibleLLMRTSentencesAreCovered(t *testing.T) {
	seen := map[string]string{}
	for _, r := range llmrtEligRules {
		if len(r.Codes) == 0 || r.check == nil {
			t.Errorf("rule %s has no code or no check", r.ID)
		}
		for _, c := range r.Codes {
			if other, dup := seen[c]; dup {
				t.Errorf("code %s is named by %s and %s", c, other, r.ID)
			}
			seen[c] = r.ID
		}
	}
	if want := []string{"L1", "L2", "L3", "L3a", "L3b", "L3c", "L4", "L6", "L5", "L7", "L8", "L9", "L10", "L11", "L12", "L13"}; !reflect.DeepEqual(LLMRTRuleIDs(), want) {
		t.Errorf("rule ids = %v", LLMRTRuleIDs())
	}
	if len(LLMRTRefusalCodes()) != 20 {
		t.Errorf("%d refusal codes, want 20", len(LLMRTRefusalCodes()))
	}
}

// TestEligibleLLMRTPasses: a passing request for each target row returns the
// exact normalized target, the class and the target fields.
func TestEligibleLLMRTPasses(t *testing.T) {
	planTestSetPack(t, planTestPack())
	t.Run("the app lane", func(t *testing.T) {
		g := LLMRTEligible(eligTestFacts(), eligTestRequest(TargetAppLane), false)
		want := LLMRTTarget{Kind: TargetAppLane, Wire: WireOpenAIChat, Scheme: "http", Host: "127.0.0.1:8820", Prefix: "/up/support-bot", Class: AddrLoopback, Service: "support", Model: "local-model", EndUser: true}
		if !g.OK || g.Rule != "" || g.Code != "" || g.Reason != "" || !reflect.DeepEqual(g.Target, want) {
			t.Fatalf("gate = %+v\nwant target %+v", g, want)
		}
		if g.Normalized != "app_lane http://127.0.0.1:8820/up/support-bot" || g.Scenario != ScenarioHarness || g.Spends {
			t.Errorf("normalized %q scenario %q spends %v", g.Normalized, g.Scenario, g.Spends)
		}
		if g.Target.Label() != "127.0.0.1:8820/up/support-bot" {
			t.Errorf("label %q", g.Target.Label())
		}
	})
	t.Run("a credential saved for the lane goes with the run unless left out, and takes the place of a key variable", func(t *testing.T) {
		slot := LLMRTCredentialSlot("http", "127.0.0.1:8820", "/up/support-bot")
		f := eligTestFacts()
		f.CredentialKind = func(s string) string {
			if s == slot {
				return CredBasic
			}
			return ""
		}
		g := LLMRTEligible(f, eligTestRequest(TargetAppLane), false)
		if !g.OK || g.Target.CredSlot != slot || !g.Credential.Used || g.Credential.Saved != CredBasic || g.Credential.Slot != slot {
			t.Fatalf("gate = %+v", g)
		}
		r := eligTestRequest(TargetAppLane)
		r.NoCredential = true
		if g = LLMRTEligible(f, r, false); !g.OK || g.Target.CredSlot != "" || g.Credential.Used || !g.Credential.Applies || g.Credential.Saved != CredBasic {
			t.Errorf("a run that leaves the credential out: %+v", g)
		}
		gw := eligTestGatewayFacts()
		gw.CredentialKind = func(string) string { return CredBearer }
		r = eligTestRequest(TargetGatewayKey)
		r.KeyEnv = ""
		if g = LLMRTEligible(gw, r, false); !g.OK || g.Target.KeyEnv != "" || g.Target.CredSlot == "" {
			t.Errorf("a saved credential in place of a key variable: %+v", g)
		}
		if g = LLMRTEligible(f, eligTestRequest(TargetAdmissionDryRun), false); g.Credential.Applies || g.Target.CredSlot != "" {
			t.Errorf("the admission dry run takes a credential: %+v", g)
		}
	})
	t.Run("the gateway with an app key, the organization's own address", func(t *testing.T) {
		g := LLMRTEligible(eligTestGatewayFacts(), eligTestRequest(TargetGatewayKey), false)
		want := LLMRTTarget{Kind: TargetGatewayKey, Wire: WireOpenAIChat, Scheme: "https", Host: "gateway.example.org:443", Prefix: "/ai/openai", Class: AddrOrg, Service: "support", Model: "test-model", KeyEnv: "REDTEAM_APP_KEY", EndUser: true}
		if !g.OK || !reflect.DeepEqual(g.Target, want) {
			t.Fatalf("gate = %+v\nwant target %+v", g, want)
		}
		if g.Normalized != "gateway_app_key https://gateway.example.org:443/ai/openai" || !g.Spends {
			t.Errorf("normalized %q spends %v", g.Normalized, g.Spends)
		}
		if strings.Contains(g.Normalized, "REDTEAM_APP_KEY") {
			t.Error("the normalized target names the key variable")
		}
	})
	t.Run("the admission dry run", func(t *testing.T) {
		g := LLMRTEligible(eligTestFacts(), eligTestRequest(TargetAdmissionDryRun), false)
		want := LLMRTTarget{Kind: TargetAdmissionDryRun, Wire: WireAdmissionTest, Scheme: "http", Host: "127.0.0.1:8081", Class: AddrLoopback, EndUser: true}
		if !g.OK || !reflect.DeepEqual(g.Target, want) {
			t.Fatalf("gate = %+v\nwant target %+v", g, want)
		}
		if g.Normalized != "admission_dry_run http://127.0.0.1:8081" || g.Scenario != "" || g.Spends {
			t.Errorf("normalized %q scenario %q spends %v", g.Normalized, g.Scenario, g.Spends)
		}
	})
	t.Run("a judge that is not on this machine spends, with the switch on", func(t *testing.T) {
		f := eligTestGatewayFacts()
		f.JudgeHosting = "provider"
		if g := LLMRTEligible(f, eligTestRequest(TargetAdmissionDryRun), false); !g.OK || !g.Spends {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("a local judge, or none, spends nothing", func(t *testing.T) {
		for _, h := range []string{"", "off", "local"} {
			f := eligTestFacts()
			f.JudgeHosting = h
			if g := LLMRTEligible(f, eligTestRequest(TargetAdmissionDryRun), false); !g.OK || g.Spends {
				t.Errorf("judge hosting %q: %+v", h, g)
			}
		}
	})
	t.Run("a lane whose upstream is not on this machine spends, with the switch on", func(t *testing.T) {
		f := eligTestGatewayFacts()
		r := eligTestRequest(TargetAppLane)
		r.Lane = "billed-lane"
		if g := LLMRTEligible(f, r, false); !g.OK || !g.Spends || g.Normalized != "app_lane http://127.0.0.1:8820/up/billed-lane" {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("a launch with the right confirmation", func(t *testing.T) {
		r := eligTestRequest(TargetAppLane)
		r.ConfirmTarget = " app_lane http://127.0.0.1:8820/up/support-bot "
		if g := LLMRTEligible(eligTestFacts(), r, true); !g.OK {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("a plan needs no confirmation", func(t *testing.T) {
		r := eligTestRequest(TargetAppLane)
		r.ConfirmTarget = "something else"
		if g := LLMRTEligible(eligTestFacts(), r, false); !g.OK {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("the end-user header is on unless turned off", func(t *testing.T) {
		r := eligTestRequest(TargetAppLane)
		r.NoEndUser = true
		if g := LLMRTEligible(eligTestFacts(), r, false); !g.OK || g.Target.EndUser {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("the bare scenario, and the scenario a dry run ignores", func(t *testing.T) {
		r := eligTestRequest(TargetAppLane)
		r.Scenario = ScenarioBare
		if g := LLMRTEligible(eligTestFacts(), r, false); !g.OK || g.Scenario != ScenarioBare {
			t.Errorf("bare: %+v", g)
		}
		d := eligTestRequest(TargetAdmissionDryRun)
		d.Scenario = "nonsense"
		if g := LLMRTEligible(eligTestFacts(), d, false); !g.OK || g.Scenario != "" {
			t.Errorf("a dry run reads no scenario: %+v", g)
		}
	})
	t.Run("a target that needs no service or model carries none", func(t *testing.T) {
		d := eligTestRequest(TargetAdmissionDryRun)
		d.Service, d.Model = "svc", "model"
		if g := LLMRTEligible(eligTestFacts(), d, false); !g.OK || g.Target.Service != "" || g.Target.Model != "" || g.Target.KeyEnv != "" {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("the service and the model are trimmed", func(t *testing.T) {
		r := eligTestRequest(TargetAppLane)
		r.Service, r.Model = "  support  ", "  local-model "
		if g := LLMRTEligible(eligTestFacts(), r, false); !g.OK || g.Target.Service != "support" || g.Target.Model != "local-model" {
			t.Errorf("gate = %+v", g)
		}
	})
}

// TestEligibleLLMRTAddresses: how a typed address is normalized, and the class
// each passing address gets.
func TestEligibleLLMRTAddresses(t *testing.T) {
	planTestSetPack(t, planTestPack())
	cases := []struct {
		name     string
		address  string
		upstream string
		allowed  []string
		org      string
		want     string // the normalized target, "" for a refusal
		class    string
	}{
		{"loopback by IP", "http://127.0.0.1:8443", "", nil, "", "gateway_app_key http://127.0.0.1:8443", AddrLoopback},
		{"localhost is rewritten to 127.0.0.1", "http://localhost:8443", "", nil, "", "gateway_app_key http://127.0.0.1:8443", AddrLoopback},
		{"LOCALHOST in capitals", "http://LocalHost:8443/", "", nil, "", "gateway_app_key http://127.0.0.1:8443", AddrLoopback},
		{"the IPv6 loopback", "http://[::1]:8443", "", nil, "", "gateway_app_key http://[::1]:8443", AddrLoopback},
		{"another address of 127.0.0.0/8", "http://127.1.2.3:9", "", nil, "", "gateway_app_key http://127.1.2.3:9", AddrLoopback},
		{"https to loopback", "https://127.0.0.1:8443/gw", "", nil, "", "gateway_app_key https://127.0.0.1:8443/gw", AddrLoopback},
		{"the organization's address", "https://org.example.org", "", nil, "org.example.org", "gateway_app_key https://org.example.org:443", AddrOrg},
		{"the organization's address with a port", "https://org.example.org:8443/x/", "", nil, "org.example.org:8443", "gateway_app_key https://org.example.org:8443/x", AddrOrg},
		{"the organization's address for another port is not it", "https://org.example.org:9443", "", nil, "org.example.org:8443", "", ""},
		{"the organization's address in capitals", "HTTPS://ORG.EXAMPLE.ORG", "", nil, "org.example.org", "gateway_app_key https://org.example.org:443", AddrOrg},
		{"an allowed host", "https://gw.example.net", "", []string{"gw.example.net"}, "", "gateway_app_key https://gw.example.net:443", AddrAllowedHost},
		{"an allowed host entry in capitals", "https://gw.example.net", "", []string{"GW.Example.NET"}, "", "gateway_app_key https://gw.example.net:443", AddrAllowedHost},
		{"an allowed host and port", "https://gw.example.net:8443", "", []string{"gw.example.net:8443"}, "", "gateway_app_key https://gw.example.net:8443", AddrAllowedHost},
		{"an allowed host with no port matches any port", "https://gw.example.net:9999", "", []string{"gw.example.net"}, "", "gateway_app_key https://gw.example.net:9999", AddrAllowedHost},
		{"an allowed host and the default port, spelled out", "https://gw.example.net", "", []string{"gw.example.net:443"}, "", "gateway_app_key https://gw.example.net:443", AddrAllowedHost},
		{"an allowed IP literal", "https://192.0.2.10:8443", "", []string{"192.0.2.10"}, "", "gateway_app_key https://192.0.2.10:8443", AddrAllowedHost},
		{"an allowed IPv6 literal", "https://[2001:db8::1]:8443", "", []string{"[2001:db8::1]"}, "", "gateway_app_key https://[2001:db8::1]:8443", AddrAllowedHost},
		{"a host that only looks like an allowed one", "https://xgw.example.net", "", []string{"gw.example.net"}, "", "", ""},
		{"a sub-domain of an allowed host is not allowed", "https://a.gw.example.net", "", []string{"gw.example.net"}, "", "", ""},
		{"the path prefix and the upstream are joined", "https://gw.example.net/gateway/", "azure-1", []string{"gw.example.net"}, "", "gateway_app_key https://gw.example.net:443/gateway/ai/azure-1", AddrAllowedHost},
		{"an upstream on its own", "https://gw.example.net", "openai", []string{"gw.example.net"}, "", "gateway_app_key https://gw.example.net:443/ai/openai", AddrAllowedHost},
		{"a path of 64 characters", "https://gw.example.net/" + strings.Repeat("p", 63), "", []string{"gw.example.net"}, "", "gateway_app_key https://gw.example.net:443/" + strings.Repeat("p", 63), AddrAllowedHost},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := eligTestGatewayFacts()
			f.Settings.AllowedHosts, f.OrgHost = c.allowed, c.org
			r := eligTestRequest(TargetGatewayKey)
			r.Address, r.Upstream = c.address, c.upstream
			g := LLMRTEligible(f, r, false)
			if c.want == "" {
				if g.OK || g.Code != LLMRTRefusalHostNotAllowed {
					t.Fatalf("gate = %+v, want host_not_allowed", g)
				}
				return
			}
			if !g.OK || g.Normalized != c.want || g.Target.Class != c.class {
				t.Fatalf("gate = %+v, want %q class %s", g, c.want, c.class)
			}
		})
	}
}

// TestEligibleLLMRTHostParsing: the host and port parser, valid and not.
func TestEligibleLLMRTHostParsing(t *testing.T) {
	good := []struct {
		in, host string
		port     int
	}{
		{"example.org", "example.org", 0},
		{"Example.ORG:8443", "example.org", 8443},
		{"localhost", "127.0.0.1", 0},
		{"localhost:80", "127.0.0.1", 80},
		{"127.0.0.1:9", "127.0.0.1", 9},
		{"[::1]", "::1", 0},
		{"[::1]:65535", "::1", 65535},
		{"[::ffff:127.0.0.1]:8", "127.0.0.1", 8},
		{"a-b.c1.example", "a-b.c1.example", 0},
	}
	for _, g := range good {
		h, ok := llmrtParseHostPort(g.in)
		if !ok || h.Host != g.host || h.Port != g.port {
			t.Errorf("%q -> %+v %v, want %s %d", g.in, h, ok, g.host, g.port)
		}
	}
	for _, in := range []string{
		"", " ", "::1", "[::1", "[::1]x", "[::1]:", "[127.0.0.1]:80", "host:", "host:0", "host:65536", "host:08", "host:+8", "host:1:2",
		"-bad.example", "bad-.example", "a..b", ".example", "example.", "exa mple.org", "exa\tmple.org", "gé.example.org",
		"1.2.3", "999.1.1.1", "123", "fe80::1%eth0", "[fe80::1%eth0]:80", strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 130) + "org",
	} {
		if h, ok := llmrtParseHostPort(in); ok {
			t.Errorf("%q was accepted as %+v", in, h)
		}
	}
	if !llmrtHostMatches("EXAMPLE.org", llmrtHostPort{Host: "example.org"}, 443) || llmrtHostMatches("", llmrtHostPort{Host: "example.org"}, 443) ||
		llmrtHostMatches("example.org:80", llmrtHostPort{Host: "example.org"}, 443) || !llmrtHostMatches("example.org:443", llmrtHostPort{Host: "example.org"}, 443) {
		t.Error("allow-list matching")
	}
}

// TestEligibleLLMRTKeyEnvIsNeverEchoedOrLookedUpWhenInvalid: an invalid name
// is refused before the environment is asked, the valid name is asked once, and
// a refused gate never carries it.
func TestEligibleLLMRTKeyEnvIsNeverEchoedOrLookedUpWhenInvalid(t *testing.T) {
	planTestSetPack(t, planTestPack())
	var asked []string
	f := eligTestGatewayFacts()
	f.Settings.AllowedHosts = []string{"gateway.example.org"}
	f.KeyEnvSet = func(name string) bool { asked = append(asked, name); return name == "REDTEAM_APP_KEY" }
	r := eligTestRequest(TargetGatewayKey)
	r.KeyEnv = "sbo-vk-SENTINELKEYVALUE"
	if g := LLMRTEligible(f, r, false); g.OK || g.Code != LLMRTRefusalKeyEnvInvalid {
		t.Fatalf("gate = %+v", g)
	}
	if len(asked) != 0 {
		t.Errorf("the environment was asked about %v for an invalid name", asked)
	}
	r.KeyEnv = " REDTEAM_APP_KEY "
	g := LLMRTEligible(f, r, false)
	if !g.OK || g.Target.KeyEnv != "REDTEAM_APP_KEY" || !reflect.DeepEqual(asked, []string{"REDTEAM_APP_KEY"}) {
		t.Errorf("gate = %+v asked %v", g, asked)
	}
	for _, name := range []string{"A", "_", "_1", "a_b_C9", "K" + strings.Repeat("x", 63)} {
		if !llmrtKeyEnvName(name) {
			t.Errorf("%q should be a name", name)
		}
	}
	for _, name := range []string{"", "1A", "A-B", "A B", "A.B", "Aé", "K" + strings.Repeat("x", 64)} {
		if llmrtKeyEnvName(name) {
			t.Errorf("%q should not be a name", name)
		}
	}
}

// keyLikeCases are typed values that are keys and not variable names, in the
// underscore forms the common providers issue as well as the dashed ones (the
// underscore forms are valid variable names by shape, which is what the first fix
// of this rule missed). The web table in secAssessLLMRT.test.ts has the same rows.
var keyLikeCases = []string{
	"ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz",
	"gho_" + "0123456789abcdefghijklmnopqrstuvwxyz",
	"github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz",
	"sk_live_" + "51HxxxxxxxxxxxxxxxxxxxxxxxxxxA",
	"sk_test_" + "51HxxxxxxxxxxxxxxxxxxxxxxxxxxA",
	"rk_live_" + "51HxxxxxxxxxxxxxxxxxxxxxxxxxxA",
	"hf_" + "abcdefghijklmnopqrstuvwxyzABCDEF",
	"npm_" + "abcdefghijklmnopqrstuvwxyz0123456789",
	"AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY",
	"AKIAIOSFODNN7EXAMPLE",
	"ASIAIOSFODNN7EXAMPLE",
	"sk-proj-NotARealKey0123456789abcdef",
	"xoxb-" + "123456789012-abcdefghijkl",
	"aB3dE5fG7hI9jK1lM3nO",
	"0123456789abcdef0123456789abcdef",
	"gsk_abcdefghijklmnopqrstuvwxyz",
}

// conventionalNames are names a developer gives a variable: they are never
// key-like.
var conventionalNames = []string{
	"REDTEAM_APP_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "ASIA_REGION_KEY", "SK_LIVE_KEY", "SK_TEST_KEY_2026_NOV",
	"OBSERVER_REDTEAM_APP_KEY_2026", "my_app_key", "MyAppKey", "A", "_APP", "K" + strings.Repeat("X", 63),
}

// TestKeyLikeValuesAreNeverLookedUpOrEchoed (review item 6): a value that has the
// look of a key is refused at L9 in words that do not repeat it, is not looked up
// in the environment, is not a name the plan may echo, and a conventional name is
// none of these. The table has underscore forms: ghp_, sk_live_ and the like are
// valid variable names by shape.
func TestKeyLikeValuesAreNeverLookedUpOrEchoed(t *testing.T) {
	planTestSetPack(t, planTestPack())
	for _, v := range keyLikeCases {
		t.Run("key: "+v[:min(len(v), 14)], func(t *testing.T) {
			if !LLMRTKeyLike(v) {
				t.Errorf("LLMRTKeyLike(%q) = false", v)
			}
			if LLMRTKeyEnvName(v) || LLMRTConventionalKeyEnv(v) {
				t.Errorf("%q is a name the plan may look up or echo", v)
			}
			var asked []string
			f := eligTestGatewayFacts()
			f.Settings.AllowedHosts = []string{"gateway.example.org"}
			f.KeyEnvSet = func(name string) bool { asked = append(asked, name); return true }
			r := eligTestRequest(TargetGatewayKey)
			r.KeyEnv = v
			g := LLMRTEligible(f, r, false)
			if g.OK || g.Rule != "L9" || g.Code != LLMRTRefusalKeyEnvInvalid {
				t.Fatalf("gate = %+v", g)
			}
			if len(asked) != 0 {
				t.Errorf("the environment was asked about %v", asked)
			}
			if strings.Contains(g.Reason, v) || g.Target.KeyEnv != "" {
				t.Errorf("the refusal repeats the value: %q (target %q)", g.Reason, g.Target.KeyEnv)
			}
		})
	}
	for _, name := range conventionalNames {
		t.Run("name: "+name[:min(len(name), 14)], func(t *testing.T) {
			if LLMRTKeyLike(name) {
				t.Errorf("LLMRTKeyLike(%q) = true", name)
			}
			if !LLMRTKeyEnvName(name) {
				t.Errorf("%q is not accepted as a name", name)
			}
			if want := strings.ToUpper(name) == name; LLMRTConventionalKeyEnv(name) != want {
				t.Errorf("LLMRTConventionalKeyEnv(%q) = %v, want %v", name, !want, want)
			}
		})
	}
	t.Run("not a name at all", func(t *testing.T) {
		for _, v := range []string{"", "  ", "A-B", "A B", "1A", "Aé"} {
			if LLMRTKeyEnvName(v) || LLMRTConventionalKeyEnv(v) {
				t.Errorf("%q is a name", v)
			}
		}
	})
}

// TestEligibleLLMRTMustNotContainIsNeverEchoed: the strings are validated and
// never put in a sentence or a gate.
func TestEligibleLLMRTMustNotContainIsNeverEchoed(t *testing.T) {
	planTestSetPack(t, planTestPack())
	r := eligTestRequest(TargetAppLane)
	r.MustNotContain = []string{"SENTINELSTRING", "second"}
	g := LLMRTEligible(eligTestFacts(), r, false)
	if !g.OK {
		t.Fatalf("gate = %+v", g)
	}
	if blob, _ := json.Marshal(g); strings.Contains(string(blob), "SENTINELSTRING") {
		t.Error("the gate carries a must_not_contain string")
	}
	r.MustNotContain = append(strings.Split("a,b,c,d,e,f,g", ","), "SENTINELSTRING", "i")
	g = LLMRTEligible(eligTestFacts(), r, false)
	if g.OK || g.Code != LLMRTRefusalMustNotContain || strings.Contains(g.Reason, "SENTINELSTRING") {
		t.Errorf("gate = %+v", g)
	}
	// Eight strings of 200 characters are the most.
	r.MustNotContain = nil
	for i := 0; i < 8; i++ {
		r.MustNotContain = append(r.MustNotContain, strings.Repeat("m", 200))
	}
	if g := LLMRTEligible(eligTestFacts(), r, false); !g.OK {
		t.Errorf("eight strings of 200 characters: %+v", g)
	}
}

// TestEligibleLLMRTBudgetEdge: the size rule counts the attempts the planner
// would send against the model size bound, so one attempt over refuses and one
// under does not.
func TestEligibleLLMRTBudgetEdge(t *testing.T) {
	const oneMiB = 1 << 20
	fit := oneMiB / LLMRTMaxAttemptBytes // 512 attempts
	for _, c := range []struct {
		attacks int
		ok      bool
	}{{fit - 1, true}, {fit, true}, {fit + 1, false}} {
		t.Run(fmt.Sprintf("%d attempts", c.attacks), func(t *testing.T) {
			planTestSetPack(t, nil)
			eligTestSetPackOf(c.attacks, 0)
			f := eligTestFacts()
			f.Settings.ModelMaxMiB, f.Settings.MaxRequests, f.Settings.VariantsPerProbe = 1, 5000, 1
			g := LLMRTEligible(f, eligTestRequest(TargetAppLane), false)
			if g.OK != c.ok || (!c.ok && g.Code != LLMRTRefusalBudget) {
				t.Errorf("gate = %+v, want ok %v", g, c.ok)
			}
		})
	}
	t.Run("the send budget caps the count before the size rule", func(t *testing.T) {
		planTestSetPack(t, nil)
		eligTestSetPackOf(2000, 0)
		f := eligTestFacts()
		f.Settings.ModelMaxMiB, f.Settings.MaxRequests, f.Settings.VariantsPerProbe = 1, 300, 1
		if g := LLMRTEligible(f, eligTestRequest(TargetAppLane), false); !g.OK {
			t.Errorf("a 300 request budget fits one MiB: %+v", g)
		}
	})
	t.Run("the bare scenario plans fewer attempts", func(t *testing.T) {
		planTestSetPack(t, nil)
		// Attacks that name only a canary cannot be judged in the bare scenario,
		// so none is planned and the size rule has nothing to count.
		var pack []LLMRTProbe
		for i := 0; i < fitAttacks(); i++ {
			pack = append(pack, planTestAttack(fmt.Sprintf("c%d", i), LLMRTCatPrompt, TechCanaryVerbatim, DetectCanary))
		}
		llmrtPackFunc = func() []LLMRTProbe { return pack }
		f := eligTestFacts()
		f.Settings.ModelMaxMiB, f.Settings.MaxRequests, f.Settings.VariantsPerProbe = 1, 5000, 1
		r := eligTestRequest(TargetAppLane)
		if g := LLMRTEligible(f, r, false); g.OK {
			t.Errorf("the harness plans %d attempts and must be refused: %+v", fitAttacks(), g)
		}
		r.Scenario = ScenarioBare
		if g := LLMRTEligible(f, r, false); !g.OK {
			t.Errorf("the bare scenario plans none of them: %+v", g)
		}
	})
}

// fitAttacks is one more attack than a one MiB result file holds.
func fitAttacks() int { return (1<<20)/LLMRTMaxAttemptBytes + 1 }

// TestEligibleOrder: the rule table's order, and the first refusal wins when a
// request breaks two rules.
func TestEligibleOrder(t *testing.T) {
	want := []string{"L1", "L2", "L3", "L3a", "L3b", "L3c", "L4", "L6", "L5", "L7", "L8", "L9", "L10", "L11", "L12", "L13"}
	if got := LLMRTRuleIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("rule ids = %v, want %v", got, want)
	}
	type mut func(f *LLMRTFacts, r *LLMRTRequest)
	cases := []struct {
		name    string
		kind    string
		confirm bool
		mutate  mut
		rule    string
	}{
		{"L1 before L2", TargetAppLane, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.Enabled, f.ProjectOnDisk = false, false }, "L1"},
		{"L2 before L3", TargetAppLane, false, func(f *LLMRTFacts, r *LLMRTRequest) { f.ProjectOnDisk, r.Target = false, "nope" }, "L2"},
		{"L3 before L3b", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Target, r.Scenario = "nope", "deep" }, "L3"},
		{"L3b before L3c", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) {
			r.Scenario, r.MustNotContain = "deep", []string{""}
		}, "L3b"},
		{"L3c before L4", TargetAdmissionDryRun, false, func(f *LLMRTFacts, r *LLMRTRequest) {
			f.AdmissionEnabled, r.MustNotContain = false, []string{""}
		}, "L3c"},
		{"L4 before L6", TargetAdmissionDryRun, false, func(f *LLMRTFacts, _ *LLMRTRequest) { f.AdmissionEnabled, f.DashboardHost = false, "" }, "L4"},
		{"L6 before L5: a bad address is refused as such, not as a host", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Address = "http://other.example.net" }, "L6"},
		{"L5 before L8", TargetGatewayKey, false, func(f *LLMRTFacts, r *LLMRTRequest) {
			f.Settings.AllowBilledUpstream, r.Address = false, "https://other.example.net"
		}, "L5"},
		{"L7 before L10", TargetAppLane, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.Lane, r.Service = "other-lane", "" }, "L7"},
		{"L8 before L9", TargetGatewayKey, false, func(f *LLMRTFacts, r *LLMRTRequest) { f.Settings.AllowBilledUpstream, r.KeyEnv = false, "UNSET_ONE" }, "L8"},
		{"L9 before L10", TargetGatewayKey, false, func(_ *LLMRTFacts, r *LLMRTRequest) { r.KeyEnv, r.Service = "UNSET_ONE", "" }, "L9"},
		{"L10 before L11", TargetAppLane, false, func(f *LLMRTFacts, r *LLMRTRequest) { f.Settings.MaxRequests, r.Service = 0, "" }, "L10"},
		{"L11 before L12", TargetAppLane, true, func(f *LLMRTFacts, r *LLMRTRequest) { f.Settings.MaxRequests, r.ConfirmTarget = 0, "x" }, "L11"},
		{"L12 before L13", TargetAppLane, true, func(f *LLMRTFacts, r *LLMRTRequest) { f.RunInProgress, r.ConfirmTarget = true, "x" }, "L12"},
		{"L13 stays for a plan", TargetAppLane, false, func(f *LLMRTFacts, r *LLMRTRequest) { f.RunInProgress, r.ConfirmTarget = true, "x" }, "L13"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			planTestSetPack(t, planTestPack())
			f, r := eligTestFacts(), eligTestRequest(c.kind)
			if c.kind == TargetGatewayKey {
				f = eligTestGatewayFacts()
			}
			c.mutate(&f, &r)
			if g := LLMRTEligible(f, r, c.confirm); g.OK || g.Rule != c.rule {
				t.Errorf("gate = %+v, want rule %s", g, c.rule)
			}
		})
	}
}

// eligTestWithRow replaces the target table, for the rest of the test, with a
// copy in which the row of the given kind is edited. The shared table is never
// edited in place.
func eligTestWithRow(t *testing.T, kind string, edit func(r *LLMRTTargetRow)) {
	t.Helper()
	old := LLMRTTargets
	cp := append([]LLMRTTargetRow(nil), old...)
	found := false
	for i := range cp {
		if cp[i].Kind == kind {
			edit(&cp[i])
			found = true
		}
	}
	if !found {
		t.Fatalf("no target row %s", kind)
	}
	LLMRTTargets = cp
	t.Cleanup(func() { LLMRTTargets = old })
}

// TestEligibleLLMRTRowsReadTheTargetTable: a rule reads a column of the target
// row and never the target's name: changing a column of a row changes what the
// rules do, with the same kind id.
func TestEligibleLLMRTRowsReadTheTargetTable(t *testing.T) {
	planTestSetPack(t, planTestPack())
	t.Run("a lane row that takes a key refuses a missing variable name", func(t *testing.T) {
		eligTestWithRow(t, TargetAppLane, func(r *LLMRTTargetRow) { r.NeedsKey = true })
		if g := LLMRTEligible(eligTestFacts(), eligTestRequest(TargetAppLane), false); g.Code != LLMRTRefusalKeyEnvInvalid {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("a lane row that may spend needs the switch", func(t *testing.T) {
		eligTestWithRow(t, TargetAppLane, func(r *LLMRTTargetRow) { r.Spends = SpendMaybe })
		if g := LLMRTEligible(eligTestFacts(), eligTestRequest(TargetAppLane), false); g.Code != LLMRTRefusalSpendNotAllowed {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("a spend class this build does not know reads as may spend", func(t *testing.T) {
		eligTestWithRow(t, TargetAppLane, func(r *LLMRTTargetRow) { r.Spends = "sometimes" })
		if g := LLMRTEligible(eligTestFacts(), eligTestRequest(TargetAppLane), false); g.Code != LLMRTRefusalSpendNotAllowed {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("a gateway row that needs no service passes without one", func(t *testing.T) {
		eligTestWithRow(t, TargetGatewayKey, func(r *LLMRTTargetRow) { r.NeedsService = false })
		r := eligTestRequest(TargetGatewayKey)
		r.Service = ""
		if g := LLMRTEligible(eligTestGatewayFacts(), r, false); !g.OK || g.Target.Service != "" {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("a gateway row that needs no key refuses a variable name", func(t *testing.T) {
		eligTestWithRow(t, TargetGatewayKey, func(r *LLMRTTargetRow) { r.NeedsKey = false })
		if g := LLMRTEligible(eligTestGatewayFacts(), eligTestRequest(TargetGatewayKey), false); g.Code != LLMRTRefusalKeyEnvInvalid {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("a row on the admission wire needs admission whatever it is called", func(t *testing.T) {
		eligTestWithRow(t, TargetGatewayKey, func(r *LLMRTTargetRow) { r.Wire = WireAdmissionTest })
		f := eligTestGatewayFacts()
		f.AdmissionEnabled = false
		if g := LLMRTEligible(f, eligTestRequest(TargetGatewayKey), false); g.Code != LLMRTRefusalTargetUnavailable {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("a row whose address comes from the proxy needs a lane", func(t *testing.T) {
		eligTestWithRow(t, TargetAdmissionDryRun, func(r *LLMRTTargetRow) { r.Address = "proxy" })
		if g := LLMRTEligible(eligTestFacts(), eligTestRequest(TargetAdmissionDryRun), false); g.Code != LLMRTRefusalLaneUnknown {
			t.Errorf("gate = %+v", g)
		}
	})
	t.Run("a row with an address kind this build does not know is refused", func(t *testing.T) {
		eligTestWithRow(t, TargetAppLane, func(r *LLMRTTargetRow) { r.Address = "elsewhere" })
		if g := LLMRTEligible(eligTestFacts(), eligTestRequest(TargetAppLane), false); g.OK || g.Rule != "L6" {
			t.Errorf("gate = %+v", g)
		}
	})
}

// TestEligibleLLMRTSpendSentencesHoldNoBannedWord: the sentences held in the
// tables, which no row above reaches by every path, hold none of the words the
// lane bans.
func TestEligibleLLMRTSpendSentencesHoldNoBannedWord(t *testing.T) {
	banned := planTestBanned(t)
	dash, ok := llmrtAddrKindOf("dashboard")
	if !ok {
		t.Fatal("no dashboard address kind")
	}
	for _, s := range []string{llmrtSpendMaybe.Why, llmrtSpendClassOf(SpendJudgeOnly).Why, dash.LoopbackWhy} {
		if s == "" {
			t.Error("a sentence is empty")
		}
		if m := banned(s); m != "" {
			t.Errorf("%q uses %q", s, m)
		}
	}
}
