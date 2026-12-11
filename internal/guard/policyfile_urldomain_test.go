package guard

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestURLDomainReadsEverySpelling (NETRULE-2): a url_domain rule reads a
// tool call's URL as any client may read the slashes after the scheme
// (policy.URLHosts), so a fetch tool that reaches pastebin.com through
// `https:/pastebin.com` or `https:\\pastebin.com` is matched, through the
// engine, in enforce mode.
func TestURLDomainReadsEverySpelling(t *testing.T) {
	t.Parallel()
	body := "[[rule]]\nid = 'U-T'\ncategory = 'exfil'\ndecision = 'deny'\nmatch.url_domain = 'pastebin.com'\n"
	pf, err := parsePolicyFile([]byte(body), layerUser)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	eng, err := policy.New(policy.Config{
		Mode: policy.ModeEnforce, Home: "/home/u",
		Disabled:   builtinIDs(),
		ExtraRules: pf.rules,
	})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	cases := []struct {
		target string
		hit    bool
	}{
		{"https://pastebin.com/raw/x", true},
		{"https:/pastebin.com/raw/x", true},
		{"https:///api.pastebin.com/raw/x", true},
		{`https:\\pastebin.com\raw\x`, true},
		{"HTTPS://PasteBin.com./raw/x", true},
		{"https://pastebin.com:443/raw/x", true},
		{"https://user@pastebin.com/raw/x", true},
		{"https://a@b@pastebin.com/raw/x", true},
		{`https://pastebin.com\@example.com/x`, true},
		{"https://notpastebin.com/x", false},
		{"https://pastebin.com.example.net/x", false},
		{"https://pastebin.com@example.net/x", false},
		{"pastebin.com tips", false},
	}
	for _, tc := range cases {
		ev := policy.Event{Kind: policy.KindToolCall, ActionType: "web_fetch", Target: tc.target}
		v := eng.Evaluate(ev)
		if got := v.RuleID == "U-T" && v.Decision == policy.DecisionDeny; got != tc.hit {
			t.Errorf("%q = %s/%s, want hit %v", tc.target, v.RuleID, v.Decision, tc.hit)
		}
	}
}

// TestURLDomainPortAndIPLiteral (NETRULE-2 round 8): an empty port is the
// scheme's default port, and a url_domain that is an IP literal matches the
// same address however the URL or the rule spells it (brackets, an
// alternate IPv4 radix). A url_domain that names no host is a load error.
func TestURLDomainPortAndIPLiteral(t *testing.T) {
	t.Parallel()
	engine := func(t *testing.T, dom string) *policy.Engine {
		t.Helper()
		body := "[[rule]]\nid = 'U-T'\ncategory = 'exfil'\ndecision = 'deny'\nmatch.url_domain = '" + dom + "'\n"
		pf, err := parsePolicyFile([]byte(body), layerUser)
		if err != nil {
			t.Fatalf("parse %q: %v", dom, err)
		}
		eng, err := policy.New(policy.Config{
			Mode: policy.ModeEnforce, Home: "/home/u",
			Disabled:   builtinIDs(),
			ExtraRules: pf.rules,
		})
		if err != nil {
			t.Fatalf("engine: %v", err)
		}
		return eng
	}
	cases := []struct {
		dom, target string
		hit         bool
	}{
		{"pastebin.com", "https://pastebin.com:/raw/x", true},
		{"pastebin.com", "https://pastebin.com.:/raw/x", true},
		{"pastebin.com", "https://u:p@pastebin.com:/raw/x", true},
		{"pastebin.com", "https://pastebin.com:x/raw/x", false},
		{"[fd00:ec2::254]", "https://[fd00:ec2::254]/latest/", true},
		{"[fd00:ec2::254]", "https://[fd00:ec2::254]:80/latest/", true},
		{"[fd00:ec2::254]", "https://[fd00:ec2::254]:/latest/", true},
		{"[fd00:ec2::254]", "https://u@[fd00:ec2::254]/latest/", true},
		{"[fd00:ec2::254]", "https://[FD00:EC2:0::254]/latest/", true},
		{"[fd00:ec2::254]", "https://[fd00:ec2::255]/latest/", false},
		{"fd00:ec2::254", "https://[fd00:ec2::254]/latest/", true},
		{"fd00:ec2::254", "https://[fd00:ec2::254]:/latest/", true},
		{"169.254.169.254", "http://169.254.169.254:/latest/", true},
		{"169.254.169.254", "http://2852039166/latest/", true},
		{"169.254.169.254", "http://0xa9fea9fe/latest/", true},
		{"169.254.169.254", "http://169.254.169.254.example.net/latest/", false},
		{"169.254.169.254", "http://169.254.169.253/latest/", false},
	}
	engs := map[string]*policy.Engine{}
	for _, tc := range cases {
		eng := engs[tc.dom]
		if eng == nil {
			eng = engine(t, tc.dom)
			engs[tc.dom] = eng
		}
		ev := policy.Event{Kind: policy.KindToolCall, ActionType: "web_fetch", Target: tc.target}
		v := eng.Evaluate(ev)
		if got := v.RuleID == "U-T" && v.Decision == policy.DecisionDeny; got != tc.hit {
			t.Errorf("url_domain %q, %q = %s/%s, want hit %v", tc.dom, tc.target, v.RuleID, v.Decision, tc.hit)
		}
	}
	for _, dom := range []string{"[]", ".", " "} {
		body := "[[rule]]\nid = 'U-E'\ncategory = 'exfil'\ndecision = 'deny'\nmatch.url_domain = '" + dom + "'\n"
		if _, err := parsePolicyFile([]byte(body), layerUser); err == nil {
			t.Errorf("url_domain %q loaded, want a load error", dom)
		}
	}
}

// TestURLDomainPercentEncodedHost (NETRULE-2 round 8, S9): a fetch tool
// decodes a percent-encoded host before it dials it.
func TestURLDomainPercentEncodedHost(t *testing.T) {
	t.Parallel()
	body := "[[rule]]\nid = 'U-T'\ncategory = 'exfil'\ndecision = 'deny'\nmatch.url_domain = 'pastebin.com'\n"
	pf, err := parsePolicyFile([]byte(body), layerUser)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	eng, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u", Disabled: builtinIDs(), ExtraRules: pf.rules})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	for target, hit := range map[string]bool{
		"https://%70astebin.com/raw/x":     true,
		"https://api.%70astebin.com/raw/x": true,
		"https:/%70astebin.com/raw/x":      true,
		"https://pastebin.com%2f/raw/x":    false,
		"https://example.com/%70astebin":   false,
	} {
		v := eng.Evaluate(policy.Event{Kind: policy.KindToolCall, ActionType: "web_fetch", Target: target})
		if got := v.RuleID == "U-T" && v.Decision == policy.DecisionDeny; got != hit {
			t.Errorf("%q = %s/%s, want hit %v", target, v.RuleID, v.Decision, hit)
		}
	}
}
