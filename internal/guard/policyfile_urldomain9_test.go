package guard

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestURLDomainEncodedDot (NETRULE-2 round 9, MUST-1): a url_domain that
// is an IP literal matches a URL whose dots are percent-encoded.
func TestURLDomainEncodedDot(t *testing.T) {
	t.Parallel()
	body := "[[rule]]\nid = 'U-T'\ncategory = 'exfil'\ndecision = 'deny'\nmatch.url_domain = '169.254.169.254'\n"
	pf, err := parsePolicyFile([]byte(body), layerUser)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	eng, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u", Disabled: builtinIDs(), ExtraRules: pf.rules})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	for target, hit := range map[string]bool{
		"http://169%2e254%2e169%2e254/latest/": true,
		"http://169%2E254%2E169%2E254/latest/": true,
		"http://169.254.169%2e254/latest/":     true,
		"http://169%2e254%2e169%2e253/latest/": false,
	} {
		v := eng.Evaluate(policy.Event{Kind: policy.KindToolCall, ActionType: "web_fetch", Target: target})
		if got := v.RuleID == "U-T" && v.Decision == policy.DecisionDeny; got != hit {
			t.Errorf("%q = %s/%s, want hit %v", target, v.RuleID, v.Decision, hit)
		}
	}
}

// TestURLDomainLoadForms (NETRULE-2 round 9, NIT-1): a url_domain loads
// only as a bare host name or an IP literal; a value that would load and
// match nothing (a scheme, a port, a path, a wildcard, a percent escape,
// an empty label) is refused, and the message names the accepted forms.
func TestURLDomainLoadForms(t *testing.T) {
	t.Parallel()
	load := func(dom string) error {
		body := "[[rule]]\nid = 'U-T'\ncategory = 'exfil'\ndecision = 'deny'\nmatch.url_domain = '" + dom + "'\n"
		_, err := parsePolicyFile([]byte(body), layerUser)
		return err
	}
	for _, dom := range []string{
		"[ ]", "..", "[", "https://pastebin.com", "*.pastebin.com", "pastebin.com:",
		"pastebin.com:443", "[fd00:ec2::254]:80", "%70astebin.com", ".pastebin.com",
		"pastebin..com", "pastebin.com/raw", "user@pastebin.com", "paste bin.com",
		"fe80::1%eth0", "[fe80::1%25eth0]", "fd00:ec2::254:80:1:2:3:4",
	} {
		err := load(dom)
		if err == nil {
			t.Errorf("url_domain %q loaded, want a load error", dom)
			continue
		}
		if msg := err.Error(); !strings.Contains(msg, "bare host name") && !strings.Contains(msg, "names no host") {
			t.Errorf("url_domain %q: error %q does not name the accepted forms", dom, msg)
		}
	}
	for _, dom := range []string{
		"pastebin.com", "PasteBin.com.", "api.pastebin.com", "my_host.internal", "localhost",
		"169.254.169.254", "[fd00:ec2::254]", "fd00:ec2::254", "2852039166", "xn--fsq.com", "\u4f8b.com",
		"::ffff:169.254.169.254", "::1", "0251.0376.0251.0376",
	} {
		if err := load(dom); err != nil {
			t.Errorf("url_domain %q refused: %v", dom, err)
		}
	}
}
