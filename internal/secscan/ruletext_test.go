package secscan

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secfinding/sarif"
)

// TestRuleTitleAndHelpLink: a rule's static title is cleaned and capped,
// a title that carries a link is refused, and a help link is kept only on
// https to an allowed host.
func TestRuleTitleAndHelpLink(t *testing.T) {
	t.Parallel()
	if got := RuleTitle(sarif.Rule{ID: "AWS-0086", Name: "Misconfiguration", ShortDescription: "S3 Access block\nshould block public ACL"}); got != "S3 Access block should block public ACL" {
		t.Errorf("title %q", got)
	}
	if got := RuleTitle(sarif.Rule{ID: "x", ShortDescription: "see https://evil.example/a", Name: "Name only"}); got != "Name only" {
		t.Errorf("link title not refused: %q", got)
	}
	if got := RuleTitle(sarif.Rule{ID: "x", ShortDescription: strings.Repeat("a", 500)}); len([]rune(got)) != MaxRuleTitle || !strings.HasSuffix(got, "...") {
		t.Errorf("not capped: %d", len(got))
	}
	avd := []string{"avd.aquasec.com"}
	for raw, want := range map[string]string{
		"https://avd.aquasec.com/misconfig/aws-0086":      "https://avd.aquasec.com/misconfig/aws-0086",
		"http://avd.aquasec.com/misconfig/aws-0086":       "",
		"https://evil.example/aws-0086":                   "",
		"https://user@avd.aquasec.com/x":                  "",
		"https://avd.aquasec.com:8443/x":                  "",
		"javascript:alert(1)":                             "",
		"https://avd.aquasec.com/x\"onmouseover=alert(1)": "",
	} {
		if got := HelpLink(raw, avd); got != want {
			t.Errorf("HelpLink(%q) = %q, want %q", raw, got, want)
		}
	}
	if HelpLink("https://docs.docker.com/x", []string{AnyHelpHost}) == "" {
		t.Error("any-host row refused an https link")
	}
}
