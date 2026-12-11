package zenpass

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestAllow(t *testing.T) {
	for _, tc := range []struct {
		in   string
		ok   bool
		call bool
	}{
		{"opencode.ai:443", true, true},
		{"OpenCode.AI.:443", true, true},
		{"models.opencode.ai:443", true, false},
		{"opencode.ai:80", false, false},
		{"evil.opencode.ai:443", false, false},
		{"opencode.ai.evil.com:443", false, false},
		{"api.anthropic.com:443", false, false},
		{"1.2.3.4:443", false, false},
		{"opencode.ai", false, false},
		{":443", false, false},
	} {
		h, ok := Allow(tc.in)
		if ok != tc.ok || h.Call != tc.call {
			t.Errorf("Allow(%q) = %+v %v, want ok=%v call=%v", tc.in, h, ok, tc.ok, tc.call)
		}
	}
}

func TestKeyed(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    KeyFacts
		want bool
	}{
		{"nothing", KeyFacts{}, false},
		{"env", KeyFacts{Env: "sk-x"}, true},
		{"blank env", KeyFacts{Env: "  "}, false},
		{"connection", KeyFacts{Connection: true}, true},
		{"config key", KeyFacts{ConfigKeys: []string{"", "sk"}}, true},
		{"public placeholder", KeyFacts{ConfigKeys: []string{"public"}}, false},
	} {
		if got, why := Keyed(tc.f); got != tc.want || got == (why == "") {
			t.Errorf("%s: Keyed = %v %q, want %v", tc.name, got, why, tc.want)
		}
	}
}

func TestLabelAndParse(t *testing.T) {
	if got := Label("opencode/big-pickle"); got != "big-pickle" {
		t.Fatalf("Label = %q", got)
	}
	if got := Label(""); got != UnknownModel {
		t.Fatalf("empty Label = %q", got)
	}
	if got := Label("a b/c@d"); got != "abcd" {
		t.Fatalf("Label strips = %q", got)
	}
	if got := Label(strings.Repeat("x", 300)); len(got) != labelMax {
		t.Fatalf("Label len = %d", len(got))
	}
	enc := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, tc := range []struct{ hdr, label, pass string }{
		{enc("big-pickle:tok"), "big-pickle", "tok"},
		{enc("big-pickle"), "big-pickle", ""},
		{enc("bad label:tok"), UnknownModel, "tok"},
		{"Bearer x", UnknownModel, ""},
		{"Basic !!!", UnknownModel, ""},
		{"", UnknownModel, ""},
	} {
		l, p := ParseProxyAuth(tc.hdr)
		if l != tc.label || p != tc.pass {
			t.Errorf("ParseProxyAuth(%q) = %q %q, want %q %q", tc.hdr, l, p, tc.label, tc.pass)
		}
	}
}

func TestNoProxy(t *testing.T) {
	got := NoProxy("corp.example, localhost", []string{"api.anthropic.com", ""})
	want := "corp.example,localhost,127.0.0.1,::1,api.anthropic.com,registry.npmjs.org,models.dev"
	if got != want {
		t.Fatalf("NoProxy = %q\nwant %q", got, want)
	}
	for _, h := range Hosts {
		if strings.Contains(","+got+",", ","+h.Name+",") {
			t.Fatalf("NoProxy lists pass-through host %s", h.Name)
		}
	}
}
