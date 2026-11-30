package aigwadmin

import (
	"strings"
	"testing"
)

func strp(s string) *string { return &s }

func testAddress() Address {
	return Address{
		Mode: "single", BaseURL: strp("https://gw.example.test/ai"),
		Upstreams: []AddressUpstream{
			{UpstreamID: "openai", Kind: "openai_compatible", Enabled: true, Client: "openai", ClientBaseURL: strp("https://gw.example.test/ai/openai/v1")},
			{UpstreamID: "claude", Kind: "anthropic", Enabled: true, Client: "anthropic", ClientBaseURL: strp("https://gw.example.test/ai/claude")},
			{UpstreamID: "az", Kind: "azure_openai", Enabled: false, Client: "azure_openai", ClientBaseURL: strp("https://gw.example.test/ai/az")},
			{UpstreamID: "br", Kind: "bedrock", Enabled: true, Client: "bedrock", ClientBaseURL: strp("https://gw.example.test/ai/br")},
			{UpstreamID: "gem", Kind: "gemini", Enabled: true, Client: "gemini", ClientBaseURL: strp("https://gw.example.test/ai/gem")},
			{UpstreamID: "oldgem", Kind: "gemini", Enabled: true, Client: "openai", ClientBaseURL: strp("https://gw.example.test/ai/oldgem/v1")},
		},
	}
}

// TestEnvClientRows: one case per client-family row, plus a client with no
// row of its own.
func TestEnvClientRows(t *testing.T) {
	cases := []struct {
		upstream, urlVar, keyVar string
	}{
		{"openai", "OPENAI_BASE_URL", "OPENAI_API_KEY"},
		{"claude", "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY"},
		{"az", "AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_API_KEY"},
		// No key variable for Gemini: see TestEnvGeminiPrintsNoProviderKeyVar.
		{"gem", "GOOGLE_GEMINI_BASE_URL", ""},
		{"br", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.upstream, func(t *testing.T) {
			res, err := EnvLines(testAddress(), tc.upstream, "/home/u/app.key")
			if err != nil {
				t.Fatal(err)
			}
			if res.GatewayURL != "https://gw.example.test/ai/"+tc.upstream {
				t.Fatalf("gateway url = %s", res.GatewayURL)
			}
			names := map[string]EnvLine{}
			for _, l := range res.Lines {
				names[l.Name] = l
			}
			if names[EnvGatewayURL].Value != res.GatewayURL || names[EnvGatewayKey].KeyFile != "/home/u/app.key" || names[EnvGatewayKey].Value != "" {
				t.Fatalf("lines = %+v", res.Lines)
			}
			if tc.urlVar == "" {
				if len(res.Lines) != 2 {
					t.Fatalf("a client with no row got %+v", res.Lines)
				}
				return
			}
			if names[tc.urlVar].Value != res.ClientBaseURL || (tc.keyVar != "" && names[tc.keyVar].KeyFile == "") {
				t.Fatalf("client lines = %+v", res.Lines)
			}
		})
	}
}

func TestEnvPickAndRefusals(t *testing.T) {
	if _, err := EnvLines(testAddress(), "", ""); err == nil || !strings.Contains(err.Error(), "several upstreams") {
		t.Fatalf("several: %v", err)
	}
	if _, err := EnvLines(testAddress(), "nope", ""); err == nil || !strings.Contains(err.Error(), "no upstream") {
		t.Fatalf("absent: %v", err)
	}
	one := Address{BaseURL: strp("https://gw/ai"), Upstreams: []AddressUpstream{{UpstreamID: "x", Enabled: true, Client: "openai"}}}
	if res, err := EnvLines(one, "", ""); err != nil || res.UpstreamID != "x" {
		t.Fatalf("one: %+v %v", res, err)
	}
	noBase := Address{Listener: ":8443", Upstreams: one.Upstreams}
	if _, err := EnvLines(noBase, "x", ""); err == nil || !strings.Contains(err.Error(), ":8443") {
		t.Fatalf("no base: %v", err)
	}
	if res, _ := EnvLines(testAddress(), "az", ""); !strings.Contains(res.Lines[0].Comment, "is off") {
		t.Fatalf("a disabled upstream is not called out: %+v", res.Lines[0])
	}
}

func TestRender(t *testing.T) {
	res, _ := EnvLines(testAddress(), "openai", "/home/u/my app.key")
	sh, err := Render(res, FormatShell)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"export SUPERBASED_AI_GATEWAY_URL='https://gw.example.test/ai/openai'",
		`export SUPERBASED_AI_GATEWAY_KEY="$(cat '/home/u/my app.key')"`,
		"export OPENAI_BASE_URL='https://gw.example.test/ai/openai/v1'",
	} {
		if !strings.Contains(sh, want) {
			t.Fatalf("shell output lacks %q:\n%s", want, sh)
		}
	}
	env, _ := Render(res, FormatDotenv)
	if !strings.Contains(env, "SUPERBASED_AI_GATEWAY_URL='https://gw.example.test/ai/openai'\n") || !strings.Contains(env, "# SUPERBASED_AI_GATEWAY_KEY= the key in /home/u/my app.key") {
		t.Fatalf("dotenv:\n%s", env)
	}
	js, _ := Render(res, FormatJSON)
	if !strings.Contains(js, `"key_file": "/home/u/my app.key"`) {
		t.Fatalf("json:\n%s", js)
	}
	noKey, _ := EnvLines(testAddress(), "openai", "")
	sh, _ = Render(noKey, FormatShell)
	if !strings.Contains(sh, "# export SUPERBASED_AI_GATEWAY_KEY=<your sbo-vk- gateway key>") || !strings.Contains(sh, "keys mint --out") {
		t.Fatalf("no key file:\n%s", sh)
	}
	if _, err := Render(res, "yaml"); err == nil {
		t.Fatal("yaml accepted")
	}
	if got := ShellQuote("a'b"); got != `'a'\''b'` {
		t.Fatalf("ShellQuote = %s", got)
	}
}

// TestEnvLeavesOutAWrongClientFamily: an older server names native Gemini's
// client "openai"; env prints no OPENAI_* lines for it.
func TestEnvLeavesOutAWrongClientFamily(t *testing.T) {
	res, err := EnvLines(testAddress(), "oldgem", "/k")
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := Render(res, FormatShell)
	if strings.Contains(sh, "OPENAI_") || !strings.Contains(sh, "names no gemini client address") || !strings.Contains(sh, "SUPERBASED_AI_GATEWAY_URL") {
		t.Fatalf("shell:\n%s", sh)
	}
}

// TestEnvRefusesInjectedText: server-supplied text that would let `eval`
// run something is refused, never printed.
func TestEnvRefusesInjectedText(t *testing.T) {
	cases := []struct {
		name string
		a    Address
		key  string
	}{
		{"upstream id with a line break", Address{BaseURL: strp("https://gw/ai"), Upstreams: []AddressUpstream{{UpstreamID: "x\nrm -rf ~", Enabled: true, Client: "openai"}}}, ""},
		{"upstream id with a quote", Address{BaseURL: strp("https://gw/ai"), Upstreams: []AddressUpstream{{UpstreamID: "x';id;'", Enabled: true, Client: "openai"}}}, ""},
		{"base url with a substitution", Address{BaseURL: strp("https://gw/$(id)"), Upstreams: []AddressUpstream{{UpstreamID: "x", Enabled: true, Client: "openai"}}}, ""},
		{"client url with a quote", Address{BaseURL: strp("https://gw/ai"), Upstreams: []AddressUpstream{{UpstreamID: "x", Enabled: true, Client: "openai", ClientBaseURL: strp("https://gw/ai/x'; id; '")}}}, ""},
		{"base url with a newline", Address{BaseURL: strp("https://gw/ai\nexport X=1"), Upstreams: []AddressUpstream{{UpstreamID: "x", Enabled: true, Client: "openai"}}}, ""},
		{"key file with a newline", Address{BaseURL: strp("https://gw/ai"), Upstreams: []AddressUpstream{{UpstreamID: "x", Enabled: true, Client: "openai"}}}, "/k\nid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EnvLines(tc.a, "", tc.key); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if got := commentText("a\nb\rc\x00d"); got != "a b c d" {
		t.Fatalf("commentText = %q", got)
	}
}

// TestEnvGeminiPrintsNoProviderKeyVar (integration review of
// merge/w4-assist, item 4): the Google Gen AI Python SDK reads
// GEMINI_API_KEY but ignores GOOGLE_GEMINI_BASE_URL, so a GEMINI_API_KEY
// line would send the gateway's virtual key to generativelanguage
// .googleapis.com. env prints the base URL and the superbased key only, in
// every format, and says to set the base URL and the key in code.
func TestEnvGeminiPrintsNoProviderKeyVar(t *testing.T) {
	for _, keyFile := range []string{"/home/u/app.key", ""} {
		res, err := EnvLines(testAddress(), "gem", keyFile)
		if err != nil {
			t.Fatal(err)
		}
		for _, format := range []string{FormatShell, FormatDotenv, FormatJSON} {
			out, err := Render(res, format)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(out, "\n") {
				if format == FormatJSON {
					break // its lines are checked by name below
				}
				if strings.Contains(line, "GEMINI_API_KEY") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
					t.Fatalf("%s (key file %q): a GEMINI_API_KEY line that is not a comment:\n%s", format, keyFile, out)
				}
				if strings.Contains(line, "GOOGLE_API_KEY") {
					t.Fatalf("%s: a GOOGLE_API_KEY line:\n%s", format, out)
				}
			}
			if format == FormatJSON {
				if strings.Contains(out, `"name": "GEMINI_API_KEY"`) {
					t.Fatalf("json names GEMINI_API_KEY:\n%s", out)
				}
				continue
			}
			for _, want := range []string{"GOOGLE_GEMINI_BASE_URL", EnvGatewayKey, "http_options", "in code", "app_endpoint_not_allowed", "openai_compatible"} {
				if !strings.Contains(out, want) {
					t.Fatalf("%s lacks %q:\n%s", format, want, out)
				}
			}
		}
	}
}
