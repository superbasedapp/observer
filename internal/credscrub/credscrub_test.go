package credscrub

import (
	"encoding/json"
	"strings"
	"testing"
)

// Fake key shapes. None is a real key.
const (
	fakeOpenAI     = "sk-proj-AbCdEf0123456789GhIjKl_mnOpQr45"
	fakeAnthropic  = "sk-ant-api03-ZyXwVu9876543210TsRqPo"
	fakeGoogle     = "AIzaSyD0123456789abcdefGHIJKLMNOPqrst"
	fakeAzure      = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	fakeAWSSecret  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	fakeAWSID      = "AKIAIOSFODNN7EXAMPLE"
	fakeFireworks  = "fw_3ZabcDEF0123456789ghijKLMN"
	fakeCerebras   = "csk-9k8j7h6g5f4d3s2a1q0w9e8r7t6y5u4i3o2p1"
	fakeJWT        = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	fakeAdminToken = "sbo-at-abcdefgh234567abcdefgh234567abcdefgh234567abcdefgh23"
	fakeVirtualKey = "sbo-vk-abcdefgh234567abcdefgh234567abcdefgh234567abcdefgh23"
)

func TestFindTable(t *testing.T) {
	cases := []struct {
		name string
		args map[string]any
		mode Mode
		want bool
	}{
		// Caught.
		{"credential name", map[string]any{"secret": "x"}, Strict, true},
		{"credential name, any case and dash", map[string]any{"X-Api-Key": "x"}, Strict, true},
		{"key at the start", map[string]any{"name": fakeOpenAI}, Strict, true},
		{"key inside a name", map[string]any{"name": "prod openai " + fakeOpenAI}, Strict, true},
		{"anthropic key after a colon", map[string]any{"label": "key:" + fakeAnthropic}, Strict, true},
		{"google key in a query", map[string]any{"base_url": "https://generativelanguage.googleapis.com/v1?key=" + fakeGoogle}, Strict, true},
		{"query credential name, short value", map[string]any{"base_url": "https://h.example/v1?api_key=abc"}, Strict, true},
		{"userinfo password", map[string]any{"base_url": "https://u:" + fakeOpenAI + "@api.example.com/v1"}, Strict, true},
		{"userinfo password, any value", map[string]any{"base_url": "https://admin:hunter2@api.example.com"}, Strict, true},
		{"JSON string", map[string]any{"label": `{"api_key":"` + fakeOpenAI + `"}`}, Strict, true},
		{"JSON string, key value only", map[string]any{"label": `["x", "` + fakeGoogle + `"]`}, Strict, true},
		{"azure 32-hex", map[string]any{"name": fakeAzure}, Strict, true},
		{"aws secret", map[string]any{"label": "secret " + fakeAWSSecret}, Strict, true},
		{"aws key id", map[string]any{"label": fakeAWSID}, Strict, true},
		{"fireworks", map[string]any{"name": fakeFireworks}, Strict, true},
		{"cerebras", map[string]any{"name": fakeCerebras}, Strict, true},
		{"jwt", map[string]any{"name": fakeJWT}, Strict, true},
		// superbased's own admin API token and virtual key, as apitoken.Mint and
		// aigateway.MintVirtualKey write them (sbo-at-/sbo-vk- + 52 base32).
		{"admin api token", map[string]any{"label": "token " + fakeAdminToken}, Strict, true},
		{"virtual key", map[string]any{"label": fakeVirtualKey}, Strict, true},
		{"bearer value", map[string]any{"label": "Bearer abcdefghij0123456789"}, Strict, true},
		{"nested", map[string]any{"items": []any{map[string]any{"ok": "x"}, map[string]any{"label": fakeOpenAI}}}, Strict, true},
		{"trace mode still catches a prefixed key in an id", map[string]any{"upstream_id": fakeOpenAI}, Trace, true},
		{"strict catches hex in an id field", map[string]any{"upstream_id": fakeAzure}, Strict, true},

		// Not caught: ordinary names and ids.
		{"plain", map[string]any{"kind": "anthropic", "base_url": "https://api.anthropic.com"}, Strict, false},
		{"sbo_ name", map[string]any{"name": "sbo_reporting_bot"}, Strict, false},
		{"sbo-at- word", map[string]any{"name": "sbo-at-reporting"}, Strict, false},
		{"hf_ name", map[string]any{"name": "hf_inference_prod"}, Strict, false},
		{"hf_ long name", map[string]any{"name": "hf_inference_production_east_2026"}, Strict, false},
		{"pk- name", map[string]any{"name": "pk-customer-portal-2026"}, Strict, false},
		{"rk_ name", map[string]any{"name": "rk_reporting"}, Strict, false},
		{"sk- word", map[string]any{"name": "sk-x"}, Strict, false},
		{"sk- hyphenated name", map[string]any{"name": "sk-learn-model-runner-prod"}, Strict, false},
		{"upstream id", map[string]any{"upstream_id": "up-0123456789abcdef"}, Strict, false},
		{"trace keeps a trace id", map[string]any{"trace_id": fakeAzure}, Trace, false},
		{"trace keeps a path view", map[string]any{"view": "sessions/{id}/messages", "path": map[string]any{"id": fakeAzure}}, Trace, false},
		{"empty credential name", map[string]any{"secret_ref": ""}, Strict, false},
		{"url without credentials", map[string]any{"base_url": "https://bedrock-runtime.us-east-1.amazonaws.com/v1/projects/p/locations/l?alt=sse"}, Strict, false},
		{"path not an aws secret", map[string]any{"base_url": "https://x.example/v1/projects/abc/locations/us/publishers"}, Strict, false},
		{"model ids", map[string]any{"model": "claude-haiku-5-5", "models": []any{"gpt-5-nano", "openai/gpt-5.6-luna"}}, Strict, false},
	}
	for _, c := range cases {
		f, got := Find(c.args, c.mode)
		if got != c.want {
			t.Errorf("%s: found=%t (%+v), want %t", c.name, got, f, c.want)
		}
	}
}

func TestScrubbedCopiesAndRedactInPlaceBlanks(t *testing.T) {
	args := map[string]any{
		"name": "prod " + fakeOpenAI, "kind": "openai_compatible", "secret": fakeAnthropic,
		"nested": []any{map[string]any{"base_url": "https://h.example?key=" + fakeGoogle}},
	}
	out := Scrubbed(args, Trace)
	raw, _ := json.Marshal(out)
	for _, k := range []string{fakeOpenAI, fakeAnthropic, fakeGoogle} {
		if strings.Contains(string(raw), k) {
			t.Fatalf("Scrubbed kept a key: %s", raw)
		}
	}
	if !strings.Contains(string(raw), `"kind":"openai_compatible"`) {
		t.Fatalf("Scrubbed dropped a plain field: %s", raw)
	}
	orig, _ := json.Marshal(args)
	if !strings.Contains(string(orig), fakeOpenAI) {
		t.Fatal("Scrubbed must not modify its input")
	}
	RedactInPlace(args, Strict)
	raw, _ = json.Marshal(args)
	for _, k := range []string{fakeOpenAI, fakeAnthropic, fakeGoogle} {
		if strings.Contains(string(raw), k) {
			t.Fatalf("RedactInPlace kept a key: %s", raw)
		}
	}
}

func TestFindNeverReportsTheValue(t *testing.T) {
	f, ok := Find(map[string]any{"name": "x " + fakeOpenAI}, Strict)
	if !ok || strings.Contains(f.Path+f.Rule, fakeOpenAI) || f.Path != "name" || f.Rule != RulePrefix {
		t.Fatalf("finding = %+v", f)
	}
}

// TestRedactTextKeepsTheProse: each credential in free text (a key-shaped
// token, a bearer value, a URL carrying one) is replaced by the marker and
// the rest of the text kept; a JSON document has its credentials replaced;
// text with none is returned as it is. Find never finds one afterwards.
func TestRedactTextKeepsTheProse(t *testing.T) {
	const m = "[redacted credential]"
	cases := []struct {
		name, in, want string
		n              int
	}{
		{"no credential", "Set up the gateway for team blue, model claude-haiku-5-5, budget 20 USD.", "", 0},
		{"one key", "my key is " + fakeOpenAI + ", please add it", "my key is " + m + ", please add it", 1},
		{"two keys", fakeAnthropic + " and " + fakeGoogle, m + " and " + m, 2},
		{"bearer value", "use Authorization: Bearer abcdefghijklmnop1234 thanks", "use Authorization: Bearer " + m + " thanks", 1},
		{"url query key", "the endpoint is https://x.example/v1?key=abc123 ok", "the endpoint is " + m + " ok", 1},
		{"url userinfo", "(https://user:pw@db.example/x)", "(" + m + ")", 1},
		{"jwt", "token " + fakeJWT, "token " + m, 1},
		{"aws pair", fakeAWSID + " / " + fakeAWSSecret, m + " / " + m, 2},
	}
	for _, c := range cases {
		got, n := RedactText(c.in, Strict, m)
		want := c.want
		if c.n == 0 {
			want = c.in
		}
		if got != want || n != c.n {
			t.Fatalf("%s: RedactText = %q, %d; want %q, %d", c.name, got, n, want, c.n)
		}
		if _, found := Find(got, Strict); found {
			t.Fatalf("%s: a credential is left in %q", c.name, got)
		}
	}
	// A JSON document whose field name marks a credential.
	got, n := RedactText(`{"provider":"openai","api_key":"not-key-shaped"}`, Strict, m)
	if n == 0 || strings.Contains(got, "not-key-shaped") || !strings.Contains(got, "openai") {
		t.Fatalf("json: %q, %d", got, n)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(got), &doc); err != nil || doc["api_key"] != m || doc["provider"] != "openai" {
		t.Fatalf("json: %q is not the document with the key replaced (%v)", got, err)
	}
	// A key-shaped value in a document is replaced the same way.
	got, n = RedactText(`{"note":"use `+fakeFireworks+`"}`, Strict, m)
	if n != 1 || strings.Contains(got, fakeFireworks) {
		t.Fatalf("json value: %q, %d", got, n)
	}
}

// Review fix 2: in free text an id of a key's shape (a trace id, a member
// id) survives; a prefixless key shape is redacted only after a credential
// cue. Prefixed keys, tokens and URL credentials stay unconditional.
func TestRedactTextKeepsIDsAndRedactsCuedSecrets(t *testing.T) {
	const m = "[redacted credential]"
	for _, in := range []string{
		"explain trace 4bf92f3577b34da6a3ce929d0e0e4736 please",
		"mint a key for user 0a1b2c3d4e5f60718293a4b5c6d7e8f9",
		"session 0a1b2c3d4e5f60718293a4b5c6d7e8f9 and object wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"https://x.example/traces?trace_id=4bf92f3577b34da6a3ce929d0e0e4736",
	} {
		if got, n := RedactText(in, Strict, m); n != 0 || got != in {
			t.Fatalf("an id was redacted: %q -> %q (%d)", in, got, n)
		}
	}
	for in, want := range map[string]string{
		"my key 0a1b2c3d4e5f60718293a4b5c6d7e8f9":                           "my key " + m,
		"the secret is 0a1b2c3d4e5f60718293a4b5c6d7e8f9 now":                "the secret is " + m + " now",
		"aws_secret_access_key " + fakeAWSSecret:                            "aws_secret_access_key " + m,
		"use " + fakeOpenAI + " for trace 4bf92f3577b34da6a3ce929d0e0e4736": "use " + m + " for trace 4bf92f3577b34da6a3ce929d0e0e4736",
	} {
		if got, n := RedactText(in, Strict, m); got != want || n != 1 {
			t.Fatalf("RedactText(%q) = %q, %d; want %q", in, got, n, want)
		}
	}
}

// Review fix 3: a URL credential inside a word (backticks, a markdown link,
// "see:https://...") and an assignment to a credential name are redacted,
// the rest of the text kept. Fake values only.
func TestRedactTextFindsURLAndAssignmentCredentials(t *testing.T) {
	const m = "[redacted credential]"
	for in, want := range map[string]string{
		"connect with `postgres://admin:S3cretPassw0rd@db.internal:5432/x` today": "connect with `" + m + "` today",
		"see [db](https://admin:pw@h/x) for it":                                   "see [db](" + m + ") for it",
		"see:https://admin:pw@h/x.":                                               "see:" + m + ".",
		"password: hunter2hunter2":                                                "password: " + m,
		"set api_key=Tr0ub4dor-and-3 in the file":                                 "set api_key=" + m + " in the file",
		`client_secret = "Zx9-fake-value"`:                                        `client_secret = "` + m + `"`,
		"Authorization: Basic dXNlcjpwYXNzd29yZA==":                               "Authorization: Basic " + m,
	} {
		got, n := RedactText(in, Strict, m)
		if got != want || n != 1 {
			t.Fatalf("RedactText(%q) = %q, %d; want %q", in, got, n, want)
		}
	}
	// Short or prose values after a credential name are left alone.
	for _, in := range []string{"token: 5 used", "password: (see below)", "how many tokens: lots"} {
		if got, n := RedactText(in, Strict, m); n != 0 {
			t.Fatalf("prose was redacted: %q -> %q", in, got)
		}
	}
}

// Review fix 5: a JSON document keeps every byte but the redacted values:
// key order, a big number's spelling and characters json.Marshal escapes.
func TestRedactTextJSONKeepsTheDocument(t *testing.T) {
	const m = "[redacted credential]"
	in := `{"zeta": 12345678901234567890, "api_key": "not-key-shaped", "note": "a<b>&c", "nested": {"password": {"x": 1}}, "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "list": ["` + fakeOpenAI + `", 2]}`
	want := `{"zeta": 12345678901234567890, "api_key": "` + m + `", "note": "a<b>&c", "nested": {"password": "` + m + `"}, "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "list": ["` + m + `", 2]}`
	got, n := RedactText(in, Strict, m)
	if got != want || n != 3 {
		t.Fatalf("RedactText(json) =\n%s (%d)\nwant\n%s", got, n, want)
	}
	if !json.Valid([]byte(got)) {
		t.Fatal("the result is not JSON")
	}
}
