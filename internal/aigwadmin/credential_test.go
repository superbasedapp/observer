package aigwadmin

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const testToken = "sbo-at-testtoken0123456789abcdef"

func TestResolveToken(t *testing.T) {
	cases := []struct {
		name       string
		inputs     []Input
		wantSource Source
		wantErr    string
	}{
		{"none", nil, "", "no organization admin API token"},
		{"absent inputs skipped", []Input{{Source: SourceStdin}, {Source: SourceEnv}}, "", "no organization admin API token"},
		{"stdin first", []Input{{Source: SourceStdin, Present: true, Value: testToken + "\n"}, {Source: SourceEnv, Present: true, Value: "sbo-at-other"}}, SourceStdin, ""},
		{"file before env", []Input{{Source: SourceFile, Present: true, Value: testToken, Name: "/t"}, {Source: SourceEnv, Present: true, Value: "x"}}, SourceFile, ""},
		{"env", []Input{{Source: SourceEnv, Present: true, Value: testToken, Name: TokenEnv}}, SourceEnv, ""},
		{"keychain", []Input{{Source: SourceKeychain, Present: true, Value: testToken}}, SourceKeychain, ""},
		{"empty present refused, not skipped", []Input{{Source: SourceStdin, Present: true, Value: "  "}, {Source: SourceEnv, Present: true, Value: testToken}}, "", "is empty"},
		{"wrong prefix refused", []Input{{Source: SourceEnv, Present: true, Value: "sk-providerkey123", Name: TokenEnv}}, "", "not an organization admin API token"},
		{"inner whitespace refused", []Input{{Source: SourceFile, Present: true, Value: "sbo-at-a b"}}, "", "one line"},
		{"oversize refused", []Input{{Source: SourceFile, Present: true, Value: "sbo-at-" + strings.Repeat("a", 9000)}}, "", "longer than"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := ResolveToken(tc.inputs)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				for _, in := range tc.inputs {
					if len(in.Value) > 6 && strings.Contains(err.Error(), strings.TrimSpace(in.Value)) {
						t.Fatalf("the refusal repeats the value: %v", err)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if tok.Source() != tc.wantSource || tok.Reveal() == "" || strings.ContainsAny(tok.Reveal(), " \n") {
				t.Fatalf("token from %s = %q", tok.Source(), tok.Reveal())
			}
		})
	}
	if _, err := ResolveToken(nil); !errors.Is(err, ErrNoToken) {
		t.Fatalf("no input: %v, want ErrNoToken", err)
	}
}

func TestResolveSecret(t *testing.T) {
	cases := []struct {
		name    string
		inputs  []Input
		wantErr string
	}{
		{"none", nil, "no provider key"},
		{"stdin", []Input{{Source: SourceStdin, Present: true, Value: "AIzaProviderKey\n"}}, ""},
		{"env", []Input{{Source: SourceEnv, Present: true, Value: "gsk_abc", Name: "GROQ_API_KEY"}}, ""},
		{"admin token refused", []Input{{Source: SourceStdin, Present: true, Value: testToken}}, "superbased key"},
		{"gateway key refused", []Input{{Source: SourceStdin, Present: true, Value: "sbo-vk-abc"}}, "superbased key"},
		{"empty refused", []Input{{Source: SourceEnv, Present: true, Value: "", Name: "X"}}, "is empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ResolveSecret(tc.inputs)
			if (tc.wantErr == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// TestCredentialsNeverPrint: every printed form of a Token and a Secret is
// redacted.
func TestCredentialsNeverPrint(t *testing.T) {
	tok, _ := ResolveToken([]Input{{Source: SourceEnv, Present: true, Value: testToken}})
	sec, _ := ResolveSecret([]Input{{Source: SourceStdin, Present: true, Value: "AIzaSecretProviderValue"}})
	js, _ := json.Marshal(map[string]any{"t": tok, "s": sec})
	for _, s := range []string{
		fmt.Sprint(tok), fmt.Sprintf("%v %+v %#v %s", tok, tok, tok, tok), string(js),
		fmt.Sprint(sec), fmt.Sprintf("%v %+v %#v %s", sec, sec, sec, sec),
	} {
		if strings.Contains(s, testToken) || strings.Contains(s, "AIzaSecretProviderValue") {
			t.Fatalf("a credential printed: %s", s)
		}
	}
	b := UpsertBody{Name: "n", secret: sec}
	if js, _ := json.Marshal(b); strings.Contains(string(js), "AIzaSecretProviderValue") {
		t.Fatalf("UpsertBody marshalled its key: %s", js)
	}
	if js, _ := json.Marshal(b.wire()); !strings.Contains(string(js), `"secret":"AIzaSecretProviderValue"`) {
		t.Fatalf("the wire body lacks the key: %s", js)
	}
}

func TestRedact(t *testing.T) {
	if got := Redact("x abcd-secret y", "abcd-secret", "", "ab"); got != "x [redacted] y" {
		t.Fatalf("Redact = %q", got)
	}
}
