package aigwmcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/aigwadmin"
	"github.com/marmutapp/superbased-observer/internal/aigwmcp"
	"github.com/marmutapp/superbased-observer/internal/testsupport/aigwfake"
)

func depsFor(fake *aigwfake.Server, opened *int) aigwmcp.Deps {
	return aigwmcp.Deps{Open: func(context.Context) (aigwmcp.Session, error) {
		*opened++
		call := func(ctx context.Context, method, path string, body []byte) (aigwadmin.Reply, error) {
			var rd io.Reader
			if body != nil {
				rd = bytes.NewReader(body)
			}
			req, _ := http.NewRequestWithContext(ctx, method, fake.URL+path, rd)
			req.Header.Set("Authorization", "Bearer "+aigwfake.Token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return aigwadmin.Reply{}, err
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(resp.Body)
			return aigwadmin.Reply{Status: resp.StatusCode, Body: b}, nil
		}
		return aigwmcp.Session{Service: aigwadmin.Service{Call: call}, UserID: "scim-42", OrgName: "Acme", OrgURL: fake.URL}, nil
	}}
}

func tool(t *testing.T, d aigwmcp.Deps, name string) aigwmcp.Tool {
	t.Helper()
	for _, tl := range aigwmcp.Tools(d) {
		if tl.Name() == name {
			return tl
		}
	}
	t.Fatalf("no tool %s", name)
	return nil
}

func TestToolTable(t *testing.T) {
	names := aigwmcp.ToolNames()
	if !sort.StringsAreSorted(names) || len(names) != 10 {
		t.Fatalf("tools = %v", names)
	}
	writes := map[string]bool{"aigateway_upstream_disable": true, "aigateway_policy_set": true}
	for _, tl := range aigwmcp.Tools(aigwmcp.Deps{}) {
		if !strings.HasPrefix(tl.Name(), "aigateway_") {
			t.Errorf("%s lacks the aigateway_ prefix", tl.Name())
		}
		isWrite := strings.HasPrefix(tl.Description(), "WRITE (run by the user):")
		if isWrite != writes[tl.Name()] {
			t.Errorf("%s: WRITE marker = %v, want %v", tl.Name(), isWrite, writes[tl.Name()])
		}
		schema := tl.InputSchema()
		if schema["additionalProperties"] != false {
			t.Errorf("%s: the argument object is not closed", tl.Name())
		}
		props, _ := schema["properties"].(map[string]any)
		for p := range props {
			for _, bad := range []string{"key", "token", "secret", "password"} {
				if p == bad || strings.HasSuffix(p, "_"+bad) || strings.HasPrefix(p, bad+"_") && p != "key_file" {
					t.Errorf("%s takes argument %q", tl.Name(), p)
				}
			}
		}
		if _, ok := props["confirm"]; ok {
			t.Errorf("%s takes confirm: a model's flag is not the person's word", tl.Name())
		}
	}
}

func TestToolCalls(t *testing.T) {
	cases := []struct {
		name, tool, args string
		wantErr          string
		want             string
		wantOpens        int
	}{
		{"status", "aigateway_status", `{}`, "", `"upstreams_enabled":0`, 1},
		{"status null args", "aigateway_status", `null`, "", `"next"`, 1},
		{"providers", "aigateway_providers", `{}`, "", `"gemini"`, 1},
		{"list", "aigateway_upstreams_list", `{}`, "", `"upstreams"`, 1},
		{"policy show", "aigateway_policy_show", `{}`, "", `"stored":false`, 1},
		{"unknown field refused", "aigateway_status", `{"api_key":"x"}`, "unknown field", "", 0},
		{"key-shaped value refused", "aigateway_setup", `{"provider":"gemini","base_url":"AIzaSyA0123456789abcdefghijklmnopqrstu"}`, "never taken", "", 0},
		{"admin token refused anywhere", "aigateway_keys_mint", `{"label":"sbo-at-abcdef0123"}`, "never taken", "", 0},
		{"key in policy refused", "aigateway_policy_set", `{"policy":{"default_allow":["sk-ant-api03-abcdefghijklmnopqrstuv"]}}`, "never taken", "", 0},
		{"setup returns the command", "aigateway_setup", `{"provider":"gemini"}`, "", `observer aigateway setup --provider gemini --key-stdin`, 0},
		{"add returns the command", "aigateway_upstream_add", `{"upstream_id":"vllm","kind":"local","base_url":"https://llm.example"}`, "", `upstreams add --id vllm`, 0},
		{"mint returns the command", "aigateway_keys_mint", `{"service":"chatbot"}`, "", `keys mint --service chatbot --out`, 0},
		{"confirm is not an argument", "aigateway_upstream_disable", `{"upstream_id":"gemini","confirm":true}`, "unknown field", "", 0},
		{"disable returns the command", "aigateway_upstream_disable", `{"upstream_id":"gemini"}`, "", `observer aigateway upstreams disable gemini --yes`, 0},
		{"disable bad id", "aigateway_upstream_disable", `{"upstream_id":"A B"}`, "upstream id", "", 0},
		{"policy set bad field", "aigateway_policy_set", `{"policy":{"allow":["*"]}}`, "does not know", "", 0},
		{"policy set returns the command", "aigateway_policy_set", `{"policy":{"default_allow":["*"]}}`, "", `policy set --stdin --yes \u003c\u003c'SBO_POLICY'\n{\"default_allow\":[\"*\"]}\nSBO_POLICY`, 0},
		{"env without upstream", "aigateway_env", `{}`, "no enabled upstream", "", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := aigwfake.New()
			defer fake.Close()
			opened := 0
			out, err := tool(t, depsFor(fake, &opened), tc.tool).Invoke(context.Background(), json.RawMessage(tc.args))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				js, _ := json.Marshal(out)
				if !strings.Contains(string(js), tc.want) {
					t.Fatalf("answer lacks %q: %s", tc.want, js)
				}
			}
			if opened != tc.wantOpens {
				t.Fatalf("Open called %d times, want %d", opened, tc.wantOpens)
			}
			for _, req := range fake.Seen() {
				if req.Method != "GET" {
					t.Fatalf("a tool changed the org: %+v", req)
				}
			}
		})
	}
}

// TestEnvAgainstTheFake: env never carries a key and changes nothing.
func TestEnvAgainstTheFake(t *testing.T) {
	fake := aigwfake.New()
	defer fake.Close()
	fake.Upstreams["gemini"] = &aigwfake.Upstream{UpstreamID: "gemini", Name: "Gemini", Kind: "gemini", BaseURL: "https://generativelanguage.googleapis.com", CredentialMode: "single_org", DataControl: "unspecified", Enabled: true, HasSecret: true, Secret: "AIzaStored"}
	opened := 0
	d := depsFor(fake, &opened)
	out, err := tool(t, d, "aigateway_env").Invoke(context.Background(), json.RawMessage(`{"key_file":"/home/u/app.key","format":"shell"}`))
	if err != nil {
		t.Fatal(err)
	}
	js, _ := json.Marshal(out)
	if !strings.Contains(string(js), "SUPERBASED_AI_GATEWAY_URL") || strings.Contains(string(js), "AIzaStored") || strings.Contains(string(js), aigwfake.MintedKey) {
		t.Fatalf("env = %s", js)
	}
	for _, r := range fake.Seen() {
		if r.Method != "GET" {
			t.Fatalf("env changed the org: %+v", r)
		}
	}
}

func TestOpenFailureIsTheAnswer(t *testing.T) {
	d := aigwmcp.Deps{Open: func(context.Context) (aigwmcp.Session, error) {
		return aigwmcp.Session{}, errors.New("no organization admin API token on this machine")
	}}
	if _, err := tool(t, d, "aigateway_status").Invoke(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "no organization admin API token") {
		t.Fatalf("err = %v", err)
	}
	if _, err := tool(t, aigwmcp.Deps{}, "aigateway_status").Invoke(context.Background(), nil); err == nil {
		t.Fatal("no Open answered")
	}
}

// TestKeyShapes: credential shapes are refused anywhere in the arguments,
// embedded or escaped; a model or role merely named "sk-..." is not.
func TestKeyShapes(t *testing.T) {
	refused := []string{
		`{"label":"use sk-ant-api03-abcdefghijklmnopqrstuv please"}`,
		`{"label":"sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX"}`,
		`{"label":"Authorization: bearer abcdefghijklmnop1234"}`,
		`{"label":"Bearer abcdefghijklmnop1234"}`,
		`{"label":"csk-abcdefghijklmnopqrstuv1"}`,
		`{"label":"github_pat_11ABCDEFG0123456789abcdef"}`,
		`{"label":"gho_abcdefghijklmnopqrstuv1234"}`,
		`{"label":"ghp_abcdefghijklmnopqrstuv1234"}`,
		`{"label":"gsk_abcdefghijklmnopqrstuv1234"}`,
		`{"label":"xai-abcdefghijklmnopqrstuv1234"}`,
		`{"label":"AIzaSyA0123456789abcdefghijklmnopqrstu"}`,
		`{"label":"sbo-vk-0123456789abcdef"}`,
		`{"label":"\u0073k-ant-api03-abcdefghijklmnopqrstuv"}`,
		`{"sk-ant-api03-abcdefghijklmnopqrstuv":1}`,
	}
	for _, args := range refused {
		_, err := tool(t, aigwmcp.Deps{}, "aigateway_keys_mint").Invoke(context.Background(), json.RawMessage(args))
		if !errors.Is(err, aigwmcp.ErrKeyInArgs) {
			t.Errorf("%s: err = %v, want ErrKeyInArgs", args, err)
		}
	}
	allowed := []struct{ tool, args string }{
		{"aigateway_keys_mint", `{"label":"sk-small"}`},
		{"aigateway_keys_mint", `{"service":"sk-admins"}`},
		{"aigateway_keys_mint", `{"label":"bearer"}`},
		{"aigateway_keys_mint", `{"label":"AIza demo"}`},
		{"aigateway_policy_set", `{"policy":{"default_allow":["sk-model-v1"],"role_tiers":{"sk-admins":["gpt-5.5"]}}}`},
	}
	for _, a := range allowed {
		if _, err := tool(t, aigwmcp.Deps{}, a.tool).Invoke(context.Background(), json.RawMessage(a.args)); err != nil {
			t.Errorf("%s %s refused: %v", a.tool, a.args, err)
		}
	}
}

// TestDetectKeySeam: an injected detector is the one the tools consult
// (the merge wires internal/credscrub here).
func TestDetectKeySeam(t *testing.T) {
	var seen []string
	d := aigwmcp.Deps{DetectKey: func(s string) (string, bool) {
		seen = append(seen, s)
		return "test", strings.Contains(s, "planted")
	}}
	if _, err := tool(t, d, "aigateway_keys_mint").Invoke(context.Background(), json.RawMessage(`{"label":"planted"}`)); !errors.Is(err, aigwmcp.ErrKeyInArgs) {
		t.Fatalf("err = %v", err)
	}
	if _, err := tool(t, d, "aigateway_keys_mint").Invoke(context.Background(), json.RawMessage(`{"label":"sk-ant-api03-abcdefghijklmnopqrstuv"}`)); err != nil {
		t.Fatalf("the injected detector was not the one consulted: %v", err)
	}
	if len(seen) == 0 {
		t.Fatal("the detector was never called")
	}
}
