package aigwadmin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/aigwadmin"
	"github.com/marmutapp/superbased-observer/internal/testsupport/aigwfake"
)

// callerFor is the Caller a host builds, over a plain HTTP client to the
// fake (the real one is internal/orgclient.AIGatewayAdmin).
func callerFor(base, token string) aigwadmin.Caller {
	return func(ctx context.Context, method, path string, body []byte) (aigwadmin.Reply, error) {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
		if err != nil {
			return aigwadmin.Reply{}, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return aigwadmin.Reply{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return aigwadmin.Reply{Status: resp.StatusCode, Body: b}, err
	}
}

func secret(t *testing.T, v string) aigwadmin.Secret {
	t.Helper()
	s, err := aigwadmin.ResolveSecret([]aigwadmin.Input{{Source: aigwadmin.SourceStdin, Present: true, Value: v}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestServiceAgainstFakeOrg(t *testing.T) {
	fake := aigwfake.New()
	defer fake.Close()
	svc := aigwadmin.Service{Call: callerFor(fake.URL, aigwfake.Token)}
	ctx := context.Background()

	st, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(st.Upstreams) != 0 || !strings.Contains(st.Next, "setup --provider") || st.Admission != "follow_policy" {
		t.Fatalf("empty status = %+v", st)
	}

	u, err := svc.Setup(ctx, aigwadmin.SetupInput{Provider: "gemini", Secret: secret(t, "AIzaGeminiKeyValue")})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	stored, _ := fake.Get("gemini")
	if u.Kind != "gemini" || !u.HasSecret || stored.Secret != "AIzaGeminiKeyValue" {
		t.Fatalf("setup = %+v, stored %+v", u, stored)
	}
	if _, err := svc.Setup(ctx, aigwadmin.SetupInput{Provider: "gemini", Secret: secret(t, "k2")}); err == nil || !strings.Contains(err.Error(), "already has an upstream") {
		t.Fatalf("second setup: %v", err)
	}

	r, err := svc.Disable(ctx, "gemini")
	if err != nil || r.Enabled {
		t.Fatalf("Disable: %+v %v", r, err)
	}
	stored, _ = fake.Get("gemini")
	if stored.Enabled || stored.Secret != "AIzaGeminiKeyValue" || stored.Kind != "gemini" {
		t.Fatalf("after disable the fake holds %+v", stored)
	}
	if _, err := svc.Disable(ctx, "absent"); err == nil || !strings.Contains(err.Error(), "no upstream") {
		t.Fatalf("disable absent: %v", err)
	}

	m, err := svc.Mint(ctx, aigwadmin.MintInput{UserID: "u1", Service: "chatbot"})
	if err != nil || m.Plaintext != aigwfake.MintedKey || m.Kind != "app" {
		t.Fatalf("Mint: %+v %v", m, err)
	}
	if js, _ := json.Marshal(m); strings.Contains(string(js), aigwfake.MintedKey) {
		t.Fatalf("Minted marshals its key: %s", js)
	}

	p, err := svc.PolicyShow(ctx)
	if err != nil || p.Stored {
		t.Fatalf("PolicyShow: %+v %v", p, err)
	}
	p, err = svc.PolicySet(ctx, json.RawMessage(`{"default_allow":["gemini-2.5-flash"],"default_max_output_tokens":2048}`))
	if err != nil || !p.Stored || p.Version != 1 {
		t.Fatalf("PolicySet: %+v %v", p, err)
	}
	if _, err := svc.PolicySet(ctx, json.RawMessage(`{"allow":["x"]}`)); err == nil || !strings.Contains(err.Error(), "does not know: allow") {
		t.Fatalf("unknown policy field: %v", err)
	}
	for _, req := range fake.Seen() {
		if req.Auth != "Bearer "+aigwfake.Token {
			t.Fatalf("%s %s carried auth %q", req.Method, req.Path, req.Auth)
		}
	}
}

func TestServiceRefusals(t *testing.T) {
	cases := []struct {
		name, token, path, code string
		status                  int
		want                    string
	}{
		{"bad token", "sbo-at-wrong", "", "", 0, "401 unauthorized"},
		{"forbidden", aigwfake.Token, "/api/org/ai-gateway/upstreams", "forbidden", 403, "admin:aigateway"},
		{"step up", aigwfake.Token, "/api/org/ai-gateway/upstreams", "step_up_required", 403, "multi-factor"},
		{"no route", aigwfake.Token, "/api/org/ai-gateway/upstreams", "not_found", 404, "no AI gateway admin route"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := aigwfake.New()
			defer fake.Close()
			if tc.status != 0 {
				fake.Status[tc.path], fake.Code[tc.path] = tc.status, tc.code
			}
			_, err := aigwadmin.Service{Call: callerFor(fake.URL, tc.token)}.Catalog(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), aigwfake.Token) {
				t.Fatalf("the token reached the error: %v", err)
			}
		})
	}
}

// TestStatusToleratesAnOlderServer: no settings or address route leaves
// those fields empty, not a failed status.
func TestStatusToleratesAnOlderServer(t *testing.T) {
	fake := aigwfake.New()
	defer fake.Close()
	fake.Status["/api/org/ai-gateway/settings"] = 404
	fake.Status["/api/org/ai-gateway/address"] = 404
	st, err := aigwadmin.Service{Call: callerFor(fake.URL, aigwfake.Token)}.Status(context.Background())
	if err != nil || st.Admission != "" || st.BaseURL != "" {
		t.Fatalf("status %+v err %v", st, err)
	}
}

// TestRedactsAnEchoedKey: a server that echoed the provider key in its
// refusal cannot put it in front of the user.
func TestRedactsAnEchoedKey(t *testing.T) {
	call := func(_ context.Context, method, path string, body []byte) (aigwadmin.Reply, error) {
		if method == "GET" {
			return aigwadmin.Reply{Status: 200, Body: []byte(`{"upstreams":[],"kinds":["openai_compatible"]}`)}, nil
		}
		return aigwadmin.Reply{Status: 400, Body: []byte(`{"error":"bad_request","message":"bad key AIzaEchoedSecretValue"}`)}, nil
	}
	_, err := aigwadmin.Service{Call: call}.Setup(context.Background(), aigwadmin.SetupInput{Provider: "openai", Secret: secret(t, "AIzaEchoedSecretValue")})
	if err == nil || strings.Contains(err.Error(), "AIzaEchoedSecretValue") || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("err = %v", err)
	}
}

// TestRedactsTheTokenBeforeClipping: a server message that echoes the admin
// token is redacted, and redaction runs before the clip, so a token cut at
// the clip boundary cannot leave its prefix behind.
func TestRedactsTheTokenBeforeClipping(t *testing.T) {
	const tok = "sbo-at-echoedAdminToken0123456789abcdef"
	for _, msg := range []string{"bad token " + tok, strings.Repeat("x", 390) + tok} {
		call := func(context.Context, string, string, []byte) (aigwadmin.Reply, error) {
			body, _ := json.Marshal(map[string]string{"error": "unauthorized " + tok, "message": msg})
			return aigwadmin.Reply{Status: 401, Body: body}, nil
		}
		_, err := aigwadmin.Service{Call: call, Redactions: []string{tok}}.Catalog(context.Background())
		if err == nil || strings.Contains(err.Error(), "sbo-at-echoed") {
			t.Fatalf("err = %v", err)
		}
	}
	call := func(context.Context, string, string, []byte) (aigwadmin.Reply, error) {
		return aigwadmin.Reply{}, errors.New("dial failed for " + tok)
	}
	if _, err := (aigwadmin.Service{Call: call, Redactions: []string{tok}}).Catalog(context.Background()); err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("transport err = %v", err)
	}
}

// TestServerRefusalIsTheAnswer: on a hosted gateway the node's reading that
// a host is not listed is advisory; the request is sent and the
// organization's refusal, with that reading added, is what the user sees.
func TestServerRefusalIsTheAnswer(t *testing.T) {
	fake := aigwfake.New()
	defer fake.Close()
	fake.Pooled = true
	fake.Kinds = []string{"openai_compatible"}
	fake.Hosts = map[string][]string{"openai_compatible": {"api.openai.com"}}
	fake.Status["/api/org/ai-gateway/upstreams"] = 0
	delete(fake.Status, "/api/org/ai-gateway/upstreams")
	svc := aigwadmin.Service{Call: func(ctx context.Context, method, path string, body []byte) (aigwadmin.Reply, error) {
		if method == "POST" {
			return aigwadmin.Reply{Status: 400, Body: []byte(`{"error":"bad_request","message":"host api.groq.com is not on the hosted allow-list"}`)}, nil
		}
		return callerFor(fake.URL, aigwfake.Token)(ctx, method, path, body)
	}}
	_, err := svc.Setup(context.Background(), aigwadmin.SetupInput{Provider: "groq", Secret: secret(t, "gsk-value")})
	if err == nil || !strings.Contains(err.Error(), "not on the hosted allow-list") || !strings.Contains(err.Error(), "read the gateway's offer the same way") {
		t.Fatalf("err = %v", err)
	}
}

// TestDisableSendsOnlyTheEnabledFlag (integration review of
// merge/w4-assist, item 5): Disable sends the organization's disable-only
// write, never a full replace of the fields it read. A dashboard edit made
// after this machine last read the upstream is kept, an upstream the hosted
// allow-list no longer accepts can still be turned off, and an older server
// that does not know the write is reported, not worked around with a full
// re-send.
func TestDisableSendsOnlyTheEnabledFlag(t *testing.T) {
	fake := aigwfake.New()
	defer fake.Close()
	fake.Pooled = true
	fake.Hosts = map[string][]string{"openai_compatible": {"api.openai.com"}}
	// A hosted upstream whose host the allow-list no longer names, renamed
	// in the dashboard since this machine read it.
	fake.Upstreams["up-x"] = &aigwfake.Upstream{UpstreamID: "up-x", Name: "renamed in the dashboard", Kind: "openai_compatible", BaseURL: "https://retired.example.com", Enabled: true, Secret: "sk"}
	svc := aigwadmin.Service{Call: callerFor(fake.URL, aigwfake.Token)}
	ctx := context.Background()

	u, err := svc.Disable(ctx, "up-x")
	if err != nil || u.Enabled {
		t.Fatalf("Disable = %+v, %v", u, err)
	}
	stored, _ := fake.Get("up-x")
	if stored.Enabled || stored.Name != "renamed in the dashboard" || stored.BaseURL != "https://retired.example.com" || stored.Secret != "sk" || stored.DisableWrites != 1 {
		t.Fatalf("after disable the fake holds %+v", stored)
	}
	var posts []string
	for _, r := range fake.Seen() {
		if r.Method == http.MethodPost {
			posts = append(posts, string(r.Body))
		}
	}
	if len(posts) != 1 {
		t.Fatalf("POSTs = %v, want exactly the one disable-only write", posts)
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(posts[0]), &sent); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || sent["upstream_id"] != "up-x" || sent["disable"] != true {
		t.Fatalf("Disable sent %s, want only upstream_id and disable", posts[0])
	}

	// An older server refuses the field: Disable says so and sends no
	// full replace.
	old := &oldServer{}
	svcOld := aigwadmin.Service{Call: old.caller()}
	if _, err := svcOld.Disable(ctx, "up-x"); err == nil || !strings.Contains(err.Error(), "older than the disable-only write") {
		t.Fatalf("older server: %v", err)
	}
	if n := len(old.posts); n != 1 {
		t.Fatalf("older server got %d POSTs, want the one refused disable (no fallback)", n)
	}
}

// oldServer answers an upstream POST carrying "disable" the way an org server
// built before the field does (DisallowUnknownFields).
type oldServer struct {
	posts []string
}

func (o *oldServer) caller() aigwadmin.Caller {
	return func(_ context.Context, method, path string, body []byte) (aigwadmin.Reply, error) {
		if method == http.MethodPost && path == aigwadmin.PathUpstreams {
			o.posts = append(o.posts, string(body))
			if strings.Contains(string(body), `"disable"`) {
				b, _ := json.Marshal(map[string]string{"error": "bad_request", "message": `unknown field "disable"; the body takes {...}`})
				return aigwadmin.Reply{Status: http.StatusBadRequest, Body: b}, nil
			}
		}
		return aigwadmin.Reply{Status: http.StatusNotFound, Body: []byte(`{"error":"not_found","message":"no route"}`)}, nil
	}
}
