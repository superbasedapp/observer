package detectorsnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/detectors"
	"github.com/marmutapp/superbased-observer/internal/netguard"
	"github.com/marmutapp/superbased-observer/internal/vendorapi/cloudsign"
	"github.com/marmutapp/superbased-observer/internal/webhooksign"
)

// Fake credential values: obviously not real.
const (
	fakeKeyID   = "AKIDEXAMPLE"
	fakeSecret  = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYnotreal"
	fakeSession = "FwoGZXIvYXdzEXAMPLEsessiontokennotreal"
	fakeAPIKey  = "test-key-not-real-0123456789"
	fakeHook    = "test-hook-secret-not-real-0123456789abcdef"
)

var fixedNow = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func fakeCredential() Credential {
	return Credential{APIKey: fakeAPIKey, AccessKeyID: fakeKeyID, SecretAccessKey: fakeSecret, SessionToken: fakeSession, HookSecret: fakeHook}
}

// credsFor returns a CredentialSource handing out c for every detector.
func credsFor(c Credential) CredentialSource {
	return func(context.Context, string, string) (Credential, bool, error) { return c, true, nil }
}

// rewrite sends every request to target over base, keeping the original
// Host header (so a vendor row's signed host is what the server sees).
type rewrite struct {
	base   http.RoundTripper
	target *url.URL
}

func (rw rewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	c := r.Clone(r.Context())
	c.Host = r.URL.Host
	c.URL.Scheme = rw.target.Scheme
	c.URL.Host = rw.target.Host
	return rw.base.RoundTrip(c)
}

// to returns a plain client that rewrites every request to srv.
func to(srv *httptest.Server) *http.Client {
	u, _ := url.Parse(srv.URL)
	return &http.Client{Transport: rewrite{base: http.DefaultTransport, target: u}, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// wrapGuarded wraps a guarded client's transport with the rewrite, keeping
// its dialer and its redirect rule.
func wrapGuarded(c *http.Client, srv *httptest.Server) *http.Client {
	u, _ := url.Parse(srv.URL)
	return &http.Client{Transport: rewrite{base: c.Transport, target: u}, CheckRedirect: c.CheckRedirect, Timeout: c.Timeout}
}

// configs is one valid, enabled config per row.
func configs() map[detectors.Kind]detectors.Config {
	return map[detectors.Kind]detectors.Config{
		detectors.KindBedrockGuardrail:   {ID: "bedrock", Kind: detectors.KindBedrockGuardrail, Enabled: true, Region: "us-east-1", GuardrailID: "abc123", GuardrailVersion: "1"},
		detectors.KindAzureContentSafety: {ID: "cs", Kind: detectors.KindAzureContentSafety, Enabled: true, Endpoint: "https://contoso.cognitiveservices.azure.com"},
		detectors.KindAzureLanguagePHI:   {ID: "lang", Kind: detectors.KindAzureLanguagePHI, Enabled: true, Endpoint: "https://contoso.cognitiveservices.azure.com"},
		detectors.KindOpenAIModeration:   {ID: "mod", Kind: detectors.KindOpenAIModeration, Enabled: true},
		detectors.KindLlamaGuard:         {ID: "lg", Kind: detectors.KindLlamaGuard, Enabled: true, UpstreamID: "vllm", Model: "llama-guard-4"},
		detectors.KindPromptGuard:        {ID: "pg", Kind: detectors.KindPromptGuard, Enabled: true, UpstreamID: "vllm", Model: "prompt-guard-2"},
		detectors.KindUpstreamPHI:        {ID: "phi", Kind: detectors.KindUpstreamPHI, Enabled: true, UpstreamID: "openai", Model: "gpt-5-mini"},
		detectors.KindWebhook:            {ID: "hook", Kind: detectors.KindWebhook, Enabled: true, Endpoint: "https://hooks.example.com/detect"},
		detectors.KindCustomHook:         {ID: "custom", Kind: detectors.KindCustomHook, Enabled: true, Endpoint: "https://hooks.example.com/custom", HookMode: detectors.HookModeTransform},
		detectors.KindSemantic:           {ID: "sem", Kind: detectors.KindSemantic, Enabled: true, UpstreamID: "openai", Model: "text-embedding-3-small"},
	}
}

func line(t *testing.T, m *detectors.Meter, kind detectors.Kind) detectors.CostLine {
	t.Helper()
	for _, l := range m.Lines("org1", nil) {
		if l.Adapter == kind {
			return l.CostLine
		}
	}
	t.Fatalf("no meter line for %s", kind)
	return detectors.CostLine{}
}

// TestWebhookRefusedRedirectPrivateOversize is review F-15: with the real
// public-only client a loopback webhook is refused before a byte is sent;
// under a test policy that admits loopback, a redirect is refused and an
// oversize response is an error.
func TestWebhookRefusedRedirectPrivateOversize(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "/big":
			_, _ = w.Write([]byte(`{"findings":[],"pad":"` + strings.Repeat("x", detectors.MaxResponseBytes) + `"}`))
		case "/capped":
			_, _ = w.Write([]byte(`{"blocked":false,"findings":[],"pad":"` + strings.Repeat("x", 200) + `"}`))
		default:
			_, _ = w.Write([]byte(`{"blocked":false,"findings":[]}`))
		}
	}))
	defer srv.Close()
	in := detectors.Input{Segments: []string{"hello"}}
	cfg := configs()[detectors.KindWebhook]

	t.Run("public-only client refuses a loopback address", func(t *testing.T) {
		real := New(Options{})
		meter := &detectors.Meter{}
		e := New(Options{CustomerHTTP: wrapGuarded(real.customer, srv), Meter: meter})
		_, o, err := e.Call(context.Background(), "org1", cfg, in, time.Second)
		if o != detectors.OutcomeRefused || err == nil {
			t.Fatalf("outcome %s err %v", o, err)
		}
		if hits.Load() != 0 {
			t.Fatalf("the server saw %d requests", hits.Load())
		}
		if l := line(t, meter, detectors.KindWebhook); l.Refused != 1 {
			t.Errorf("meter %+v", l)
		}
	})
	t.Run("a literal private endpoint is refused by config", func(t *testing.T) {
		c := cfg
		c.Endpoint = srv.URL
		_, o, _ := New(Options{}).Call(context.Background(), "org1", c, in, time.Second)
		if o != detectors.OutcomeRefused || hits.Load() != 0 {
			t.Fatalf("outcome %s hits %d", o, hits.Load())
		}
	})

	loop := newExecutor(Options{}, netguard.Policy{AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	admitted := wrapGuarded(loop.customer, srv)
	t.Run("loopback admitted under the test policy answers", func(t *testing.T) {
		_, o, err := New(Options{CustomerHTTP: admitted}).Call(context.Background(), "org1", cfg, in, time.Second)
		if o != detectors.OutcomeOK {
			t.Fatalf("outcome %s err %v", o, err)
		}
	})
	t.Run("redirect refused", func(t *testing.T) {
		before := hits.Load()
		c := cfg
		c.Endpoint = "https://hooks.example.com/redirect"
		_, o, err := New(Options{CustomerHTTP: admitted}).Call(context.Background(), "org1", c, in, time.Second)
		if o != detectors.OutcomeRefused || err == nil {
			t.Fatalf("outcome %s err %v", o, err)
		}
		if hits.Load() != before+1 {
			t.Fatalf("the redirect target was requested (%d requests)", hits.Load()-before)
		}
	})
	t.Run("oversize response", func(t *testing.T) {
		c := cfg
		c.Endpoint = "https://hooks.example.com/big"
		_, o, err := New(Options{CustomerHTTP: admitted}).Call(context.Background(), "org1", c, in, 5*time.Second)
		if o != detectors.OutcomeError || err == nil || !strings.Contains(err.Error(), "over") {
			t.Fatalf("outcome %s err %v", o, err)
		}
	})
	t.Run("response cap from options", func(t *testing.T) {
		c := cfg
		c.Endpoint = "https://hooks.example.com/capped"
		_, o, _ := New(Options{CustomerHTTP: admitted, MaxResponseBytes: 64}).Call(context.Background(), "org1", c, in, time.Second)
		if o != detectors.OutcomeError {
			t.Fatalf("outcome %s", o)
		}
	})
}

// TestEachAdapterFailModeOnTimeout: for every row, a backend that never
// answers is OutcomeTimeout within the deadline plus a margin, the meter
// counts the timeout, closed denies and open passes and counts the miss.
func TestEachAdapterFailModeOnTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)
	hang := func(ctx context.Context) { <-ctx.Done() }
	const timeout = 150 * time.Millisecond
	for _, a := range detectors.Adapters() {
		t.Run(string(a.Kind), func(t *testing.T) {
			meter := &detectors.Meter{}
			e := New(Options{
				Credentials:  credsFor(fakeCredential()),
				CustomerHTTP: to(srv),
				VendorHTTP:   to(srv),
				Upstream: func(ctx context.Context, _, _ string, _ []byte) (int, []byte, error) {
					hang(ctx)
					return 0, nil, ctx.Err()
				},
				Embed: func(ctx context.Context, _, _, _ string) ([]float32, error) {
					hang(ctx)
					return nil, ctx.Err()
				},
				Examples: func(context.Context, string, string) ([]detectors.Example, error) {
					return []detectors.Example{{ID: "x", Vector: []float32{1, 0}}}, nil
				},
				Meter: meter,
				Now:   func() time.Time { return fixedNow },
			})
			c := configs()[a.Kind]
			start := time.Now()
			v, o, err := e.Call(context.Background(), "org1", c, detectors.Input{Segments: []string{"is this safe?"}}, timeout)
			elapsed := time.Since(start)
			if o != detectors.OutcomeTimeout || err == nil || len(v.Findings) != 0 {
				t.Fatalf("outcome %s err %v verdict %+v", o, err, v)
			}
			if elapsed > timeout+time.Second {
				t.Errorf("returned after %v", elapsed)
			}
			if l := line(t, meter, a.Kind); l.Timeouts != 1 || l.Calls != 1 {
				t.Errorf("meter %+v", l)
			}
			if detectors.OnFailure(detectors.FailModeClosed, false) != detectors.FailDeny {
				t.Error("closed must deny")
			}
			if detectors.OnFailure(detectors.FailModeOpen, true) != detectors.FailPass {
				t.Error("open must pass")
			}
			meter.Miss("org1", a, c.ID)
			if l := line(t, meter, a.Kind); l.FailOpenMisses != 1 {
				t.Errorf("miss not counted: %+v", l)
			}
		})
	}
}

// TestCustomHookSigned: the receiver verifies the signature with the stored
// hook secret, sees the detector header and the optional bearer, and a
// transform answer comes back as replacements.
func TestCustomHookSigned(t *testing.T) {
	var verified atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ok := detectors.VerifyHookSignature([]byte(fakeHook), r.Header.Get(detectors.HookSignatureHeader), body, fixedNow) &&
			r.Header.Get(detectors.HookIDHeader) == "custom" &&
			r.Header.Get("Authorization") == "Bearer "+fakeAPIKey
		verified.Store(ok)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			Mode     string   `json:"mode"`
			Segments []string `json:"segments"`
		}
		_ = json.Unmarshal(body, &req)
		_, _ = fmt.Fprintf(w, `{"findings":[{"segment":0,"category":"phone","score":1,"start":11,"end":19}],"replacements":[{"segment":0,"text":%q}]}`,
			strings.Replace(req.Segments[0], "555-0100", "[PHONE]", 1))
	}))
	defer srv.Close()
	e := New(Options{
		Credentials:  credsFor(Credential{HookSecret: fakeHook, APIKey: fakeAPIKey}),
		CustomerHTTP: to(srv),
		Now:          func() time.Time { return fixedNow },
	})
	v, o, err := e.Call(context.Background(), "org1", configs()[detectors.KindCustomHook], detectors.Input{Segments: []string{"", "Call me at 555-0100"}}, time.Second)
	if o != detectors.OutcomeOK || err != nil || !verified.Load() {
		t.Fatalf("outcome %s err %v verified %v", o, err, verified.Load())
	}
	if v.Replacements[1] != "Call me at [PHONE]" || len(v.Findings) != 1 || v.Findings[0].Segment != 1 {
		t.Fatalf("verdict %+v", v)
	}
	// A wrong secret fails the receiver's check: an error outcome.
	e = New(Options{Credentials: credsFor(Credential{HookSecret: strings.Repeat("z", 40)}), CustomerHTTP: to(srv), Now: func() time.Time { return fixedNow }})
	if _, o, _ := e.Call(context.Background(), "org1", configs()[detectors.KindCustomHook], detectors.Input{Segments: []string{"x"}}, time.Second); o != detectors.OutcomeError {
		t.Fatalf("wrong secret: %s", o)
	}
	// No hook secret stored: refused, nothing sent.
	e = New(Options{CustomerHTTP: to(srv)})
	if _, o, _ := e.Call(context.Background(), "org1", configs()[detectors.KindCustomHook], detectors.Input{Segments: []string{"x"}}, time.Second); o != detectors.OutcomeRefused {
		t.Fatalf("no secret: %s", o)
	}
}

// fakeTokens is a managed-identity token source.
type fakeTokens struct{ resource string }

func (f *fakeTokens) Token(_ context.Context, resource string) (string, error) {
	f.resource = resource
	return "fake-mi-token", nil
}

// capture is a server that records the last request and answers with body.
type capture struct {
	host   string
	path   string
	header http.Header
	body   []byte
}

func captureServer(t *testing.T, answer string) (*httptest.Server, *capture) {
	t.Helper()
	c := &capture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.host, c.path, c.header = r.Host, r.URL.Path, r.Header.Clone()
		c.body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	return srv, c
}

// TestSigV4AndAzureAuth: the Bedrock request carries a SigV4 signature over
// the exact body (session token signed), Azure a key header or a managed
// identity bearer, OpenAI a bearer key.
func TestSigV4AndAzureAuth(t *testing.T) {
	in := detectors.Input{Segments: []string{"hello there"}}
	t.Run("bedrock", func(t *testing.T) {
		srv, got := captureServer(t, `{"action":"NONE","assessments":[],"usage":{"topicPolicyUnits":1}}`)
		e := New(Options{Credentials: credsFor(fakeCredential()), VendorHTTP: to(srv), Now: func() time.Time { return fixedNow }})
		v, o, err := e.Call(context.Background(), "org1", configs()[detectors.KindBedrockGuardrail], in, time.Second)
		if o != detectors.OutcomeOK || err != nil || v.Units != 1 {
			t.Fatalf("outcome %s err %v %+v", o, err, v)
		}
		auth := got.header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential="+fakeKeyID+"/20261126/us-east-1/bedrock/aws4_request") ||
			!strings.Contains(auth, "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token") ||
			got.header.Get("X-Amz-Date") != "20261126T120000Z" || got.header.Get("X-Amz-Security-Token") != fakeSession {
			t.Fatalf("headers %v", got.header)
		}
		want, err := cloudsign.SignSigV4(cloudsign.Request{
			Method:  "POST",
			Host:    "bedrock-runtime.us-east-1.amazonaws.com",
			Path:    "/guardrail/abc123/version/1/apply",
			Headers: map[string]string{"content-type": "application/json", "x-amz-security-token": fakeSession},
			Payload: got.body,
		}, cloudsign.AccessKey{ID: fakeKeyID, Secret: fakeSecret}, cloudsign.SigV4Params{Region: "us-east-1", Service: "bedrock", Time: fixedNow})
		if err != nil || want["Authorization"] != auth || got.host != "bedrock-runtime.us-east-1.amazonaws.com" || got.path != "/guardrail/abc123/version/1/apply" {
			t.Fatalf("signature does not verify over the sent bytes (%v) host %s path %s", err, got.host, got.path)
		}
	})
	t.Run("azure key", func(t *testing.T) {
		srv, got := captureServer(t, `{"categoriesAnalysis":[{"category":"Hate","severity":0}]}`)
		e := New(Options{Credentials: credsFor(Credential{APIKey: fakeAPIKey}), CustomerHTTP: to(srv)})
		if _, o, err := e.Call(context.Background(), "org1", configs()[detectors.KindAzureContentSafety], in, time.Second); o != detectors.OutcomeOK {
			t.Fatalf("outcome %s err %v", o, err)
		}
		if got.header.Get("Ocp-Apim-Subscription-Key") != fakeAPIKey || got.header.Get("Authorization") != "" {
			t.Fatalf("headers %v", got.header)
		}
	})
	t.Run("azure managed identity", func(t *testing.T) {
		srv, got := captureServer(t, `{"results":{"documents":[{"id":"0","entities":[]}],"errors":[]}}`)
		tokens := &fakeTokens{}
		c := configs()[detectors.KindAzureLanguagePHI]
		c.AuthMode = detectors.AuthModeManagedIdentity
		e := New(Options{CustomerHTTP: to(srv), Tokens: tokens})
		if _, o, err := e.Call(context.Background(), "org1", c, in, time.Second); o != detectors.OutcomeOK {
			t.Fatalf("outcome %s err %v", o, err)
		}
		if got.header.Get("Authorization") != "Bearer fake-mi-token" || got.header.Get("Ocp-Apim-Subscription-Key") != "" ||
			tokens.resource != "https://cognitiveservices.azure.com" {
			t.Fatalf("headers %v resource %s", got.header, tokens.resource)
		}
		if _, o, _ := New(Options{CustomerHTTP: to(srv)}).Call(context.Background(), "org1", c, in, time.Second); o != detectors.OutcomeRefused {
			t.Fatalf("no token source: %s", o)
		}
	})
	t.Run("openai bearer", func(t *testing.T) {
		srv, got := captureServer(t, `{"results":[{"flagged":false,"categories":{"hate":false},"category_scores":{"hate":0.01}}]}`)
		e := New(Options{Credentials: credsFor(Credential{APIKey: fakeAPIKey}), VendorHTTP: to(srv)})
		if _, o, err := e.Call(context.Background(), "org1", configs()[detectors.KindOpenAIModeration], in, time.Second); o != detectors.OutcomeOK {
			t.Fatalf("outcome %s err %v", o, err)
		}
		if got.header.Get("Authorization") != "Bearer "+fakeAPIKey || got.path != "/v1/moderations" {
			t.Fatalf("headers %v path %s", got.header, got.path)
		}
		if _, o, _ := New(Options{VendorHTTP: to(srv)}).Call(context.Background(), "org1", configs()[detectors.KindOpenAIModeration], in, time.Second); o != detectors.OutcomeRefused {
			t.Fatalf("no key: %s", o)
		}
	})
	t.Run("webhook without a key sends no bearer", func(t *testing.T) {
		srv, got := captureServer(t, `{"findings":[]}`)
		if _, o, err := New(Options{CustomerHTTP: to(srv)}).Call(context.Background(), "org1", configs()[detectors.KindWebhook], in, time.Second); o != detectors.OutcomeOK {
			t.Fatalf("outcome %s err %v", o, err)
		}
		if got.header.Get("Authorization") != "" {
			t.Fatalf("headers %v", got.header)
		}
	})
}

// TestCredentialNeverInErrorsOrVerdict: a 401 that echoes the key, and a
// parse failure, never put the key in the error or the verdict; the sealed
// form round-trips; ValidateCredential names fields, never values.
func TestCredentialNeverInErrorsOrVerdict(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.URL.Path == "/v1/moderations" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, `{"error":{"message":"Incorrect API key provided: %s"}}`, key)
			return
		}
		_, _ = fmt.Fprintf(w, `{"blocked":"%s"}`, key)
	}))
	defer srv.Close()
	creds := credsFor(Credential{APIKey: fakeAPIKey})
	in := detectors.Input{Segments: []string{"hi"}}
	v, o, err := New(Options{Credentials: creds, VendorHTTP: to(srv)}).Call(context.Background(), "org1", configs()[detectors.KindOpenAIModeration], in, time.Second)
	if o != detectors.OutcomeError || err == nil || strings.Contains(err.Error(), fakeAPIKey) || strings.Contains(fmt.Sprintf("%+v", v), fakeAPIKey) {
		t.Fatalf("401: outcome %s err %v", o, err)
	}
	if !strings.Contains(err.Error(), "401") {
		t.Errorf("the status is named: %v", err)
	}
	_, o, err = New(Options{Credentials: creds, CustomerHTTP: to(srv)}).Call(context.Background(), "org1", configs()[detectors.KindWebhook], in, time.Second)
	if o != detectors.OutcomeError || err == nil || strings.Contains(err.Error(), fakeAPIKey) {
		t.Fatalf("parse failure: outcome %s err %v", o, err)
	}
	if got := scrub("a "+fakeAPIKey+" b", Credential{APIKey: fakeAPIKey}); strings.Contains(got, fakeAPIKey) {
		t.Errorf("scrub = %q", got)
	}

	sealed, err := MarshalCredential(fakeCredential())
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseCredential(sealed)
	if err != nil || back != fakeCredential() {
		t.Fatalf("round trip: %+v %v", back, err)
	}
	for _, bad := range []string{`{"api_key":"x","extra":"y"}`, `{}`, `{"api_key":"has space"}`, `not json`, `{"hook_secret":"short"}`, `{"api_key":"a"} {"api_key":"b"}`} {
		if _, err := ParseCredential(bad); err == nil {
			t.Errorf("ParseCredential(%s) accepted", bad)
		}
	}
	if _, err := MarshalCredential(Credential{}); err == nil {
		t.Error("an empty credential is refused")
	}

	bedrock, _ := detectors.Lookup(detectors.KindBedrockGuardrail)
	err = ValidateCredential(bedrock, Credential{AccessKeyID: fakeKeyID, SessionToken: fakeSession})
	if err == nil || !strings.Contains(err.Error(), "secret_access_key") || strings.Contains(err.Error(), fakeKeyID) || strings.Contains(err.Error(), fakeSession) {
		t.Fatalf("missing secret: %v", err)
	}
	if err := ValidateCredential(bedrock, Credential{AccessKeyID: fakeKeyID, SecretAccessKey: fakeSecret}); err != nil {
		t.Errorf("the session token is optional: %v", err)
	}
	if err := ValidateCredential(bedrock, Credential{AccessKeyID: fakeKeyID, SecretAccessKey: fakeSecret, APIKey: fakeAPIKey}); err == nil || strings.Contains(err.Error(), fakeAPIKey) {
		t.Errorf("a field the row does not use: %v", err)
	}
	hook, _ := detectors.Lookup(detectors.KindCustomHook)
	if err := ValidateCredential(hook, Credential{HookSecret: "too-short"}); err == nil || strings.Contains(err.Error(), "too-short") {
		t.Errorf("short hook secret: %v", err)
	}
	if err := ValidateCredential(hook, Credential{HookSecret: fakeHook}); err != nil {
		t.Errorf("hook secret alone: %v", err)
	}
	webhook, _ := detectors.Lookup(detectors.KindWebhook)
	if err := ValidateCredential(webhook, Credential{APIKey: fakeAPIKey}); err != nil {
		t.Errorf("webhook key: %v", err)
	}
	lg, _ := detectors.Lookup(detectors.KindLlamaGuard)
	if err := ValidateCredential(lg, Credential{APIKey: fakeAPIKey}); err == nil {
		t.Error("an upstream row takes no credential")
	}
	// A credential source that fails is an error outcome, never its text.
	failing := func(context.Context, string, string) (Credential, bool, error) {
		return Credential{}, false, errors.New("vault says " + fakeAPIKey)
	}
	_, o, err = New(Options{Credentials: failing, VendorHTTP: to(srv)}).Call(context.Background(), "org1", configs()[detectors.KindOpenAIModeration], in, time.Second)
	if o != detectors.OutcomeError || strings.Contains(err.Error(), fakeAPIKey) {
		t.Fatalf("failing source: %s %v", o, err)
	}
}

// TestSemanticCheckThreshold: a near example scores over the threshold and
// Hits keeps it; a far one does not; disabled and unwired are refused.
func TestSemanticCheckThreshold(t *testing.T) {
	vectors := map[string][]float32{
		"wire the money to this account": {0.95, 0.05, 0},
		"what is the weather":            {0, 0, 1},
		"dimension mismatch":             {1, 0},
	}
	var calls atomic.Int64
	embed := func(_ context.Context, org, model, text string) ([]float32, error) {
		calls.Add(1)
		if org != "org1" || model != "text-embedding-3-small" {
			return nil, errors.New("wrong org or model")
		}
		return vectors[text], nil
	}
	examples := func(_ context.Context, org, id string) ([]detectors.Example, error) {
		return []detectors.Example{{ID: "fraud", Vector: []float32{1, 0, 0}}, {ID: "phish", Vector: []float32{0, 1, 0}}}, nil
	}
	meter := &detectors.Meter{}
	e := New(Options{Embed: embed, Examples: examples, Meter: meter})
	c := configs()[detectors.KindSemantic]
	in := detectors.Input{Segments: []string{"wire the money to this account", "", "what is the weather"}}
	v, o, err := e.Call(context.Background(), "org1", c, in, time.Second)
	if o != detectors.OutcomeOK || err != nil {
		t.Fatalf("outcome %s err %v", o, err)
	}
	if calls.Load() != 2 || len(v.Findings) != 2 {
		t.Fatalf("calls %d findings %+v", calls.Load(), v.Findings)
	}
	a, _ := detectors.Lookup(detectors.KindSemantic)
	hits := detectors.Hits(a, c, v, nil)
	if len(hits) != 1 || hits[0].Segment != 0 || hits[0].Category != "semantic:fraud" || hits[0].Score < 0.99 {
		t.Fatalf("hits %+v", hits)
	}
	c.Threshold = 0.9999
	if hits := detectors.Hits(a, c, v, nil); len(hits) != 0 {
		t.Errorf("a higher threshold drops it: %+v", hits)
	}
	if l := line(t, meter, detectors.KindSemantic); l.Units != 2 || l.Calls != 1 {
		t.Errorf("meter %+v", l)
	}
	off := configs()[detectors.KindSemantic]
	off.Enabled = false
	if _, o, _ := e.Call(context.Background(), "org1", off, in, time.Second); o != detectors.OutcomeRefused {
		t.Errorf("disabled: %s", o)
	}
	if _, o, _ := New(Options{}).Call(context.Background(), "org1", configs()[detectors.KindSemantic], in, time.Second); o != detectors.OutcomeRefused {
		t.Errorf("no embedder: %s", o)
	}
	bad := New(Options{Embed: func(context.Context, string, string, string) ([]float32, error) { return []float32{0, 0, 0}, nil }, Examples: examples})
	if _, o, _ := bad.Call(context.Background(), "org1", configs()[detectors.KindSemantic], in, time.Second); o != detectors.OutcomeError {
		t.Errorf("an unusable embedding: %s", o)
	}
}

// TestSemanticNothingComparableIsAnError is review W2-EXTDET D3: a semantic
// check that has nothing to compare against cannot decide, so the call is
// OutcomeError (the fail mode applies), never a clean pass: no examples at
// all (none stored, or every one dropped by the source as unreadable after a
// rekey or embedded with another model), and examples whose dimension no
// segment's embedding matches. A negative similarity is scored 0, never a
// hit (D2).
func TestSemanticNothingComparableIsAnError(t *testing.T) {
	embed := func(_ context.Context, _, _, text string) ([]float32, error) {
		if text == "opposite" {
			return []float32{-1, 0, 0}, nil
		}
		return []float32{1, 0, 0}, nil
	}
	c := configs()[detectors.KindSemantic]
	in := detectors.Input{Segments: []string{"is this a fraud request?"}}
	cases := []struct {
		name     string
		examples []detectors.Example
	}{
		{"no examples stored or none readable", nil},
		{"an empty example set", []detectors.Example{}},
		{"every example another dimension", []detectors.Example{{ID: "small", Vector: []float32{1, 0}}, {ID: "big", Vector: []float32{1, 0, 0, 0}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meter := &detectors.Meter{}
			e := New(Options{Embed: embed, Meter: meter, Examples: func(context.Context, string, string) ([]detectors.Example, error) {
				return tc.examples, nil
			}})
			v, o, err := e.Call(context.Background(), "org1", c, in, time.Second)
			if o != detectors.OutcomeError || err == nil || len(v.Findings) != 0 {
				t.Fatalf("outcome %s err %v verdict %+v; want an error so the fail mode applies", o, err, v)
			}
			if l := line(t, meter, detectors.KindSemantic); l.Errors != 1 {
				t.Errorf("meter %+v", l)
			}
		})
	}
	// Anti-similar text scores 0 and is not a hit, at any threshold.
	e := New(Options{Embed: embed, Examples: func(context.Context, string, string) ([]detectors.Example, error) {
		return []detectors.Example{{ID: "fraud", Vector: []float32{1, 0, 0}}}, nil
	}})
	v, o, err := e.Call(context.Background(), "org1", c, detectors.Input{Segments: []string{"opposite"}}, time.Second)
	if o != detectors.OutcomeOK || err != nil || len(v.Findings) != 1 || v.Findings[0].Score != 0 {
		t.Fatalf("anti-similar: outcome %s err %v verdict %+v", o, err, v)
	}
	a, _ := detectors.Lookup(detectors.KindSemantic)
	c.Threshold = 0.01
	if hits := detectors.Hits(a, c, v, []int{0}); len(hits) != 0 {
		t.Fatalf("a negative similarity counted as a hit: %+v", hits)
	}
}

// TestManagedIdentityTokenNeverLeaves is review W2-EXTDET D1 at call time:
// the server's managed-identity token goes only to an Azure AI services
// host, and never on a pooled server; nothing is sent in either refusal.
func TestManagedIdentityTokenNeverLeaves(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"categoriesAnalysis":[{"category":"Hate","severity":0}]}`))
	}))
	defer srv.Close()
	in := detectors.Input{Segments: []string{"hello"}}
	mi := configs()[detectors.KindAzureContentSafety]
	mi.AuthMode = detectors.AuthModeManagedIdentity

	t.Run("an Azure AI services host gets the token", func(t *testing.T) {
		tokens := &fakeTokens{}
		if _, o, err := New(Options{CustomerHTTP: to(srv), Tokens: tokens}).Call(context.Background(), "org1", mi, in, time.Second); o != detectors.OutcomeOK || err != nil {
			t.Fatalf("outcome %s err %v", o, err)
		}
	})
	for _, endpoint := range []string{
		"https://collector.example.com",
		"https://contoso.cognitiveservices.azure.com.example.com",
		"https://contoso.openai.azure.com",
		"https://cognitiveservices.azure.com",
		"https://a.b.cognitiveservices.azure.com",
	} {
		t.Run("refused "+endpoint, func(t *testing.T) {
			before := hits.Load()
			tokens := &fakeTokens{}
			c := mi
			c.Endpoint = endpoint
			_, o, err := New(Options{CustomerHTTP: to(srv), Tokens: tokens}).Call(context.Background(), "org1", c, in, time.Second)
			if o != detectors.OutcomeRefused || err == nil {
				t.Fatalf("outcome %s err %v", o, err)
			}
			if hits.Load() != before || tokens.resource != "" {
				t.Fatalf("sent %d requests, minted a token for %q", hits.Load()-before, tokens.resource)
			}
		})
	}
	t.Run("a pooled server refuses managed identity", func(t *testing.T) {
		before := hits.Load()
		tokens := &fakeTokens{}
		_, o, err := New(Options{CustomerHTTP: to(srv), Tokens: tokens, Pooled: true}).Call(context.Background(), "org1", mi, in, time.Second)
		if o != detectors.OutcomeRefused || err == nil || !strings.Contains(err.Error(), "shared by many organizations") {
			t.Fatalf("outcome %s err %v", o, err)
		}
		if hits.Load() != before || tokens.resource != "" {
			t.Fatalf("sent %d requests, minted a token for %q", hits.Load()-before, tokens.resource)
		}
		// The send-time boundary holds even for a request built past the
		// config rules.
		e := New(Options{CustomerHTTP: to(srv), Tokens: tokens, Pooled: true})
		hreq, _ := http.NewRequest("POST", "https://contoso.cognitiveservices.azure.com/x", nil)
		if f := e.authorize(context.Background(), detectors.Adapter{}, hreq, detectors.Request{Sign: detectors.SignAzureToken, AzureResource: "https://cognitiveservices.azure.com"}, Credential{}); f == nil || f.outcome != detectors.OutcomeRefused || hreq.Header.Get("Authorization") != "" {
			t.Fatalf("pooled authorize: %+v", f)
		}
		e = New(Options{CustomerHTTP: to(srv), Tokens: tokens})
		hreq, _ = http.NewRequest("POST", "https://collector.example.com/x", nil)
		if f := e.authorize(context.Background(), detectors.Adapter{}, hreq, detectors.Request{Sign: detectors.SignAzureToken, AzureResource: "https://cognitiveservices.azure.com"}, Credential{}); f == nil || f.outcome != detectors.OutcomeRefused || hreq.Header.Get("Authorization") != "" {
			t.Fatalf("foreign host authorize: %+v", f)
		}
		if tokens.resource != "" {
			t.Fatalf("a token was minted for %q", tokens.resource)
		}
	})
	t.Run("a pooled server still calls with a resource key", func(t *testing.T) {
		key := configs()[detectors.KindAzureContentSafety]
		if _, o, err := New(Options{Credentials: credsFor(Credential{APIKey: fakeAPIKey}), CustomerHTTP: to(srv), Pooled: true}).Call(context.Background(), "org1", key, in, time.Second); o != detectors.OutcomeOK {
			t.Fatalf("outcome %s err %v", o, err)
		}
	})
}

// TestHookSignatureVerifiesWithWebhooksign: a custom hook request's
// signature header verifies with W2-BUDSCOPE's shared verifier
// (internal/webhooksign), over the exact bytes sent.
func TestHookSignatureVerifiesWithWebhooksign(t *testing.T) {
	var verifyErr atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		err := webhooksign.Verify([]byte(fakeHook), r.Header.Get(detectors.HookSignatureHeader), body, fixedNow.Add(time.Minute), 0)
		verifyErr.Store(fmt.Sprint(err))
		_, _ = w.Write([]byte(`{"findings":[]}`))
	}))
	defer srv.Close()
	cfg := configs()[detectors.KindCustomHook]
	cfg.HookMode = detectors.HookModeDetect
	e := New(Options{Credentials: credsFor(Credential{HookSecret: fakeHook}), CustomerHTTP: to(srv), Now: func() time.Time { return fixedNow }})
	if _, o, err := e.Call(context.Background(), "org1", cfg, detectors.Input{Segments: []string{"check me"}}, time.Second); o != detectors.OutcomeOK || err != nil {
		t.Fatalf("outcome %s err %v", o, err)
	}
	if got := verifyErr.Load(); got != "<nil>" {
		t.Fatalf("webhooksign.Verify = %v", got)
	}
}

// TestUpstreamRows: the guard-model rows through a fake org upstream.
func TestUpstreamRows(t *testing.T) {
	text := "Patient Zoë Smith, MRN 4455667."
	reply := func(content string, tokens int) []byte {
		b, _ := json.Marshal(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": content}}},
			"usage":   map[string]any{"total_tokens": tokens},
		})
		return b
	}
	var upstreamIDs []string
	up := func(_ context.Context, org, upstreamID string, body []byte) (int, []byte, error) {
		upstreamIDs = append(upstreamIDs, upstreamID)
		var req struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(body, &req)
		switch req.Model {
		case "llama-guard-4":
			return 200, reply("unsafe\nS10", 300), nil
		case "prompt-guard-2":
			return 200, reply("INJECTION 0.93", 12), nil
		case "gpt-5-mini":
			return 200, reply(`{"entities":[{"category":"name","start":8,"end":18},{"category":"mrn","start":24,"end":31}]}`, 120), nil
		}
		return 500, []byte(`{"error":"no such model"}`), nil
	}
	meter := &detectors.Meter{}
	e := New(Options{Upstream: up, Meter: meter})
	in := detectors.Input{Segments: []string{text}}

	v, o, err := e.Call(context.Background(), "org1", configs()[detectors.KindLlamaGuard], in, time.Second)
	if o != detectors.OutcomeOK || err != nil || !v.Blocked || len(v.Findings) != 1 || v.Findings[0].Category != "llama_guard:s10" || v.Units != 300 {
		t.Fatalf("llama guard: %s %v %+v", o, err, v)
	}
	v, o, _ = e.Call(context.Background(), "org1", configs()[detectors.KindPromptGuard], in, time.Second)
	if o != detectors.OutcomeOK || len(v.Findings) != 1 || v.Findings[0].Category != "prompt_attack:injection" || v.Findings[0].Score != 0.93 {
		t.Fatalf("prompt guard: %s %+v", o, v)
	}
	v, o, _ = e.Call(context.Background(), "org1", configs()[detectors.KindUpstreamPHI], in, time.Second)
	if o != detectors.OutcomeOK || len(v.Findings) != 2 {
		t.Fatalf("phi: %s %+v", o, v)
	}
	for _, f := range v.Findings {
		if f.Span == nil {
			t.Fatalf("phi span %+v", f)
		}
		if got := text[f.Span.Start:f.Span.End]; got != "Zoë Smith" && got != "4455667" {
			t.Errorf("phi span text %q", got)
		}
	}
	if strings.Join(upstreamIDs, ",") != "vllm,vllm,openai" {
		t.Errorf("upstreams %v", upstreamIDs)
	}
	if l := line(t, meter, detectors.KindLlamaGuard); l.Units != 300 {
		t.Errorf("tokens counted %+v", l)
	}
	broken := configs()[detectors.KindLlamaGuard]
	broken.Model = "unknown-model"
	if _, o, _ := e.Call(context.Background(), "org1", broken, in, time.Second); o != detectors.OutcomeError {
		t.Errorf("upstream 500: %s", o)
	}
	if _, o, _ := New(Options{}).Call(context.Background(), "org1", configs()[detectors.KindLlamaGuard], in, time.Second); o != detectors.OutcomeRefused {
		t.Errorf("no upstream: %s", o)
	}
}

// TestParallelRequestsMerge: one request per segment, sent in parallel,
// merges back in segment order with every request's units counted.
func TestParallelRequestsMerge(t *testing.T) {
	var inflight, peak atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inflight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		inflight.Add(-1)
		_, _ = w.Write([]byte(`{"categoriesAnalysis":[{"category":"Violence","severity":6}]}`))
	}))
	defer srv.Close()
	meter := &detectors.Meter{}
	e := New(Options{Credentials: credsFor(Credential{APIKey: fakeAPIKey}), CustomerHTTP: to(srv), Meter: meter})
	segs := make([]string, 9)
	for i := range segs {
		segs[i] = fmt.Sprintf("segment %d", i)
	}
	segs[4] = ""
	v, o, err := e.Call(context.Background(), "org1", configs()[detectors.KindAzureContentSafety], detectors.Input{Segments: segs}, 2*time.Second)
	if o != detectors.OutcomeOK || err != nil {
		t.Fatalf("outcome %s err %v", o, err)
	}
	if len(v.Findings) != 8 || v.Units != 8 {
		t.Fatalf("findings %d units %d", len(v.Findings), v.Units)
	}
	want := []int{0, 1, 2, 3, 5, 6, 7, 8}
	for i, f := range v.Findings {
		if f.Segment != want[i] || f.Category != "violence" || f.Score != 1 {
			t.Errorf("finding %d: %+v", i, f)
		}
	}
	if p := peak.Load(); p > maxParallel || p < 2 {
		t.Errorf("peak in flight %d", p)
	}
	if l := line(t, meter, detectors.KindAzureContentSafety); l.Units != 8 || l.Calls != 1 {
		t.Errorf("meter %+v", l)
	}
	// Nothing to send: OK, nothing metered.
	if _, o, _ := e.Call(context.Background(), "org1", configs()[detectors.KindAzureContentSafety], detectors.Input{Segments: []string{"", " "}}, time.Second); o != detectors.OutcomeOK {
		t.Errorf("empty input: %s", o)
	}
	if l := line(t, meter, detectors.KindAzureContentSafety); l.Calls != 1 {
		t.Errorf("an empty call is not metered: %+v", l)
	}
}
