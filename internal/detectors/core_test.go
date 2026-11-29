package detectors

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/webhooksign"
)

// TestHitRules has one case per hitRules row, plus the category filter and
// the whole-verdict block.
func TestHitRules(t *testing.T) {
	scored := Adapter{Kind: "x", Caps: Capabilities{Scores: true}, DefaultThreshold: 0.5}
	unscored := Adapter{Kind: "y"}
	cases := []struct {
		name string
		a    Adapter
		c    Config
		v    Verdict
		segs []int
		want []string
	}{
		{"vendor_blocked counts under the threshold", scored, Config{}, Verdict{Findings: []Finding{{Category: "hate", Score: 0.1, Blocked: true}}}, nil, []string{"hate"}},
		{"scored at the threshold counts", scored, Config{}, Verdict{Findings: []Finding{{Category: "hate", Score: 0.5}}}, nil, []string{"hate"}},
		{"scored under the threshold does not", scored, Config{}, Verdict{Findings: []Finding{{Category: "hate", Score: 0.49}}}, nil, nil},
		{"the detector's threshold wins", scored, Config{Threshold: 0.9}, Verdict{Findings: []Finding{{Category: "hate", Score: 0.8}}}, nil, nil},
		{"unscored counts", unscored, Config{}, Verdict{Findings: []Finding{{Category: "phi:mrn", Score: -1}}}, nil, []string{"phi:mrn"}},
		{"a scored adapter's unscored finding counts", scored, Config{}, Verdict{Findings: []Finding{{Category: "label", Score: -1}}}, nil, []string{"label"}},
		{"category filter drops others", scored, Config{Categories: []string{"violence"}}, Verdict{Findings: []Finding{{Category: "hate", Score: 1}}}, nil, nil},
		{"category prefix filter", unscored, Config{Categories: []string{"phi:"}}, Verdict{Findings: []Finding{{Category: "phi:age", Score: -1}, {Category: "email", Score: -1}}}, nil, []string{"phi:age"}},
		{"whole-verdict block becomes one finding per segment", unscored, Config{}, Verdict{Blocked: true}, []int{0, 2}, []string{CategoryBlocked, CategoryBlocked}},
		{"whole-verdict block with no segments is segment 0", unscored, Config{}, Verdict{Blocked: true}, nil, []string{CategoryBlocked}},
		{"whole-verdict block filtered by category", unscored, Config{Categories: []string{"hate"}}, Verdict{Blocked: true}, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, f := range Hits(tc.a, tc.c, tc.v, tc.segs) {
				got = append(got, f.Category)
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("Hits = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestFailModeTable has one case per failRules row, plus the precedence and
// the unknown-mode rule.
func TestFailModeTable(t *testing.T) {
	cases := []struct {
		mode   string
		strict bool
		want   FailAction
	}{
		{FailModeClosed, false, FailDeny},
		{FailModeOpen, true, FailPass},
		{"", true, FailDeny},
		{"", false, FailPass},
		{"sideways", false, FailDeny},
	}
	for _, tc := range cases {
		if got := OnFailure(tc.mode, tc.strict); got != tc.want {
			t.Errorf("OnFailure(%q, %v) = %s, want %s", tc.mode, tc.strict, got, tc.want)
		}
	}
	if EffectiveFailMode("open", "closed") != "open" || EffectiveFailMode("", "closed") != "closed" || EffectiveFailMode("", "") != "" {
		t.Error("EffectiveFailMode: the criterion's mode wins, then the detector's")
	}
}

// TestValidateConfigShared covers the shared rules (each row's own rules are
// in TestAdapterTable).
func TestValidateConfigShared(t *testing.T) {
	cases := []struct {
		name string
		c    Config
		ok   bool
	}{
		{"bad id", Config{ID: "Bad ID", Kind: KindWebhook, Endpoint: "https://hooks.example.com/x"}, false},
		{"unknown kind", Config{ID: "a", Kind: "nope"}, false},
		{"threshold over 1", Config{ID: "a", Kind: KindWebhook, Endpoint: "https://hooks.example.com/x", Threshold: 1.5}, false},
		{"timeout over the cap", Config{ID: "a", Kind: KindWebhook, Endpoint: "https://hooks.example.com/x", TimeoutMillis: 60000}, false},
		{"bad fail mode", Config{ID: "a", Kind: KindWebhook, Endpoint: "https://hooks.example.com/x", FailMode: "maybe"}, false},
		{"uppercase category", Config{ID: "a", Kind: KindWebhook, Endpoint: "https://hooks.example.com/x", Categories: []string{"Hate"}}, false},
		{"duplicate category", Config{ID: "a", Kind: KindWebhook, Endpoint: "https://hooks.example.com/x", Categories: []string{"hate", "hate"}}, false},
		{"hook mode on a detector that cannot transform", Config{ID: "a", Kind: KindWebhook, Endpoint: "https://hooks.example.com/x", HookMode: HookModeTransform}, false},
		{"http endpoint", Config{ID: "a", Kind: KindWebhook, Endpoint: "http://hooks.example.com/x"}, false},
		{"endpoint with a password", Config{ID: "a", Kind: KindWebhook, Endpoint: "https://u:p@hooks.example.com/x"}, false},
		{"private literal endpoint", Config{ID: "a", Kind: KindWebhook, Endpoint: "https://10.0.0.5/x"}, false},
		{"metadata literal endpoint", Config{ID: "a", Kind: KindWebhook, Endpoint: "https://169.254.169.254/latest"}, false},
		{"loopback endpoint", Config{ID: "a", Kind: KindWebhook, Endpoint: "https://localhost:8443/x"}, false},
		{"endpoint on a vendor kind", Config{ID: "a", Kind: KindOpenAIModeration, Endpoint: "https://hooks.example.com/x"}, false},
		{"upstream kind without an upstream", Config{ID: "a", Kind: KindLlamaGuard, Model: "llama-guard-4"}, false},
		{"upstream kind without a model", Config{ID: "a", Kind: KindLlamaGuard, UpstreamID: "vllm"}, false},
	}
	for _, tc := range cases {
		err := ValidateConfig(tc.c)
		if (err == nil) != tc.ok {
			t.Errorf("%s: ValidateConfig = %v, want ok=%v", tc.name, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrConfig) {
			t.Errorf("%s: refusal does not wrap ErrConfig: %v", tc.name, err)
		}
	}
}

// TestManagedIdentityEndpointRule is review W2-EXTDET D1 (lead ruling
// L-226): an Azure row in managed-identity mode accepts only an Azure AI
// services resource endpoint, at config time and at Build time, while key
// mode still takes any public endpoint.
func TestManagedIdentityEndpointRule(t *testing.T) {
	cases := []struct {
		endpoint string
		ok       bool
	}{
		{"https://contoso.cognitiveservices.azure.com", true},
		{"https://Contoso-PHI-01.CognitiveServices.Azure.com/", true},
		{"https://collector.example.com", false},
		{"https://contoso.cognitiveservices.azure.com.example.net", false},
		{"https://contoso.openai.azure.com", false},
		{"https://cognitiveservices.azure.com", false},
		{"https://a.b.cognitiveservices.azure.com", false},
		{"https://-bad.cognitiveservices.azure.com", false},
		{"https://westus.api.cognitive.microsoft.com", false},
	}
	for _, kind := range []Kind{KindAzureContentSafety, KindAzureLanguagePHI} {
		a, _ := Lookup(kind)
		for _, tc := range cases {
			mi := Config{ID: "az", Kind: kind, Endpoint: tc.endpoint, AuthMode: AuthModeManagedIdentity}
			err := ValidateConfig(mi)
			if (err == nil) != tc.ok {
				t.Errorf("%s managed identity %s: ValidateConfig = %v, want ok=%v", kind, tc.endpoint, err, tc.ok)
			}
			if err != nil && (!errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "auth_mode key")) {
				t.Errorf("%s %s: refusal %v", kind, tc.endpoint, err)
			}
			reqs, berr := a.Build(mi, Input{Segments: []string{"x"}})
			if (berr == nil) != tc.ok {
				t.Errorf("%s managed identity %s: Build = %v, want ok=%v", kind, tc.endpoint, berr, tc.ok)
			}
			for _, r := range reqs {
				if r.Sign != SignAzureToken || !strings.HasPrefix(r.URL, "https://") {
					t.Errorf("%s: request %+v", kind, r)
				}
			}
			key := mi
			key.AuthMode = AuthModeKey
			if err := ValidateConfig(key); err != nil {
				t.Errorf("%s key mode %s refused: %v", kind, tc.endpoint, err)
			}
		}
	}
	if got := ManagedIdentityHostSuffixes(); len(got) != 1 || got[0] != ".cognitiveservices.azure.com" {
		t.Errorf("suffixes %v", got)
	}
}

// TestValidateConfigForPlacement has one case per placementRules row (plus
// the shared rules still applying): a pooled server refuses a detector that
// authenticates with the server's own identity, and accepts the key form.
func TestValidateConfigForPlacement(t *testing.T) {
	mi := Config{ID: "az", Kind: KindAzureContentSafety, Endpoint: "https://contoso.cognitiveservices.azure.com", AuthMode: AuthModeManagedIdentity}
	key := mi
	key.AuthMode = AuthModeKey
	cases := []struct {
		name string
		c    Config
		p    Placement
		ok   bool
	}{
		{"managed identity on a single-org server", mi, Placement{}, true},
		{"server identity on a pooled server", mi, Placement{Pooled: true}, false},
		{"key mode on a pooled server", key, Placement{Pooled: true}, true},
		{"default auth on a pooled server", Config{ID: "az", Kind: KindAzureLanguagePHI, Endpoint: "https://contoso.cognitiveservices.azure.com"}, Placement{Pooled: true}, true},
		{"the shared rules still apply", Config{ID: "Bad", Kind: KindOpenAIModeration}, Placement{}, false},
	}
	for _, tc := range cases {
		err := ValidateConfigFor(tc.c, tc.p)
		if (err == nil) != tc.ok {
			t.Errorf("%s: ValidateConfigFor = %v, want ok=%v", tc.name, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrConfig) {
			t.Errorf("%s: refusal does not wrap ErrConfig: %v", tc.name, err)
		}
		if err != nil && strings.Contains(strings.ToLower(err.Error()), "hosted") {
			t.Errorf("%s: refusal wording claims a hosted service: %v", tc.name, err)
		}
	}
	if !AuthModeUsesServerIdentity(AuthModeManagedIdentity) || AuthModeUsesServerIdentity(AuthModeKey) || AuthModeUsesServerIdentity("") {
		t.Error("AuthModeUsesServerIdentity")
	}
}

// TestEffectiveTimeoutAndInput: the criterion's timeout wins, then the
// detector's, then the row's, capped; an oversize segment is refused, never
// truncated.
func TestEffectiveTimeoutAndInput(t *testing.T) {
	a := Adapter{Kind: "x", DefaultTimeout: 2 * time.Second, MaxSegmentBytes: 10}
	if d := EffectiveTimeout(a, Config{}, 0); d != 2*time.Second {
		t.Errorf("default: %v", d)
	}
	if d := EffectiveTimeout(a, Config{TimeoutMillis: 500}, 0); d != 500*time.Millisecond {
		t.Errorf("detector: %v", d)
	}
	if d := EffectiveTimeout(a, Config{TimeoutMillis: 500}, 250); d != 250*time.Millisecond {
		t.Errorf("criterion: %v", d)
	}
	if d := EffectiveTimeout(Adapter{}, Config{}, 0); d != MaxTimeout {
		t.Errorf("no default: %v", d)
	}
	if err := CheckInput(a, Input{Segments: []string{"0123456789"}}); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if err := CheckInput(a, Input{Segments: []string{"01234567890"}}); err == nil {
		t.Error("over the segment limit is refused")
	}
	if err := CheckInput(Adapter{}, Input{Segments: []string{strings.Repeat("x", MaxInputBytes+1)}}); err == nil {
		t.Error("over the input limit is refused")
	}
}

// TestSemanticMath: cosine, the best match, and unusable vectors.
func TestSemanticMath(t *testing.T) {
	if s, ok := Cosine([]float32{1, 0}, []float32{1, 0}); !ok || s < 0.999999 {
		t.Errorf("identical: %v %v", s, ok)
	}
	if s, ok := Cosine([]float32{1, 0}, []float32{0, 1}); !ok || s != 0 {
		t.Errorf("orthogonal: %v %v", s, ok)
	}
	if _, ok := Cosine([]float32{1, 0}, []float32{1, 0, 0}); ok {
		t.Error("different lengths are not compared")
	}
	if _, ok := Cosine([]float32{0, 0}, []float32{1, 0}); ok {
		t.Error("a zero vector is not compared")
	}
	ex := []Example{{ID: "a", Vector: []float32{0, 1}}, {ID: "b", Vector: []float32{1, 0.1}}, {ID: "c", Vector: []float32{1, 2, 3}}}
	id, score, ok, err := BestMatch([]float32{1, 0}, ex)
	if err != nil || !ok || id != "b" || score < 0.99 {
		t.Errorf("BestMatch = %q %v %v %v", id, score, ok, err)
	}
	if _, _, _, err := BestMatch([]float32{}, ex); !errors.Is(err, ErrVector) {
		t.Errorf("empty query vector: %v", err)
	}
	big := make([]Example, MaxExamplesPerCheck+1)
	if _, _, _, err := BestMatch([]float32{1}, big); err == nil {
		t.Error("more than MaxExamplesPerCheck examples is an error")
	}
	v := SemanticVerdict(2, "b", 0.9, true)
	if len(v.Findings) != 1 || v.Findings[0].Category != "semantic:b" || v.Findings[0].Segment != 2 {
		t.Errorf("SemanticVerdict = %+v", v)
	}
	// Review W2-EXTDET D2: a negative similarity is scored 0, so the verdict
	// rule never reads it as "unscored" and counts it.
	sem := Adapter{Kind: KindSemantic, Caps: Capabilities{Scores: true}, DefaultThreshold: DefaultSemanticThreshold}
	id, score, ok, err = BestMatch([]float32{-1, 0}, []Example{{ID: "a", Vector: []float32{1, 0}}})
	if err != nil || !ok || score >= 0 {
		t.Fatalf("anti-similar BestMatch = %q %v %v %v", id, score, ok, err)
	}
	v = SemanticVerdict(0, id, score, ok)
	if len(v.Findings) != 1 || v.Findings[0].Score != 0 {
		t.Fatalf("negative similarity verdict = %+v", v)
	}
	for _, threshold := range []float64{0, 0.01, 0.85} {
		if hits := Hits(sem, Config{Threshold: threshold}, v, []int{0}); len(hits) != 0 {
			t.Errorf("threshold %v: a negative similarity is a hit: %+v", threshold, hits)
		}
	}
}

// TestHookSignatureRoundTrip: a receiver verifies the signature, and a
// changed body, secret or stale timestamp fails.
func TestHookSignatureRoundTrip(t *testing.T) {
	secret := []byte(strings.Repeat("k", MinHookSecretBytes))
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"segments":["hi"]}`)
	h := HookSignature(secret, now, body)
	if !strings.HasPrefix(h, "t=1800000000,v1=") {
		t.Fatalf("header shape: %s", h)
	}
	if !VerifyHookSignature(secret, h, body, now.Add(time.Minute)) {
		t.Fatal("a fresh signature verifies")
	}
	if VerifyHookSignature(secret, h, []byte(`{"segments":["ho"]}`), now) {
		t.Error("a changed body fails")
	}
	if VerifyHookSignature([]byte("other"), h, body, now) {
		t.Error("another secret fails")
	}
	if VerifyHookSignature(secret, h, body, now.Add(HookSignatureMaxSkew+time.Second)) {
		t.Error("a stale timestamp fails")
	}
	if VerifyHookSignature(secret, "garbage", body, now) {
		t.Error("a malformed header fails")
	}
	// The value is W2-BUDSCOPE's shared signer's: webhooksign verifies it,
	// and the wire format (t=<unix>,v1=<hex HMAC-SHA256 over "<t>.<body>">)
	// is unchanged by the switch.
	if err := webhooksign.Verify(secret, h, body, now, 0); err != nil {
		t.Errorf("webhooksign.Verify: %v", err)
	}
	if want := "t=1800000000,v1=" + webhooksign.MAC(secret, 1_800_000_000, body); h != want {
		t.Errorf("header %s, want %s", h, want)
	}
	if HookSignature(nil, now, body) != "" {
		t.Error("an empty secret signs nothing")
	}
}

// TestDetectorCostUnpricedWithoutPriceBook: a line shows a cost only when the
// price book prices its unit; nothing invents a price.
func TestDetectorCostUnpricedWithoutPriceBook(t *testing.T) {
	var m Meter
	bedrock := Adapter{Kind: KindBedrockGuardrail, Unit: UnitBedrockTextUnit}
	hook := Adapter{Kind: KindWebhook, Unit: UnitCall}
	m.Record("org1", bedrock, "guard", 3, 40*time.Millisecond, OutcomeOK)
	m.Record("org1", bedrock, "guard", 0, 5*time.Second, OutcomeTimeout)
	m.Miss("org1", bedrock, "guard")
	m.Record("org1", hook, "hook", 0, 10*time.Millisecond, OutcomeOK)
	m.Record("org2", hook, "hook", 0, 10*time.Millisecond, OutcomeError)

	lines := m.Lines("org1", nil)
	if len(lines) != 2 {
		t.Fatalf("org1 lines: %+v", lines)
	}
	for _, l := range lines {
		if l.Priced || l.Cost != Unpriced {
			t.Errorf("no price book: %+v", l)
		}
	}
	g := lines[0]
	if g.Adapter != KindBedrockGuardrail || g.Calls != 2 || g.Timeouts != 1 || g.FailOpenMisses != 1 || g.Units != 3 || g.LatencyMillis != 5040 {
		t.Errorf("bedrock line: %+v", g)
	}
	if lines[1].Units != 1 {
		t.Errorf("a per-call unit counts one per successful call: %+v", lines[1])
	}
	book := func(u PricingUnit) (float64, bool) {
		if u == UnitCall {
			return 0.002, true
		}
		return 0, false
	}
	lines = m.Lines("org1", book)
	if lines[0].Priced || lines[0].Cost != Unpriced {
		t.Errorf("a unit the book does not price stays unpriced: %+v", lines[0])
	}
	if !lines[1].Priced || lines[1].Cost != "$0.002000" {
		t.Errorf("a priced unit: %+v", lines[1])
	}
	var nilMeter *Meter
	nilMeter.Record("org1", hook, "hook", 1, 0, OutcomeOK)
	if nilMeter.Lines("", nil) != nil {
		t.Error("a nil meter records nothing")
	}
}
