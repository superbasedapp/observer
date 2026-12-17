package superbased

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// verdict_cases_test.go runs the AI Apps seam fixtures (contract
// docs/plans/ai-apps-seam-build-contract-2026-12-02.md 2.2-2.7).

func seamFixture(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "contract", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

type verdictCase struct {
	ID      string          `json:"id"`
	Policy  json.RawMessage `json:"policy"`
	Request struct {
		seamRequest
		PriorRequests int `json:"prior_requests"`
	} `json:"request"`
	Expect struct {
		Outcome    string   `json:"outcome"`
		RejectCode string   `json:"reject_code"`
		Missing    []string `json:"missing_capabilities"`
		Allowed    bool     `json:"allowed"`
		Decision   string   `json:"decision"`
		Severity   string   `json:"severity"`
		Criterion  string   `json:"criterion"`
		Reason     string   `json:"reason"`
		Degraded   string   `json:"degraded"`
		Mode       string   `json:"mode"`
		Retry      int64    `json:"retry_after_ms"`
	} `json:"expect"`
}

func TestVerdictCases(t *testing.T) {
	var f struct {
		SDKCapabilities []string      `json:"sdk_capabilities"`
		Cases           []verdictCase `json:"cases"`
	}
	seamFixture(t, "verdict-cases.json", &f)
	if !reflect.DeepEqual(f.SDKCapabilities, AdvertisedCapabilities) {
		t.Fatalf("advertised %v, fixture %v", AdvertisedCapabilities, f.SDKCapabilities)
	}
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			p := planFor(c.Policy, AdvertisedCapabilities)
			outcome := p.Outcome
			if outcome == "local" {
				outcome = "decided"
			}
			if outcome != c.Expect.Outcome || !reflect.DeepEqual(p.Missing, c.Expect.Missing) {
				t.Fatalf("outcome %s %v, want %s %v", outcome, p.Missing, c.Expect.Outcome, c.Expect.Missing)
			}
			if outcome == "refuse_policy" {
				if p.RejectCode != c.Expect.RejectCode {
					t.Fatalf("reject %s, want %s", p.RejectCode, c.Expect.RejectCode)
				}
				return
			}
			if outcome != "decided" {
				return
			}
			now := time.Unix(1_800_000_000, 0)
			b := newRateBucket(func() time.Time { return now })
			if r := p.Body.Rate; r != nil && r.PerInstance != nil {
				for i := 0; i < c.Request.PriorRequests; i++ {
					b.take(r.PerInstance.Requests, r.PerInstance.WindowSeconds)
				}
			}
			got := evaluateSeam(p.Body, c.Request.seamRequest, b)
			e := c.Expect
			want := seamVerdict{e.Allowed, e.Decision, e.Severity, e.Criterion, e.Reason, e.Degraded, e.Mode, e.Retry}
			if got != want {
				t.Fatalf("got %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestAdmissionCapabilityRowsMatchFixture(t *testing.T) {
	var f struct {
		Rows []struct {
			Token  string   `json:"token"`
			When   string   `json:"when"`
			Fields []string `json:"fields"`
			Types  []string `json:"types"`
		} `json:"rows"`
		Known []string `json:"known_criterion_types"`
	}
	seamFixture(t, "admission-sdk-capabilities.json", &f)
	if len(f.Rows) != len(capRows) {
		t.Fatalf("%d rows, want %d", len(capRows), len(f.Rows))
	}
	for i, r := range f.Rows {
		args := append(append([]string{}, r.Fields...), r.Types...)
		if capRows[i].token != r.Token || capRows[i].when != r.When || strings.Join(capRows[i].args, ",") != strings.Join(args, ",") {
			t.Errorf("row %d = %+v, fixture %+v", i, capRows[i], r)
		}
	}
	for _, k := range f.Known {
		if !knownCriterionTypes[k] {
			t.Errorf("criterion type %s unknown", k)
		}
	}
	if len(f.Known) != len(knownCriterionTypes) {
		t.Errorf("known types %v", f.Known)
	}
}

func strp(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestRouteCases(t *testing.T) {
	var raw map[string]json.RawMessage
	seamFixture(t, "admission-route-cases.json", &raw)
	var cases []struct {
		ID    string `json:"id"`
		Route struct {
			Argument *string `json:"argument"`
			Env      *string `json:"env"`
			SDKFile  *string `json:"sdk_file"`
		} `json:"admission_route"`
		Destination string `json:"destination"`
		DestSource  string `json:"destination_source"`
		Expect      struct {
			Route       string `json:"route"`
			RouteSource string `json:"route_source"`
			Error       bool   `json:"error"`
		} `json:"expect"`
	}
	if err := json.Unmarshal(raw["cases"], &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		r, s, err := ResolveAdmissionRoute(strp(c.Route.Argument), strp(c.Route.Env), strp(c.Route.SDKFile), c.Destination, c.DestSource)
		if c.Expect.Error {
			if err == nil || !strings.Contains(err.Error(), "superbased-sdk setup") || !strings.Contains(err.Error(), docsRoute) {
				t.Errorf("%s: err %v", c.ID, err)
			}
			continue
		}
		if err != nil || r != c.Expect.Route || s != c.Expect.RouteSource {
			t.Errorf("%s: %s %s %v, want %s %s", c.ID, r, s, err, c.Expect.Route, c.Expect.RouteSource)
		}
	}
	var ann struct {
		Examples []struct {
			Route   string `json:"route"`
			Source  string `json:"route_source"`
			Version int64  `json:"version"`
			Line    string `json:"line"`
		} `json:"examples"`
		Stale struct {
			Applied   int64  `json:"applied"`
			Published int64  `json:"published"`
			Line      string `json:"line"`
		} `json:"stale_example"`
	}
	if err := json.Unmarshal(raw["announce"], &ann); err != nil {
		t.Fatal(err)
	}
	for _, e := range ann.Examples {
		if got := AnnounceLine(e.Route, e.Source, e.Version); got != e.Line {
			t.Errorf("announce %q, want %q", got, e.Line)
		}
	}
	if got := StaleLine(ann.Stale.Applied, ann.Stale.Published); got != ann.Stale.Line {
		t.Errorf("stale %q", got)
	}
	var none struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(raw["route_none_verdict"], &none)
	if none.Reason != routeNoneReason {
		t.Errorf("route none reason %q", none.Reason)
	}
}

type verifyCase struct {
	ID            string             `json:"id"`
	OrgID         string             `json:"org_id"`
	Service       string             `json:"service"`
	EnvironmentID string             `json:"environment_id"`
	Pin           string             `json:"pin"`
	Last          *lastAccepted      `json:"last_accepted"`
	Response      seamPolicyResponse `json:"response"`
	RawResp       json.RawMessage    `json:"-"`
	Admit         []struct {
		AppService string `json:"app_service"`
		Text       string `json:"text"`
		Expect     struct {
			Allowed   bool   `json:"allowed"`
			Decision  string `json:"decision"`
			Severity  string `json:"severity"`
			Criterion string `json:"criterion"`
			Reason    string `json:"reason"`
			Degraded  string `json:"degraded"`
			Mode      string `json:"mode"`
		} `json:"expect"`
	} `json:"admit"`
	Expect struct {
		Status     string   `json:"status"`
		RejectCode string   `json:"reject_code"`
		Missing    []string `json:"missing_capabilities"`
		Version    int64    `json:"version"`
		Digest     string   `json:"digest"`
		Judged     bool     `json:"judged"`
	} `json:"expect"`
}

func verifyCases(t *testing.T) []verifyCase {
	var f struct {
		Cases []json.RawMessage `json:"cases"`
	}
	seamFixture(t, "policy-verify-cases.json", &f)
	var out []verifyCase
	for _, raw := range f.Cases {
		var c verifyCase
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		var r struct {
			Response json.RawMessage `json:"response"`
		}
		_ = json.Unmarshal(raw, &r)
		c.RawResp = r.Response
		out = append(out, c)
	}
	return out
}

// held is what the case's SDK holds from setup.
func (c verifyCase) held() seamHeld {
	return seamHeld{Pin: c.Pin, OrgID: c.OrgID, Service: c.Service, EnvironmentID: c.EnvironmentID}
}

func TestPolicyVerifyCases(t *testing.T) {
	var f struct {
		RejectCodes []string `json:"reject_codes"`
	}
	seamFixture(t, "policy-verify-cases.json", &f)
	codes := map[string]bool{}
	for _, rc := range f.RejectCodes {
		codes[rc] = true
	}
	for _, c := range verifyCases(t) {
		got := verifyPolicy(c.Response, c.held(), c.Last, AdvertisedCapabilities)
		e := c.Expect
		if got.Status != e.Status || got.RejectCode != e.RejectCode || !reflect.DeepEqual(got.Missing, e.Missing) || got.Version != e.Version || got.Digest != e.Digest || got.Judged != e.Judged {
			t.Errorf("%s: got %+v, want %+v", c.ID, got, e)
		}
		if got.RejectCode != "" && !codes[got.RejectCode] {
			t.Errorf("%s: reject code %q is not in the file's reject_codes", c.ID, got.RejectCode)
		}
		if got.Status == "accepted" && got.Service != c.Response.Service {
			t.Errorf("%s: accepted service %q, want the bound %q", c.ID, got.Service, c.Response.Service)
		}
	}
}

// TestPolicyVerifyRefusesWithoutHeldBinding: no pin, org or bound service
// held, the pull is refused before anything is verified (L1a, P3).
func TestPolicyVerifyRefusesWithoutHeldBinding(t *testing.T) {
	c := verifyCases(t)[0]
	for _, h := range []seamHeld{
		{OrgID: c.OrgID, Service: c.Service},
		{Pin: c.Pin, Service: c.Service},
		{Pin: c.Pin, OrgID: c.OrgID},
		{Pin: c.Pin, OrgID: c.OrgID, Service: "  "},
	} {
		if got := verifyPolicy(c.Response, h, nil, AdvertisedCapabilities); got.Status != "no_pin" || got.RejectCode != "no_pin" {
			t.Errorf("%+v: %+v, want no_pin", h, got)
		}
	}
}

// TestPolicyVerifyAdmitProbes (finding M1): the in-SDK check of an accepted
// policy matches applies_to.services against the verified bound service,
// whatever the app's own service.name is. Run through the real in-SDK path.
func TestPolicyVerifyAdmitProbes(t *testing.T) {
	resetForTests()
	defer resetForTests()
	ran := 0
	for _, c := range verifyCases(t) {
		for _, p := range c.Admit {
			name := p.AppService
			serviceSeen.Store(&name)
			old := seamHTTP
			raw := c.RawResp
			seamHTTP = func(_ context.Context, _, url string, _ map[string]string, _ []byte) (int, http.Header, []byte, error) {
				switch {
				case strings.HasSuffix(url, "/v1/sdk/lease"):
					return 200, http.Header{}, []byte(`{"leases":[],"strict_caps":[],"refused":[]}`), nil
				case strings.HasSuffix(url, "/v1/sdk/policy/state"):
					return 204, http.Header{}, nil, nil
				}
				return 200, http.Header{}, raw, nil
			}
			pl := &plan{
				destination: DestinationOnline, source: "sdk_file", gatewayURL: "https://gw.example", onlineReady: true, key: "k1.s",
				sdkHeld: &credRecord{policyKeyPin: c.Pin, orgID: c.OrgID, service: c.Service, environmentID: c.EnvironmentID},
			}
			if err := configureRoute(pl, func(string) (string, bool) { return "", false }, "in-sdk", ""); err != nil {
				t.Fatal(err)
			}
			v, local := currentRoute(osEnv).inSDK(context.Background(), p.Text, AdmitOptions{}, time.Now())
			seamHTTP = old
			resetRoute()
			e := p.Expect
			if !local || v.Allowed != e.Allowed || v.Decision != e.Decision || v.Severity != e.Severity || v.Criterion != e.Criterion ||
				v.Reason != e.Reason || v.Degraded != e.Degraded || v.Mode != e.Mode {
				t.Errorf("%s / app %s: local %v verdict %+v, want %+v", c.ID, p.AppService, local, v, e)
			}
			ran++
		}
	}
	if ran < 4 {
		t.Fatalf("%d admit probes ran", ran)
	}
}

// TestPolicyFloorSurvivesRestart (finding L1c): the accepted version is kept
// next to the credential file, so a restarted client refuses an older signed
// version; a corrupt floor file is no floor, and a write never lowers one.
func TestPolicyFloorSurvivesRestart(t *testing.T) {
	byID := map[string]verifyCase{}
	for _, c := range verifyCases(t) {
		byID[c.ID] = c
	}
	newer, older := byID["judged-accepted"], byID["accepted"]
	dir := t.TempDir()
	path := policyFloorPath(filepath.Join(dir, "sub", "sdk-credential"))
	serve := func(raw json.RawMessage) seamFetch {
		return func(context.Context, string, string, map[string]string, []byte) (int, http.Header, []byte, error) {
			return 200, http.Header{}, raw, nil
		}
	}
	first := newPolicyClient("https://gw.example", "k1.s", newer.held(), path, serve(newer.RawResp))
	if st := first.refresh(context.Background()); st != "accepted" || first.version() != 9 {
		t.Fatalf("first: %s v%d", st, first.version())
	}
	if fi, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("floor file %v %v", fi, err)
	}
	restarted := newPolicyClient("https://gw.example", "k1.s", older.held(), path, serve(older.RawResp))
	if st := restarted.refresh(context.Background()); st != "verify_failed" || restarted.reject != "version_replay" || restarted.version() != 0 {
		t.Fatalf("restarted served v7 after v9: %s %s v%d", st, restarted.reject, restarted.version())
	}
	// A write never lowers a floor already on disk.
	if err := writePolicyFloor(path, policyFloorKey(older.OrgID, older.held().subject()), lastAccepted{Version: 7, Digest: older.Expect.Digest}); err != nil {
		t.Fatal(err)
	}
	if la := readPolicyFloor(path, policyFloorKey(older.OrgID, older.held().subject())); la == nil || la.Version != 9 {
		t.Fatalf("floor lowered: %+v", la)
	}
	// A corrupt file is no floor, and the next accept rewrites it.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := newPolicyClient("https://gw.example", "k1.s", older.held(), path, serve(older.RawResp))
	if st := fresh.refresh(context.Background()); st != "accepted" || fresh.version() != 7 {
		t.Fatalf("corrupt floor: %s v%d", st, fresh.version())
	}
	if la := readPolicyFloor(path, policyFloorKey(older.OrgID, older.held().subject())); la == nil || la.Version != 7 {
		t.Fatalf("floor after rewrite: %+v", la)
	}
	// Another subject's floor is separate.
	other := older.held()
	other.Service = "billing"
	if la := readPolicyFloor(path, policyFloorKey(other.OrgID, other.subject())); la != nil {
		t.Fatalf("billing floor %+v", la)
	}
}

func TestCredentialFileSeamLines(t *testing.T) {
	var f struct {
		Key       string   `json:"org_policy_public_key"`
		Lines     []string `json:"lines"`
		SeamLines []string `json:"seam_lines"`
		Expect    struct {
			Route   string `json:"admission_route"`
			Pin     string `json:"policy_key_pin"`
			Org     string `json:"org_id"`
			Service string `json:"service"`
			Env     string `json:"environment_id"`
		} `json:"expect"`
	}
	seamFixture(t, "fixtures/setup/sdk-credential-file-seam.json", &f)
	rec, problem, _ := parseCredentialRecord([]byte(strings.Join(f.Lines, "\n") + "\n"))
	if problem != "" || rec.admissionRoute != f.Expect.Route || rec.policyKeyPin != f.Expect.Pin || rec.orgID != f.Expect.Org ||
		rec.service != f.Expect.Service || rec.environmentID != f.Expect.Env {
		t.Fatalf("record %+v problem %q", rec, problem)
	}
	if got := seamCredentialLines(f.Expect.Route, f.Expect.Pin, f.Expect.Org, f.Expect.Service, f.Expect.Env); !reflect.DeepEqual(got, f.SeamLines) {
		t.Fatalf("lines %v", got)
	}
	pub, _ := base64.RawURLEncoding.DecodeString(f.Key)
	sum := sha256.Sum256(pub)
	if hex.EncodeToString(sum[:]) != f.Expect.Pin {
		t.Fatal("pin is not sha256 of the key")
	}
}

func TestAdmitRouteNoneMakesNoCall(t *testing.T) {
	resetForTests()
	t.Setenv(envAdmissionRoute, "")
	t.Setenv("SUPERBASED_ORG_URL", "")
	t.Setenv("SUPERBASED_ADMISSION_ENDPOINT", "")
	called := false
	old := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		called = true
		return nil, context.Canceled
	})
	defer func() { http.DefaultTransport = old; resetForTests() }()
	v := Admit(context.Background(), "hello", AdmitOptions{})
	if called || !v.Allowed || v.Degraded != DegradedRouteNotConfigured || v.Reason != routeNoneReason {
		t.Fatalf("called %v verdict %+v", called, v)
	}
	closed := true
	if v := Admit(context.Background(), "hello", AdmitOptions{FailClosed: &closed}); v.Allowed || called {
		t.Fatalf("fail closed %+v", v)
	}
}

// A check that did not run is easy to notice (review AE-6): one warning for
// the cause, and every call counted.
func TestAdmitRouteNoneWarnsOnceAndCounts(t *testing.T) {
	lc := setup(t)
	for i := 0; i < 3; i++ {
		Admit(context.Background(), "hello", AdmitOptions{})
	}
	lines := lc.warnings("admit()")
	if len(lines) != 1 || !strings.Contains(lines[0], DegradedRouteNotConfigured) || !strings.Contains(lines[0], "no admission route is set") {
		t.Fatalf("warnings %q", lines)
	}
	d := GetDiagnostics()
	if d.AdmissionDegraded != 3 || !strings.Contains(d.AdmissionLastError, "no admission route is set") {
		t.Fatalf("counted %d, last %q", d.AdmissionDegraded, d.AdmissionLastError)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInSDKEvaluatesLocallyAndJudgedGoesToOrg(t *testing.T) {
	resetForTests()
	defer resetForTests()
	cases := map[string]verifyCase{}
	for _, c := range verifyCases(t) {
		cases[c.ID] = c
	}
	for _, tc := range []struct {
		id    string
		local bool
	}{{"accepted", true}, {"judged-accepted", false}} {
		c := cases[tc.id]
		old := seamHTTP
		seamHTTP = func(_ context.Context, method, url string, _ map[string]string, _ []byte) (int, http.Header, []byte, error) {
			if strings.HasSuffix(url, "/v1/sdk/lease") {
				return 200, http.Header{}, []byte(`{"leases":[],"strict_caps":[],"refused":[]}`), nil
			}
			return 200, http.Header{"Etag": {`"pr-x"`}}, c.RawResp, nil
		}
		p := &plan{
			destination: DestinationOnline, source: "sdk_file", gatewayURL: "https://gw.example", onlineReady: true, key: "k1.s",
			sdkHeld: &credRecord{policyKeyPin: c.Pin, orgID: c.OrgID, service: c.Service},
		}
		if err := configureRoute(p, func(string) (string, bool) { return "", false }, "in-sdk", ""); err != nil {
			t.Fatal(err)
		}
		v, ok := currentRoute(osEnv).inSDK(context.Background(), strings.Repeat("x", 100), AdmitOptions{}, time.Now())
		seamHTTP = old
		if ok != tc.local {
			t.Fatalf("%s: local %v", tc.id, ok)
		}
		if ok && (v.Allowed || v.Criterion != "prefilter.length") {
			t.Fatalf("%s: verdict %+v", tc.id, v)
		}
		resetRoute()
	}
}

func TestConfigureRouteErrors(t *testing.T) {
	defer resetRoute()
	none := func(string) (string, bool) { return "", false }
	if err := configureRoute(&plan{}, func(k string) (string, bool) { return "anywhere", k == envAdmissionRoute }, "", ""); err == nil {
		t.Fatal("invalid env route accepted")
	}
	err := configureRoute(&plan{}, none, "in-sdk", "")
	if err == nil || !strings.Contains(err.Error(), "superbased-sdk setup") {
		t.Fatalf("in-sdk without gateway: %v", err)
	}
}

func leaseAnswer(spent int64, enforcement string, expires time.Time, extra string) *seamLeaseResponse {
	raw := `{"renew_every_ms":10000,"skew_ms":2000,"leases":[{"lease_id":"L1","slice_tokens":100,"spent_tokens":` +
		i64s(spent) + `,"expires_at":"` + expires.UTC().Format(time.RFC3339) + `","enforcement":"` + enforcement + `"}]` + extra + `}`
	var r seamLeaseResponse
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		panic(err)
	}
	return &r
}

func i64s(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestLeaseDrawRenewAndExpiryHardDeny(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	var sent []map[string]any
	answers := []*seamLeaseResponse{leaseAnswer(0, "hard", now.Add(30*time.Second), "")}
	post := func(b map[string]any) *seamLeaseResponse {
		sent = append(sent, b)
		if len(answers) == 0 {
			return nil
		}
		a := answers[0]
		answers = answers[1:]
		return a
	}
	l := newLeaseClient(post, "0123456789abcdef", clock)
	if !l.acquire() {
		t.Fatal("acquire")
	}
	if w, _, _ := l.check(); w != "local" {
		t.Fatal(w)
	}
	l.record(40)
	now = now.Add(11 * time.Second)
	answers = append(answers, leaseAnswer(40, "hard", now.Add(30*time.Second), ""))
	if w, _, _ := l.check(); w != "local" {
		t.Fatal(w)
	}
	last := sent[len(sent)-1]
	if last["op"] != "renew" || last["leases"].([]map[string]any)[0]["spent_tokens"] != int64(40) {
		t.Fatalf("renew body %v", last)
	}
	now = now.Add(40 * time.Second)
	if w, reason, _ := l.check(); w != "deny" || reason != leaseExpiredReason {
		t.Fatalf("%s %s", w, reason)
	}
	soft := newLeaseClient(func(map[string]any) *seamLeaseResponse { return nil }, "0123456789abcdef", clock)
	soft.apply(leaseAnswer(0, "soft", now.Add(-time.Second), ""))
	if w, _, d := soft.check(); w != "allow" || d != "lease_unconfirmed" {
		t.Fatalf("soft %s %s", w, d)
	}
	strict := newLeaseClient(func(map[string]any) *seamLeaseResponse { return nil }, "x", clock)
	strict.apply(leaseAnswer(0, "hard", now.Add(time.Minute), `,"strict_caps":[{"why":"usd_only"}]`))
	if w, _, _ := strict.check(); w != "org" {
		t.Fatalf("strict %s", w)
	}
	ex := newLeaseClient(func(map[string]any) *seamLeaseResponse { return nil }, "x", clock)
	ex.apply(&seamLeaseResponse{Refused: []struct {
		Code string `json:"code"`
	}{{"cap_exhausted"}}})
	if w, reason, _ := ex.check(); w != "deny" || !strings.Contains(reason, "Limits page") {
		t.Fatalf("exhausted %s %s", w, reason)
	}
}

// TestLeaseUnansweredGoesToOrgUntilConfirmed: the org has no lease route (an
// older server) or cannot answer, so every request goes to the org check,
// never decided locally without its caps (contract 2.3); the acquire is
// retried once per renew interval.
func TestLeaseUnansweredGoesToOrgUntilConfirmed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	var sent []map[string]any
	var answers []*seamLeaseResponse
	post := func(b map[string]any) *seamLeaseResponse {
		sent = append(sent, b)
		if len(answers) == 0 {
			return nil
		}
		a := answers[0]
		answers = answers[1:]
		return a
	}
	l := newLeaseClient(post, "0123456789abcdef", clock)
	if l.acquire() {
		t.Fatal("acquire answered")
	}
	if w, _, _ := l.check(); w != "org" {
		t.Fatalf("unanswered: %s, want org", w)
	}
	if len(sent) != 1 {
		t.Fatalf("retried inside the renew interval: %d posts", len(sent))
	}
	now = now.Add(11 * time.Second)
	answers = append(answers, &seamLeaseResponse{})
	if w, _, _ := l.check(); w != "local" {
		t.Fatalf("confirmed empty answer: %s, want local", w)
	}
	if len(sent) != 2 || sent[1]["op"] != "acquire" {
		t.Fatalf("posts %v", sent)
	}
}

// TestSeamCredentialWarning (P3, L1a): a pin with no org_id or no bound
// service (an older credential file) is never pulled unbound; the warning
// says why, the command and the link.
func TestSeamCredentialWarning(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	if w := seamCredentialWarning("", "org-1", "checkout"); w != noPinWarning {
		t.Fatalf("no pin: %q", w)
	}
	for _, tc := range []struct{ org, service, want string }{
		{"", "checkout", noOrgIDWarning},
		{"org-1", "", noServiceWarning},
		{"org-1", " ", noServiceWarning},
	} {
		w := seamCredentialWarning(pin, tc.org, tc.service)
		if w != tc.want || !strings.Contains(w, "superbased-sdk setup") || !strings.Contains(w, docsPolicy) {
			t.Fatalf("org %q service %q: %q", tc.org, tc.service, w)
		}
	}
	if !strings.Contains(noServiceWarning, envBoundService) {
		t.Fatalf("no service warning names no variable: %q", noServiceWarning)
	}
	if w := seamCredentialWarning(pin, "org-1", "checkout"); w != "" {
		t.Fatalf("all set: %q", w)
	}
}

// TestConfigureRouteBoundServiceFromEnv: SUPERBASED_BOUND_SERVICE (with its
// environment id) names the app for a key given by environment, and wins
// over the file's pair; missing everywhere, the pin is dropped (no_pin).
func TestConfigureRouteBoundServiceFromEnv(t *testing.T) {
	defer resetRoute()
	c := verifyCases(t)[0]
	base := func(svc string) *plan {
		return &plan{
			destination: DestinationOnline, source: "sdk_file", gatewayURL: "https://gw.example", onlineReady: true, key: "k1.s",
			sdkHeld: &credRecord{policyKeyPin: c.Pin, orgID: c.OrgID, service: svc, environmentID: "file-env"},
		}
	}
	envs := map[string]string{envBoundService: "Checkout", envBoundEnvironmentID: "env-a"}
	get := func(k string) (string, bool) { v, ok := envs[k]; return v, ok }
	if err := configureRoute(base("billing"), get, "in-sdk", ""); err != nil {
		t.Fatal(err)
	}
	if h := currentRoute(osEnv).policy.held; h.Service != "Checkout" || h.EnvironmentID != "env-a" || h.Pin == "" {
		t.Fatalf("env pair: %+v", h)
	}
	if err := configureRoute(base("billing"), func(string) (string, bool) { return "", false }, "in-sdk", ""); err != nil {
		t.Fatal(err)
	}
	if h := currentRoute(osEnv).policy.held; h.Service != "billing" || h.EnvironmentID != "file-env" {
		t.Fatalf("file pair: %+v", h)
	}
	if err := configureRoute(base(""), func(string) (string, bool) { return "", false }, "in-sdk", ""); err != nil {
		t.Fatal(err)
	}
	if pol := currentRoute(osEnv).policy; pol.pin != "" {
		t.Fatalf("no service held, pin kept: %+v", pol.held)
	}
}

func TestStateReportOnChangeAndLeaseDrawFromSpan(t *testing.T) {
	resetForTests()
	defer resetForTests()
	c := verifyCases(t)[0]
	var mu sync.Mutex
	var calls []struct {
		url  string
		body []byte
	}
	lease := leaseAnswer(0, "hard", time.Now().Add(30*time.Second), "")
	leaseRaw, _ := json.Marshal(map[string]any{"renew_every_ms": lease.RenewMillis, "skew_ms": lease.SkewMillis, "leases": lease.Leases})
	old := seamHTTP
	seamHTTP = func(_ context.Context, _, url string, _ map[string]string, body []byte) (int, http.Header, []byte, error) {
		mu.Lock()
		calls = append(calls, struct {
			url  string
			body []byte
		}{url, body})
		mu.Unlock()
		switch {
		case strings.HasSuffix(url, "/v1/sdk/lease"):
			return 200, http.Header{}, leaseRaw, nil
		case strings.HasSuffix(url, "/v1/sdk/policy/state"):
			return 204, http.Header{}, nil, nil
		}
		return 200, http.Header{"Etag": {`"pr-x"`}}, c.RawResp, nil
	}
	defer func() { seamHTTP = old }()
	count := func(suffix string) (n int, last []byte) {
		mu.Lock()
		defer mu.Unlock()
		for _, x := range calls {
			if strings.HasSuffix(x.url, suffix) {
				n, last = n+1, x.body
			}
		}
		return n, last
	}
	p := &plan{
		destination: DestinationOnline, source: "sdk_file", gatewayURL: "https://gw.example", onlineReady: true, key: "k1.s",
		sdkHeld: &credRecord{policyKeyPin: c.Pin, orgID: c.OrgID, service: c.Service},
	}
	if err := configureRoute(p, func(string) (string, bool) { return "", false }, "in-sdk", ""); err != nil {
		t.Fatal(err)
	}
	st := currentRoute(osEnv)
	st.inSDK(context.Background(), "hi", AdmitOptions{}, time.Now())
	deadline := time.Now().Add(5 * time.Second)
	for n, _ := count("/v1/sdk/policy/state"); n == 0 && time.Now().Before(deadline); n, _ = count("/v1/sdk/policy/state") {
		time.Sleep(10 * time.Millisecond)
	}
	st.reportState(context.Background()) // unchanged: not sent again
	n, raw := count("/v1/sdk/policy/state")
	if n != 1 {
		t.Fatalf("%d state reports, want 1", n)
	}
	var rep map[string]any
	_ = json.Unmarshal(raw, &rep)
	if rep["status"] != "accepted" || rep["route"] != "in-sdk" || rep["route_source"] != "argument" || rep["sdk_lang"] != "go" {
		t.Fatalf("report %v", rep)
	}
	drawFromSpan([]attribute.KeyValue{attribute.Int64(keyInputTokens, 30), attribute.Int64(keyOutputTokens, 12)})
	releaseLeases()
	_, rel := count("/v1/sdk/lease")
	var body struct {
		Op     string `json:"op"`
		Leases []struct {
			Spent int64 `json:"spent_tokens"`
		} `json:"leases"`
	}
	_ = json.Unmarshal(rel, &body)
	if body.Op != "release" || len(body.Leases) != 1 || body.Leases[0].Spent != 42 {
		t.Fatalf("release %s", rel)
	}
}

func TestStaleWarningOncePerPublishedVersion(t *testing.T) {
	lc := setup(t)
	byID := map[string]verifyCase{}
	for _, c := range verifyCases(t) {
		byID[c.ID] = c
	}
	served := []json.RawMessage{byID["accepted"].RawResp, byID["refused-token"].RawResp, byID["refused-token"].RawResp}
	c := newPolicyClient("https://gw.example", "k1.s", byID["accepted"].held(), "",
		func(context.Context, string, string, map[string]string, []byte) (int, http.Header, []byte, error) {
			r := served[0]
			served = served[1:]
			return 200, http.Header{}, r, nil
		})
	for i := 0; i < 3; i++ {
		c.refresh(context.Background())
	}
	if c.version() != 7 {
		t.Fatalf("version %d, want the last accepted 7", c.version())
	}
	if got := lc.warnings(StaleLine(7, 10)); len(got) != 1 {
		t.Fatalf("stale warnings %v", got)
	}
}

// TestAllowModelNoModelReason pins finding E2E-13: under allow.models a call
// that names no model is refused with its own reason (pass the model to
// admit()), distinct from a model the list does not allow; both keep the
// criterion allow.model.
func TestAllowModelNoModelReason(t *testing.T) {
	p := planFor([]byte(`{"mode":"enforce","allow":{"models":["gpt-5-nano"]}}`), AdvertisedCapabilities)
	if p.Outcome != "local" {
		t.Fatalf("outcome %s", p.Outcome)
	}
	b := newRateBucket(time.Now)
	none := evaluateSeam(p.Body, seamRequest{Text: "hi", Model: " ", Models: []string{""}}, b)
	off := evaluateSeam(p.Body, seamRequest{Text: "hi", Model: "gpt-5"}, b)
	on := evaluateSeam(p.Body, seamRequest{Text: "hi", Model: "gpt-5-nano"}, b)
	if none.Criterion != "allow.model" || off.Criterion != "allow.model" || none.Allowed || off.Allowed {
		t.Fatalf("none %+v off %+v", none, off)
	}
	// The end user's reason names no developer step (the dashboard does).
	if !strings.Contains(none.Reason, "named no model") || strings.Contains(none.Reason, "admit()") {
		t.Fatalf("no-model reason %q", none.Reason)
	}
	if off.Reason != "This model is not allowed for this app." {
		t.Fatalf("not-allowed reason %q", off.Reason)
	}
	if !on.Allowed {
		t.Fatalf("listed model refused: %+v", on)
	}
}
