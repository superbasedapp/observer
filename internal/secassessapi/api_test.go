package secassessapi_test

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/scrub"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
)

const fixtureDir = "../../testdata/secassess/apitest/"

func answer(status int, body string) secassessapi.Answer {
	return secassessapi.Answer{Status: status, Body: body, BodyBytes: len(body)}
}

var none = secassessapi.Answer{Failure: secassessapi.FailUnreachable}

// TestRuleTables walks every row of the three tables over recorded answers: one
// case per row, so a row nobody reaches fails here, and the cases of the review:
// only a 401 or 403 reads as clear (a 404 too where the same path was shown to
// work), a refused token of an account reads as not checked and names the
// account, and any other status is not checked with the status in the words.
func TestRuleTables(t *testing.T) {
	ok, denied, missing := answer(200, `{"id":1}`), answer(403, `{"error":"no"}`), answer(404, "")
	unauth := answer(401, "")
	timedOut := secassessapi.Answer{Failure: secassessapi.FailTimeout}
	type judge func() secassessapi.Judgement
	const (
		nc    = secassessapi.StateNotChecked
		cl    = secassessapi.StateClear
		found = secassessapi.StateFound
	)
	cases := []struct {
		name string
		run  judge
		rule string
		want string
		// has is text the words must hold.
		has []string
	}{
		// The no-login table.
		{"N1 no answer", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(none, missing) }, "N1", nc, nil},
		{"N1 timeout", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(timedOut, missing) }, "N1", nc, []string{"timed out"}},
		{"N2 no comparison", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(ok, none) }, "N2", nc, nil},
		{"N3 answers everything", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(ok, ok) }, "N3", nc, nil},
		{"N4 401 asks for a login", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(unauth, missing) }, "N4", cl, nil},
		{"N4 403 asks for a login", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(denied, missing) }, "N4", cl, nil},
		{"N5 404 is not a login prompt", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(missing, missing) }, "N5", nc, []string{"answered 404", "not checked"}},
		{"N5 500", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(answer(500, ""), missing) }, "N5", nc, []string{"The app answered 500, so this was not checked."}},
		{"N5 405", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(answer(405, ""), missing) }, "N5", nc, []string{"answered 405"}},
		{"N5 409", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(answer(409, ""), missing) }, "N5", nc, []string{"answered 409"}},
		{"N5 422", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(answer(422, ""), missing) }, "N5", nc, []string{"answered 422"}},
		{"N5 429", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(answer(429, ""), missing) }, "N5", nc, []string{"answered 429"}},
		{"N5 redirect", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(answer(302, ""), missing) }, "N5", nc, []string{"answered 302", "redirect"}},
		{"N6 no login needed", func() secassessapi.Judgement { return secassessapi.JudgeNoLogin(ok, missing) }, "N6", found, nil},

		// The record-ownership table: owner is account b, attack is account a.
		{"B1 no answer", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, none, denied, &ok) }, "B1", nc, nil},
		{"B1 owner timeout", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(timedOut, ok, denied, &ok) }, "B1", nc, []string{"timed out"}},
		{
			"B2 owner's token refused", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(unauth, denied, denied, &ok) }, "B2", nc,
			[]string{"Account b's token was refused (401), so this was not checked.", "Check account b's token."},
		},
		{"B3 owner cannot read", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(missing, ok, denied, &ok) }, "B3", nc, []string{"answered 404"}},
		{"B3 owner 500", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(answer(500, ""), denied, denied, &ok) }, "B3", nc, []string{"answered 500"}},
		{"B4 open to all", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, ok, ok, &ok) }, "B4", nc, nil},
		{
			"B5 attacker's 401", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, unauth, unauth, &ok) }, "B5", nc,
			[]string{"Account a's token was refused (401), so this was not checked.", "Check account a's token."},
		},
		{"B5 attacker's proof refused", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, denied, denied, &unauth) }, "B5", nc, []string{"Account a's token was refused (401)"}},
		{"B6 no proof call", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, denied, unauth, nil) }, "B6", nc, []string{"No call of account a's own could be tried"}},
		{"B6 proof answered 500", func() secassessapi.Judgement {
			return secassessapi.JudgeBOLA(ok, denied, unauth, &secassessapi.Answer{Status: 500})
		}, "B6", nc, []string{"answered 500"}},
		{"B6 proof timed out", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, denied, unauth, &timedOut) }, "B6", nc, []string{"got no answer"}},
		{"B7 403 with the proof", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, denied, unauth, &ok) }, "B7", cl, nil},
		{"B7 404 with the owner's read proven", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, missing, unauth, &ok) }, "B7", cl, []string{"404"}},
		{"B8 500", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, answer(500, ""), unauth, &ok) }, "B8", nc, []string{"The app answered 500, so this was not checked."}},
		{"B8 405", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, answer(405, ""), unauth, &ok) }, "B8", nc, []string{"answered 405"}},
		{"B8 409", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, answer(409, ""), unauth, &ok) }, "B8", nc, []string{"answered 409"}},
		{"B8 422", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, answer(422, ""), unauth, &ok) }, "B8", nc, []string{"answered 422"}},
		{"B8 429", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, answer(429, ""), unauth, &ok) }, "B8", nc, []string{"answered 429"}},
		{"B8 redirect", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, answer(307, ""), unauth, &ok) }, "B8", nc, []string{"answered 307"}},
		{"B9 too big", func() secassessapi.Judgement {
			big := ok
			big.Truncated = true
			return secassessapi.JudgeBOLA(big, big, denied, nil)
		}, "B9", nc, nil},
		{"B10 different content", func() secassessapi.Judgement {
			return secassessapi.JudgeBOLA(ok, answer(200, `{"id":2}`), denied, nil)
		}, "B10", nc, nil},
		{"B11 reads the other record", func() secassessapi.Judgement { return secassessapi.JudgeBOLA(ok, ok, denied, nil) }, "B11", found, nil},

		// The admin-call table: attack is account a.
		{"F1 no answer", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, none, denied, &ok) }, "F1", nc, nil},
		{"F1 admin timeout", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&timedOut, true, denied, denied, &ok) }, "F1", nc, []string{"timed out"}},
		{
			"F2 admin's token refused", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&unauth, true, denied, denied, &ok) }, "F2", nc,
			[]string{"The admin account's token was refused (401), so this was not checked.", "Check the admin account's token."},
		},
		{"F3 admin cannot call", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&missing, true, denied, denied, &ok) }, "F3", nc, []string{"answered 404"}},
		{"F4 open to all", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, ok, ok, &ok) }, "F4", nc, nil},
		{"F5 attacker's 401", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, unauth, unauth, &ok) }, "F5", nc, []string{"Account a's token was refused (401)"}},
		{"F5 attacker's proof refused", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, denied, unauth, &unauth) }, "F5", nc, []string{"Check account a's token."}},
		{"F6 no proof call", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, denied, unauth, nil) }, "F6", nc, []string{"account a's own"}},
		{"F6 proof answered 404", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, denied, unauth, &missing) }, "F6", nc, []string{"answered 404"}},
		{"F7 403 with the proof", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, denied, unauth, &ok) }, "F7", cl, nil},
		{"F7 404 with the admin's call proven", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, missing, unauth, &ok) }, "F7", cl, []string{"404"}},
		{"F8 404 with no admin call to prove it", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(nil, false, missing, unauth, &ok) }, "F8", nc, []string{"answered 404"}},
		{"F8 500", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, answer(500, ""), unauth, &ok) }, "F8", nc, []string{"The app answered 500, so this was not checked."}},
		{"F8 405", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, answer(405, ""), unauth, &ok) }, "F8", nc, []string{"answered 405"}},
		{"F8 429", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, answer(429, ""), unauth, &ok) }, "F8", nc, []string{"answered 429"}},
		{"F8 redirect", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, answer(302, ""), unauth, &ok) }, "F8", nc, []string{"answered 302"}},
		{"F9 admitted", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(&ok, true, ok, denied, nil) }, "F9", found, nil},
		{"F9 without admin reference", func() secassessapi.Judgement { return secassessapi.JudgeBFLA(nil, false, ok, denied, nil) }, "F9", found, nil},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := tc.run()
			if j.Rule != tc.rule || j.State != tc.want {
				t.Fatalf("rule %s state %s, want %s %s (%s)", j.Rule, j.State, tc.rule, tc.want, j.Words)
			}
			for _, h := range tc.has {
				if !strings.Contains(j.Words, h) {
					t.Errorf("words %q lack %q", j.Words, h)
				}
			}
			// A state that is not a finding or a refusal never reads as a pass.
			if j.State == nc && (j.Code == "" || strings.Contains(strings.ToLower(j.Words), "clear")) {
				t.Errorf("a not-checked row reads wrongly: code %q words %q", j.Code, j.Words)
			}
			seen[j.Rule] = true
		})
	}
	for _, id := range secassessapi.RuleIDs() {
		if !seen[id] {
			t.Errorf("rule %s has no case", id)
		}
	}
}

// TestRefusals: each refusal gives its own plain reason.
func TestRefusals(t *testing.T) {
	for _, tc := range []struct{ base, code string }{
		{"http://example.com:8080", secassessapi.CodeNotLoopback},
		{"http://10.0.0.5:8080", secassessapi.CodeNotLoopback},
		{"http://127.0.0.1", secassessapi.CodeBaseNoPort},
		{"https://127.0.0.1:8443", secassessapi.CodeBaseBad},
		{"http://user:pw@127.0.0.1:80", secassessapi.CodeBaseBad},
		{"http://localhost.evil.test:80", secassessapi.CodeNotLoopback},
	} {
		if _, ref := secassessapi.ParseBase(tc.base); ref == nil || ref.Code != tc.code {
			t.Errorf("%s: refusal %+v, want %s", tc.base, ref, tc.code)
		}
	}
	for _, ok := range []string{"http://127.0.0.1:8080", "http://localhost:3000/api", "http://[::1]:9000", "http://127.9.9.9:80"} {
		if _, ref := secassessapi.ParseBase(ok); ref != nil {
			t.Errorf("%s refused: %s", ok, ref.Words)
		}
	}
	// A port Observer itself listens on is not the person's app, whatever the host.
	own := []int{8081, 8820}
	for _, base := range []string{"http://127.0.0.1:8081", "http://localhost:8820/api", "http://[::1]:8820"} {
		b, _ := secassessapi.ParseBase(base)
		if ref := secassessapi.RefuseOwnPort(b, own); ref == nil || ref.Code != secassessapi.CodeBaseObserver || !strings.Contains(ref.Words, "Observer itself listens on") {
			t.Errorf("%s: refusal %+v, want %s", base, ref, secassessapi.CodeBaseObserver)
		}
	}
	for _, base := range []string{"http://127.0.0.1:8080", "http://localhost:3000"} {
		b, _ := secassessapi.ParseBase(base)
		if ref := secassessapi.RefuseOwnPort(b, own); ref != nil {
			t.Errorf("%s refused: %s", base, ref.Words)
		}
		if ref := secassessapi.RefuseOwnPort(b, nil); ref != nil {
			t.Errorf("%s refused with no own port: %s", base, ref.Words)
		}
	}
	for _, tc := range []struct{ file, code string }{
		{"spec_swagger2.yaml", secassessapi.CodeSwagger2},
		{"spec_external_ref.yaml", secassessapi.CodeExternalRef},
	} {
		data, err := os.ReadFile(fixtureDir + tc.file)
		if err != nil {
			t.Fatal(err)
		}
		if _, ref := secassessapi.ReadSpec(data); ref == nil || ref.Code != tc.code || ref.Words == "" {
			t.Errorf("%s: refusal %+v, want %s", tc.file, ref, tc.code)
		}
	}
}

// fakeApp is the demo API of the fixture, in memory: the same answers the
// Python server gives, so the run can be checked without a socket.
func fakeApp(tokens map[string]string) secassessapi.Sender {
	order := regexp.MustCompile(`^/api/v1/orders/\d+$`)
	profile := regexp.MustCompile(`^/api/v1/profiles/(\d+)$`)
	disable := regexp.MustCompile(`^/api/v1/admin/users/\d+/disable$`)
	return func(_ context.Context, r secassessapi.Request) secassessapi.Answer {
		user := tokens[r.Account]
		path := strings.SplitN(r.Path, "?", 2)[0]
		a := func(s int, b string) secassessapi.Answer {
			return secassessapi.Answer{Status: s, Body: b, BodyBytes: len(b), ReqHeaders: []secassessapi.Header{{N: "Authorization", V: "Bearer HIDDEN"}}}
		}
		switch {
		case path == "/health":
			return a(200, `{"ok":true}`)
		case strings.HasPrefix(path, "/api/v1/products/"):
			return a(200, `{"id":7}`)
		case path == "/api/v1/reports/summary":
			return a(200, `{"orders":2}`)
		}
		known := path == "/api/v1/me" || path == "/api/v1/admin/users" || path == "/api/v1/admin/audit" || order.MatchString(path) || profile.MatchString(path) || disable.MatchString(path)
		switch {
		case !known:
			return a(404, "")
		case user == "":
			return a(401, `{"error":"login required"}`)
		case path == "/api/v1/me":
			return a(200, `{"user":"`+user+`"}`)
		case order.MatchString(path):
			return a(200, `{"id":1002,"owner":"bob"}`)
		case profile.MatchString(path):
			if (user == "bob" && profile.FindStringSubmatch(path)[1] == "22") || user == "admin" {
				return a(200, `{"profile":22}`)
			}
			return a(403, `{"error":"not yours"}`)
		case path == "/api/v1/admin/users":
			return a(200, `{"users":["alice","bob","admin"]}`)
		case path == "/api/v1/admin/audit":
			if user != "admin" {
				return a(403, `{"error":"admins only"}`)
			}
			return a(200, `{"entries":[]}`)
		case disable.MatchString(path):
			return a(200, `{"disabled":3}`)
		}
		return a(405, "")
	}
}

func fixtureInput(t *testing.T, file string, tick bool) secassessapi.Input {
	t.Helper()
	data, err := os.ReadFile(fixtureDir + file)
	if err != nil {
		t.Fatal(err)
	}
	spec, ref := secassessapi.ReadSpec(data)
	if ref != nil {
		t.Fatalf("%s refused: %s", file, ref.Words)
	}
	base, ref := secassessapi.ParseBase("http://127.0.0.1:8080")
	if ref != nil {
		t.Fatal(ref.Words)
	}
	return secassessapi.Input{
		Spec: spec, SpecPath: "api/" + file, Base: base,
		Accounts: map[string]secassessapi.Account{
			secassessapi.SlotA: {Label: "alice", Header: "Authorization"}, secassessapi.SlotB: {Label: "bob", Header: "X-Api-Key"},
			secassessapi.SlotAdmin: {Label: "root", Header: "Authorization"},
		},
		RecordIDs:   map[string]string{"GET /api/v1/orders/{id}": "1002", "GET /api/v1/profiles/{id}": "22", "GET /api/v1/exports/{id}": "5", "GET /api/v1/invoices/{id}": "9"},
		AllowChange: tick, MaxRequests: 400,
		Now: func() time.Time { return time.Unix(1_700_000_000, 0) },
	}
}

// TestRunFindsTheFlawsAndNothingElse runs both spec forms over the demo API: the
// four flaws are found (the fourth only with the tick), none of the five decoys,
// and every finding passes the pen test validator with its two logged requests.
func TestRunFindsTheFlawsAndNothingElse(t *testing.T) {
	tokens := map[string]string{secassessapi.SlotA: "alice", secassessapi.SlotB: "bob", secassessapi.SlotAdmin: "admin"}
	decoys := []string{"GET /health", "GET /api/v1/products/{id}", "GET /api/v1/me", "GET /api/v1/profiles/{id}", "GET /api/v1/admin/audit"}
	for _, file := range []string{"spec.yaml", "spec.json"} {
		for _, tick := range []bool{false, true} {
			t.Run(file+map[bool]string{false: "/no tick", true: "/tick"}[tick], func(t *testing.T) {
				in := fixtureInput(t, file, tick)
				out := secassessapi.Run(context.Background(), in, fakeApp(tokens))
				var got []string
				for _, f := range out.Findings {
					got = append(got, f.Route)
				}
				sort.Strings(got)
				want := []string{"GET /api/v1/admin/users", "GET /api/v1/orders/{id}", "GET /api/v1/reports/summary"}
				if tick {
					want = append(want, "POST /api/v1/admin/users/{id}/disable")
				}
				sort.Strings(want)
				if strings.Join(got, "|") != strings.Join(want, "|") {
					t.Fatalf("findings %v, want %v", got, want)
				}
				for _, r := range out.Results {
					for _, d := range decoys {
						if r.Op == d && r.State == secassessapi.StateFound {
							t.Errorf("decoy %s found: %s", d, r.Words)
						}
					}
					if r.Op == "POST /api/v1/admin/users/{id}/disable" && !tick && (r.Check != secassessapi.CheckAll || r.State != secassessapi.StateSkipped || r.Words != secassessapi.SkippedWords) {
						t.Errorf("unsafe operation without the tick: %+v", r)
					}
				}
				for _, rec := range out.Log {
					if tick == false && rec.Method == "POST" {
						t.Errorf("a data-changing call was sent without the tick: %+v", rec)
					}
				}
				validateRun(t, in, out)
			})
		}
	}
}

// validateRun holds the outcome to the pen test validator, as the service does.
func validateRun(t *testing.T, in secassessapi.Input, out secassessapi.Outcome) {
	t.Helper()
	doc := secassessapi.BuildDoc("a5-run-0001", in, out)
	file, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	log, err := secassessapi.LogBytes(out)
	if err != nil {
		t.Fatal(err)
	}
	o := secassess.DefaultValidateOptions(secassess.ContractPentest, "a5-run-0001")
	o.Categories, o.TargetURL = []string{"APIT"}, in.Base.Origin
	o.Probe = secassess.ProbeFacts{Mode: secassess.HelperObserver, LogState: secassess.LogFileOK, Log: secassess.ParseProbeLog(log)}
	res := secassess.Validate(file, o)
	if res.PT == nil {
		t.Fatalf("validation refused the file: %+v", res.Report.Issues)
	}
	if got, want := len(res.PT.Findings), len(out.Findings); got != want {
		t.Fatalf("the validator kept %d findings of %d: %+v", got, want, res.Report.Issues)
	}
	for _, f := range res.PT.Findings {
		if f.EvidenceState != secassess.EvidenceLogged {
			t.Errorf("%s: evidence %s (%s)", f.ID, f.EvidenceState, f.EvidenceReason)
		}
	}
	if res.Report.Evidence == nil || res.Report.Evidence.Log != secassess.LogFileOK {
		t.Errorf("the log did not read as the daemon's: %+v", res.Report.Evidence)
	}
	for _, issue := range res.Report.Issues {
		if issue.Severity == secassess.SevDropped || issue.Severity == secassess.SevRefused {
			t.Errorf("issue %+v", issue)
		}
	}
}

// TestNoTokenAndNoBannedWords: the answers' credential values never reach the
// log, and no text of a result says "verified" or "confirmed".
func TestNoTokenAndNoBannedWords(t *testing.T) {
	in := fixtureInput(t, "spec.yaml", true)
	secret := "SECRET-TOKEN-VALUE-0042"
	send := func(ctx context.Context, r secassessapi.Request) secassessapi.Answer {
		a := fakeApp(map[string]string{"a": "alice", "b": "bob", "admin": "admin"})(ctx, r)
		if r.Account != "" {
			a.ReqHeaders = []secassessapi.Header{{N: "Authorization", V: "Bearer " + secret}, {N: "X-Api-Key", V: secret}}
		}
		a.Headers = []secassessapi.Header{{N: "Set-Cookie", V: "sid=" + secret + "; Path=/"}}
		return a
	}
	out := secassessapi.Run(context.Background(), in, send)
	log, _ := secassessapi.LogBytes(out)
	doc, _ := json.Marshal(secassessapi.BuildDoc("a5-run-0001", in, out))
	all := string(log) + string(doc) + secassessapi.ReportMarkdown(in, out)
	if strings.Contains(all, secret) {
		t.Fatal("a credential value reached the log, the file or the report")
	}
	for _, w := range []string{"verified", "confirmed", "—"} {
		if strings.Contains(strings.ToLower(all), w) {
			t.Errorf("the output holds %q", w)
		}
	}

	// A value the excerpt cut would leave half open is hidden first, and so is
	// a string the body-size cap itself ended inside: the redactor sees the whole
	// body before the 1024-character cut, and an open string is hidden to the end.
	in.Redact = scrub.New().String
	for name, ans := range map[string]secassessapi.Answer{
		"password value straddling the excerpt cut": answer(200, `{"note":"`+strings.Repeat("a", 990)+`","password":"hunter2hunter-LEFTOVER","n":1}`),
		"string ended by the body-size cap":         {Status: 200, Body: `{"user":"ann","note":"abc-LEFTOVER-tail`, BodyBytes: 40, Truncated: true},
	} {
		out := secassessapi.Run(context.Background(), in, func(context.Context, secassessapi.Request) secassessapi.Answer { return ans })
		log, _ := secassessapi.LogBytes(out)
		if len(log) == 0 || strings.Contains(string(log), "hunter2") || strings.Contains(string(log), "LEFTOVER") {
			t.Errorf("%s: a part of the value reached the log: %.300s", name, log)
		}
	}
}

// TestBudgetAndUnreachable: a request limit leaves the rest not checked, and a
// base that nobody answers ends the test with its own reason.
func TestBudgetAndUnreachable(t *testing.T) {
	in := fixtureInput(t, "spec.yaml", true)
	in.MaxRequests = 5
	out := secassessapi.Run(context.Background(), in, fakeApp(map[string]string{"a": "alice", "b": "bob", "admin": "admin"}))
	if out.Sent > 5 || out.Stop != secassess.StopBudget {
		t.Fatalf("sent %d stop %q", out.Sent, out.Stop)
	}
	c := secassessapi.CountStates(out.Results)
	if c.NotChecked == 0 {
		t.Fatal("a run that hit its limit listed no check as not checked")
	}
	in.MaxRequests = 0
	out = secassessapi.Run(context.Background(), in, func(context.Context, secassessapi.Request) secassessapi.Answer { return none })
	if out.Stop != secassess.StopTargetUnreachable || out.Sent != 3 || len(out.Findings) != 0 {
		t.Fatalf("unreachable run: sent %d stop %q findings %d", out.Sent, out.Stop, len(out.Findings))
	}
	if d := secassessapi.BuildDoc("a5-run-0001", in, out); d.Target.Start.Started || d.Coverage[0].Status != "skipped" {
		t.Fatalf("a run nothing answered reads as started or tested: %+v", d.Coverage)
	}
}

// reading returns the result of one check of one operation.
func reading(t *testing.T, out secassessapi.Outcome, op, check string) secassessapi.Result {
	t.Helper()
	for _, r := range out.Results {
		if r.Op == op && r.Check == check {
			return r
		}
	}
	t.Fatalf("no %s result for %s", check, op)
	return secassessapi.Result{}
}

// TestNotCheckedReadings runs the demo API with answers that are neither a
// refusal nor a success, and holds each to "not checked" with the reason in
// words: a 500, a refused token of account b (the owner) or of account a, an
// account a that could not be shown to work, and a base address that gets a 404
// everywhere. None of them reads as clear, and none as found.
func TestNotCheckedReadings(t *testing.T) {
	tokens := map[string]string{secassessapi.SlotA: "alice", secassessapi.SlotB: "bob", secassessapi.SlotAdmin: "admin"}
	const profile, orders, users = "GET /api/v1/profiles/{id}", "GET /api/v1/orders/{id}", "GET /api/v1/admin/users"
	// wrap answers some requests itself and the rest as the demo API does.
	wrap := func(f func(r secassessapi.Request) (secassessapi.Answer, bool)) secassessapi.Sender {
		app := fakeApp(tokens)
		return func(ctx context.Context, r secassessapi.Request) secassessapi.Answer {
			if a, ok := f(r); ok {
				return a
			}
			return app(ctx, r)
		}
	}
	run := func(send secassessapi.Sender) secassessapi.Outcome {
		return secassessapi.Run(context.Background(), fixtureInput(t, "spec.yaml", true), send)
	}
	notChecked := func(t *testing.T, r secassessapi.Result, code string, words ...string) {
		t.Helper()
		if r.State != secassessapi.StateNotChecked || r.Code != code || r.Finding != "" {
			t.Fatalf("%s %s: state %s code %s (%s), want not_checked %s", r.Op, r.Check, r.State, r.Code, r.Words, code)
		}
		for _, w := range words {
			if !strings.Contains(r.Words, w) {
				t.Errorf("%s %s: words %q lack %q", r.Op, r.Check, r.Words, w)
			}
		}
	}

	t.Run("a 500 on the other account's read", func(t *testing.T) {
		out := run(wrap(func(r secassessapi.Request) (secassessapi.Answer, bool) {
			if r.Account == "a" && strings.HasPrefix(r.Path, "/api/v1/profiles/") {
				return answer(500, `{"error":"boom"}`), true
			}
			return secassessapi.Answer{}, false
		}))
		notChecked(t, reading(t, out, profile, secassessapi.CheckBOLA), "unexpected_status", "The app answered 500, so this was not checked.")
	})
	t.Run("account b's token refused on the owner's read", func(t *testing.T) {
		out := run(wrap(func(r secassessapi.Request) (secassessapi.Answer, bool) {
			if r.Account == "b" && strings.HasPrefix(r.Path, "/api/v1/orders/") {
				return answer(401, `{"error":"expired"}`), true
			}
			return secassessapi.Answer{}, false
		}))
		notChecked(t, reading(t, out, orders, secassessapi.CheckBOLA), "token_refused", "Account b's token was refused (401), so this was not checked.", "Check account b's token.")
	})
	t.Run("account a's token refused", func(t *testing.T) {
		out := run(wrap(func(r secassessapi.Request) (secassessapi.Answer, bool) {
			if r.Account == "a" {
				return answer(401, `{"error":"expired"}`), true
			}
			return secassessapi.Answer{}, false
		}))
		notChecked(t, reading(t, out, profile, secassessapi.CheckBOLA), "token_refused", "Account a's token was refused (401)", "Check account a's token.")
		notChecked(t, reading(t, out, users, secassessapi.CheckBFLA), "token_refused", "Account a's token was refused (401)")
		if len(out.Findings) != 1 || out.Findings[0].Route != "GET /api/v1/reports/summary" {
			t.Errorf("a refused account a left findings %v, want only the no-login one", out.Findings)
		}
	})
	t.Run("account a cannot be shown to work", func(t *testing.T) {
		out := run(wrap(func(r secassessapi.Request) (secassessapi.Answer, bool) {
			if r.Account == "a" && (r.Path == "/api/v1/me" || r.Path == "/api/v1/reports/summary") {
				return answer(500, ""), true
			}
			return secassessapi.Answer{}, false
		}))
		notChecked(t, reading(t, out, profile, secassessapi.CheckBOLA), "account_not_proved", "Account a's own test call was answered", "not a success")
		// The call that did show a thing about account a is cited by the reading.
		if r := reading(t, out, profile, secassessapi.CheckBOLA); len(r.Probes) < 4 {
			t.Errorf("the reading cites %v, want the owner's, the other account's, the no-login and the proof call", r.Probes)
		}
		// A reading that rests on a success of account a is still made: the order is a flaw.
		if r := reading(t, out, orders, secassessapi.CheckBOLA); r.State != secassessapi.StateFound {
			t.Errorf("the order read = %s, want found", r.State)
		}
	})
	t.Run("every answer a 404", func(t *testing.T) {
		out := run(func(context.Context, secassessapi.Request) secassessapi.Answer { return answer(404, "") })
		n := 0
		for _, r := range out.Results {
			switch r.State {
			case secassessapi.StateFound, secassessapi.StateClear:
				t.Errorf("%s %s read as %s on a base that answers 404 to everything", r.Op, r.Check, r.State)
			case secassessapi.StateNotChecked:
				n++
				if r.Code != secassessapi.ResWrongBase || !strings.Contains(r.Words, "base address is probably wrong") || !strings.Contains(r.Words, "/api/v1") {
					t.Errorf("%s %s: code %s words %q", r.Op, r.Check, r.Code, r.Words)
				}
			}
		}
		if n == 0 {
			t.Error("no check said the base address is probably wrong")
		}
	})
	t.Run("a 404 on one path is not a wrong base", func(t *testing.T) {
		out := run(wrap(func(r secassessapi.Request) (secassessapi.Answer, bool) {
			if strings.HasPrefix(r.Path, "/api/v1/profiles/") {
				return answer(404, ""), true
			}
			return secassessapi.Answer{}, false
		}))
		for _, r := range out.Results {
			if r.Code == secassessapi.ResWrongBase {
				t.Errorf("%s %s says the base address is wrong", r.Op, r.Check)
			}
		}
	})
	t.Run("a record id from the example in the file", func(t *testing.T) {
		in := fixtureInput(t, "spec.yaml", false)
		in.RecordIDs = nil
		for i := range in.Spec.Ops {
			if in.Spec.Ops[i].ID == orders {
				p := in.Spec.Ops[i].PathParams
				p[0].Value, p[0].Have, p[0].Guessed = "1002", true, false
			}
		}
		out := secassessapi.Run(context.Background(), in, fakeApp(tokens))
		r := reading(t, out, orders, secassessapi.CheckBOLA)
		if r.State != secassessapi.StateFound || r.Note != "id taken from the example in the file" {
			t.Fatalf("the order read = %s, note %q", r.State, r.Note)
		}
		said := false
		for _, f := range out.Findings {
			if f.Route == orders && strings.Contains(f.Impact, "example in the file") {
				said = true
			}
		}
		if !said {
			t.Errorf("the finding does not say the id came from the example: %+v", out.Findings)
		}
		// An id the person gave carries no such label.
		in.RecordIDs = map[string]string{orders: "1002"}
		out = secassessapi.Run(context.Background(), in, fakeApp(tokens))
		if r := reading(t, out, orders, secassessapi.CheckBOLA); r.Note != "" {
			t.Errorf("a typed id carries the note %q", r.Note)
		}
	})
}
