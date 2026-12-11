//go:build !sbo_omit_notify_email && !sbo_omit_integration_mcp_server

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// evalobsTwinVerbs are the verbs cliparity_routes_evalobs*.go gives a route.
var evalobsTwinVerbs = []string{
	"eval run", "eval dataset create-from-traces", "obs admission lint", "obs admission simulate",
	"obs admission verify", "report share", "model-value", "learn", "loc reconcile", "guidance scan",
	"export", "contract", "digest send",
}

// newEvalobsFixture mounts every T18.3 route over the tag fixture (sessions
// abc111, abc222, zzz999 in one temp project) and returns the mux, the
// config path and that project's root.
func newEvalobsFixture(t *testing.T) (*http.ServeMux, string, string) {
	t.Helper()
	comps := verbComponents()
	for _, v := range evalobsTwinVerbs {
		top, _, _ := strings.Cut(v, " ")
		if id, ok := comps[top]; ok {
			requireComponents(t, id)
		}
	}
	cfgPath := newTagCLIFixture(t)
	db := fixtureDB(t, cfgPath)
	var root string
	if err := db.QueryRowContext(context.Background(), `SELECT root_path FROM projects LIMIT 1`).Scan(&root); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for _, rt := range cliTwinDashboardRoutes(cliTwinEnv{ConfigPath: cfgPath, DB: db}) {
		mux.HandleFunc(rt.Pattern, rt.Handler)
	}
	return mux, cfgPath, root
}

// evalobsDo sends one request; a write carries the confirm double-submit
// unless noToken, and a JSON content type unless plain.
func evalobsDo(t *testing.T, mux *http.ServeMux, method, path, body string, noToken, plain bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if method != http.MethodGet {
		if plain {
			req.Header.Set("Content-Type", "text/plain")
		} else {
			req.Header.Set("Content-Type", "application/json")
		}
		if !noToken {
			tok := strings.Repeat("cd", 32)
			req.Header.Set(cliTwinConfirmHeader, tok)
			req.AddCookie(&http.Cookie{Name: cliTwinConfirmCookie, Value: tok})
		}
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

// TestCLITwinEvalobsRoutes walks the routes: answers, refusals, the confirm
// token and the JSON content type.
func TestCLITwinEvalobsRoutes(t *testing.T) {
	mux, _, root := newEvalobsFixture(t)
	rootJSON, _ := json.Marshal(root)
	for _, tc := range []struct {
		name, method, path, body string
		noToken, plain           bool
		status                   int
		want                     []string
	}{
		// contract
		{name: "contract", method: "GET", path: "/api/contract", status: 200, want: []string{`"contract_version":1`, `"server_name":"observer"`}},
		// export
		{name: "export csv", method: "GET", path: "/api/export/rows?table=sessions&format=csv", status: 200, want: []string{"abc111", "zzz999"}},
		{name: "export bad table", method: "GET", path: "/api/export/rows?table=secrets", status: 400},
		{name: "export bad format", method: "GET", path: "/api/export/rows?format=xml", status: 400},
		{name: "export bad days", method: "GET", path: "/api/export/rows?days=x", status: 400},
		// report share
		{name: "share week", method: "GET", path: "/api/report/share?period=week", status: 200, want: []string{`"svg":"`, `"markdown":`}},
		{name: "share bad period", method: "GET", path: "/api/report/share?period=year", status: 400, want: []string{"not in {week, month}"}},
		// model-value
		{name: "model value", method: "GET", path: "/api/routing/model-value?days=7", status: 200, want: []string{`"window_days":7`, `"caveat"`}},
		{name: "model value bad days", method: "GET", path: "/api/routing/model-value?days=x", status: 400},
		// learn
		{name: "learn no token", method: "POST", path: "/api/learn", body: `{}`, noToken: true, status: 403},
		{name: "learn not json", method: "POST", path: "/api/learn", body: `{}`, plain: true, status: 415},
		{name: "learn preview", method: "POST", path: "/api/learn", body: `{}`, status: 200, want: []string{`"rules":[]`, `"applied":false`}},
		{name: "learn unknown field", method: "POST", path: "/api/learn", body: `{"output_dir":"/tmp"}`, status: 400},
		{name: "learn apply no project", method: "POST", path: "/api/learn", body: `{"apply":true}`, status: 400, want: []string{"apply needs a project"}},
		{name: "learn relative project", method: "POST", path: "/api/learn", body: `{"project":"rel/dir"}`, status: 400},
		{name: "learn apply unknown project", method: "POST", path: "/api/learn", body: `{"apply":true,"project":"/nowhere/at/all"}`, status: 404},
		{name: "learn bad target", method: "POST", path: "/api/learn", body: `{"project":` + string(rootJSON) + `,"targets":["vim"]}`, status: 400, want: []string{"unknown --target"}},
		// loc reconcile
		{name: "loc no token", method: "POST", path: "/api/loc/reconcile", body: `{"project":"/x"}`, noToken: true, status: 403},
		{name: "loc relative", method: "POST", path: "/api/loc/reconcile", body: `{"project":"x"}`, status: 400},
		{name: "loc unknown project", method: "POST", path: "/api/loc/reconcile", body: `{"project":"/nowhere/at/all"}`, status: 404, want: []string{"not known to observer"}},
		{name: "loc option as rev", method: "POST", path: "/api/loc/reconcile", body: `{"project":` + string(rootJSON) + `,"rev":"--output=/tmp/x"}`, status: 400, want: []string{"is not a revision"}},
		// guidance scan
		{name: "guidance both", method: "POST", path: "/api/projects/guidance/scan", body: `{"all":true,"project":"/x"}`, status: 400},
		{name: "guidance none", method: "POST", path: "/api/projects/guidance/scan", body: `{}`, status: 400},
		{name: "guidance not json", method: "POST", path: "/api/projects/guidance/scan", body: `{}`, plain: true, status: 415},
		{name: "guidance project", method: "POST", path: "/api/projects/guidance/scan", body: `{"project":` + string(rootJSON) + `}`, status: 200, want: []string{`"roots":`}},
		// digest send
		{name: "digest no token", method: "POST", path: "/api/digest/send", body: `{}`, noToken: true, status: 403},
		{name: "digest preview", method: "POST", path: "/api/digest/send", body: `{}`, status: 200, want: []string{`"sent":false`, `"subject":`}},
		{name: "digest send email off", method: "POST", path: "/api/digest/send", body: `{"dry_run":false}`, status: 409, want: []string{"[email].enabled is false"}},
		// admission (observability is off in the fixture)
		{name: "admission lint", method: "GET", path: "/api/obs/admission/lint", status: 200, want: []string{`"issues":`, `"fatal":`}},
		{name: "admission simulate no token", method: "POST", path: "/api/obs/admission/simulate", body: `{}`, noToken: true, status: 403},
		{name: "admission simulate bad limit", method: "POST", path: "/api/obs/admission/simulate", body: `{"limit":-1}`, status: 400},
		{name: "admission simulate obs off", method: "POST", path: "/api/obs/admission/simulate", body: `{}`, status: 409, want: []string{"observability_off"}},
		{name: "admission verify obs off", method: "POST", path: "/api/obs/admission/verify", body: `{}`, status: 409},
		{name: "admission verify not json", method: "POST", path: "/api/obs/admission/verify", body: `{}`, plain: true, status: 415},
		// eval
		{name: "eval run no token", method: "POST", path: "/api/obs/eval/run", body: `{}`, noToken: true, status: 403},
		{name: "eval run no dataset", method: "POST", path: "/api/obs/eval/run", body: `{"scorers":["exact_match"]}`, status: 400, want: []string{"dataset is required"}},
		{name: "eval run no scorer", method: "POST", path: "/api/obs/eval/run", body: `{"dataset":"d"}`, status: 400, want: []string{"at least one scorer"}},
		{name: "eval run obs off", method: "POST", path: "/api/obs/eval/run", body: `{"dataset":"d","scorers":["exact_match"]}`, status: 409},
		{name: "from traces no name", method: "POST", path: "/api/obs/eval/datasets/from-traces", body: `{}`, status: 400},
		{name: "from traces not json", method: "POST", path: "/api/obs/eval/datasets/from-traces", body: `{"name":"d"}`, plain: true, status: 415},
		{name: "from traces obs off", method: "POST", path: "/api/obs/eval/datasets/from-traces", body: `{"name":"d"}`, status: 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := evalobsDo(t, mux, tc.method, tc.path, tc.body, tc.noToken, tc.plain)
			if rr.Code != tc.status {
				t.Fatalf("%s %s = %d, want %d: %s", tc.method, tc.path, rr.Code, tc.status, rr.Body.String())
			}
			for _, w := range tc.want {
				if !strings.Contains(rr.Body.String(), w) {
					t.Errorf("%s %s body lacks %q: %s", tc.method, tc.path, w, rr.Body.String())
				}
			}
		})
	}
}

// TestCLITwinEvalobsSameAsVerb: the route and the verb answer from the same
// function (report share's Markdown, export's rows, loc reconcile's refusal).
func TestCLITwinEvalobsSameAsVerb(t *testing.T) {
	mux, cfgPath, root := newEvalobsFixture(t)

	rr := evalobsDo(t, mux, "GET", "/api/report/share?period=month", "", false, false)
	var share struct{ Markdown string }
	if err := json.Unmarshal(rr.Body.Bytes(), &share); err != nil || share.Markdown == "" {
		t.Fatalf("share: %d %s", rr.Code, rr.Body.String())
	}
	out, err := runCLITwinVerbEvalobs(t, cfgPath, "report", "share", "--period", "month", "--markdown", "--out", "")
	if err != nil || out != share.Markdown {
		t.Errorf("report share --markdown = %q (%v), route markdown %q", out, err, share.Markdown)
	}

	rr = evalobsDo(t, mux, "GET", "/api/export/rows?table=sessions&format=json", "", false, false)
	if cd := rr.Header().Get("Content-Disposition"); !strings.Contains(cd, "observer-sessions.jsonl") {
		t.Errorf("export Content-Disposition = %q", cd)
	}
	out, err = runCLITwinVerbEvalobs(t, cfgPath, "export", "--table", "sessions", "--format", "json")
	if err != nil || out != rr.Body.String() {
		t.Errorf("export rows differ:\nverb  %q (%v)\nroute %q", out, err, rr.Body.String())
	}

	if _, err := runCLITwinVerbEvalobs(t, cfgPath, "loc", "reconcile", "--project", root, "--rev=--output=/tmp/x"); err == nil || !strings.Contains(err.Error(), "is not a revision") {
		t.Errorf("loc reconcile with an option as --rev: %v", err)
	}

	if row := dashboardWebParity["/api/timeseries/cost"]; !row.has("chart cache-share") || !row.has("chart spend") {
		t.Errorf("/api/timeseries/cost row = %v, want chart spend and chart cache-share", row.names())
	}
}

// runCLITwinVerbEvalobs runs `observer <args> --config cfg`, stdout only.
func runCLITwinVerbEvalobs(t *testing.T, cfgPath string, args ...string) (string, error) {
	t.Helper()
	root := newRootCmd()
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(append(args, "--config", cfgPath))
	err := root.Execute()
	return out.String(), err
}
