//go:build !sbo_omit_processobs && !sbo_omit_codeintel && !sbo_omit_archive && !sbo_omit_terminals && !sbo_omit_security && !sbo_omit_security_trust && !sbo_omit_security_deps && !sbo_omit_security_scan_opengrep && !sbo_omit_security_scan_trivy && !sbo_omit_security_scan_image_trivy

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestCLITwinSecurityRoutes walks the T18.3 code security routes
// (cliparity_routes_security*.go): each answer, its refusals, and that a
// write needs the confirm token and a JSON body.
func TestCLITwinSecurityRoutes(t *testing.T) {
	requireComponents(t, "security")
	f := newCLITwinFixture(t)
	plain := t.TempDir() // an absolute directory that is not a repository
	repo := t.TempDir()  // a "repository": FindRoot reads the .git directory
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	sbom := filepath.Join(plain, "bom.json")
	if err := os.WriteFile(sbom, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, method, path, body string
		noToken                  bool
		status                   int
		want                     []string
	}{
		// report
		{name: "report", method: "GET", path: "/api/security/report", status: 200, want: []string{`"rows":[`, `"scope":"node"`, `"frameworks":[`}},
		{name: "report bad framework", method: "GET", path: "/api/security/report?framework=nope", status: 400, want: []string{"unknown --framework"}},
		// export
		{name: "export sarif", method: "GET", path: "/api/security/export", status: 200, want: []string{`"version": "2.1.0"`, "SuperBased Observer"}},
		{name: "export every status", method: "GET", path: "/api/security/export?status=", status: 200, want: []string{`"version": "2.1.0"`}},
		{name: "export bad format", method: "GET", path: "/api/security/export?format=csv", status: 400, want: []string{"unsupported --format"}},
		// exception request draft
		{name: "draft no finding", method: "GET", path: "/api/security/exceptions/request-draft", status: 400},
		{name: "draft bad duration", method: "GET", path: "/api/security/exceptions/request-draft?finding=f1&duration=soon", status: 400, want: []string{"bad duration"}},
		{name: "draft unknown finding", method: "GET", path: "/api/security/exceptions/request-draft?finding=nope", status: 404, want: []string{"no finding nope"}},
		// provenance export
		{name: "provenance no token", method: "POST", path: "/api/security/provenance/export", body: `{"dir":"` + repo + `","format":"agent-trace"}`, noToken: true, status: 403},
		{name: "provenance relative", method: "POST", path: "/api/security/provenance/export", body: `{"dir":"x","format":"agent-trace"}`, status: 400},
		{name: "provenance bad format", method: "POST", path: "/api/security/provenance/export", body: `{"dir":"` + repo + `","format":"csv"}`, status: 400},
		{name: "provenance notes need git-ai", method: "POST", path: "/api/security/provenance/export", body: `{"dir":"` + repo + `","format":"agent-trace","notes":true}`, status: 400, want: []string{"--notes"}},
		{name: "provenance not a repo", method: "POST", path: "/api/security/provenance/export", body: `{"dir":"` + plain + `","format":"agent-trace"}`, status: 400, want: []string{"not inside a git repository"}},
		{name: "provenance unknown field", method: "POST", path: "/api/security/provenance/export", body: `{"repo":"x"}`, status: 400},
		// deps check / import
		{name: "deps check no command", method: "GET", path: "/api/security/deps/check", status: 400},
		{name: "deps check no install", method: "GET", path: "/api/security/deps/check?command=ls+-la", status: 200, want: []string{`"no_install":true`}},
		{name: "deps check install", method: "GET", path: "/api/security/deps/check?command=npm+install+left-pad", status: 200, want: []string{`"name":"left-pad"`, `"no_install":false`}},
		{name: "deps check relative dir", method: "GET", path: "/api/security/deps/check?command=ls&dir=rel", status: 400},
		{name: "deps import no token", method: "POST", path: "/api/security/deps/import", body: `{"dir":"` + plain + `"}`, noToken: true, status: 403},
		{name: "deps import relative", method: "POST", path: "/api/security/deps/import", body: `{"dir":"rel"}`, status: 400},
		{name: "deps import empty dir", method: "POST", path: "/api/security/deps/import", body: `{"dir":"` + plain + `"}`, status: 400},
		// licenses
		{name: "licenses not a repo", method: "GET", path: "/api/security/licenses?project=" + plain, status: 400, want: []string{"not inside a git repository"}},
		{name: "licenses relative", method: "GET", path: "/api/security/licenses?project=rel", status: 400},
		{name: "licenses", method: "GET", path: "/api/security/licenses?project=" + repo, status: 200, want: []string{`"packages":[]`, `"recorded":false`}},
		{name: "licenses record no token", method: "POST", path: "/api/security/licenses/record", body: `{"project":"` + repo + `"}`, noToken: true, status: 403},
		{name: "licenses record no policy", method: "POST", path: "/api/security/licenses/record", body: `{"project":"` + repo + `"}`, status: 409, want: []string{"no licence policy"}},
		// sbom scan
		{name: "sbom no token", method: "POST", path: "/api/security/sbom/scan", body: `{"file":"` + sbom + `"}`, noToken: true, status: 403},
		{name: "sbom relative", method: "POST", path: "/api/security/sbom/scan", body: `{"file":"bom.json"}`, status: 400},
		{name: "sbom missing file", method: "POST", path: "/api/security/sbom/scan", body: `{"file":"` + filepath.Join(plain, "none.json") + `"}`, status: 400},
		{name: "sbom not a repo", method: "POST", path: "/api/security/sbom/scan", body: `{"file":"` + sbom + `","project":"` + plain + `"}`, status: 400},
		// scan db
		{name: "db refresh no token", method: "POST", path: "/api/security/scanners/db/refresh", body: `{}`, noToken: true, status: 403},
		{name: "db import relative", method: "POST", path: "/api/security/scanners/db/import", body: `{"dir":"rel"}`, status: 400},
		{name: "db import no token", method: "POST", path: "/api/security/scanners/db/import", body: `{"dir":"` + plain + `"}`, noToken: true, status: 403},
		// code rules (security.scan.opengrep is opt-in: not selected here)
		{name: "code rules not selected", method: "GET", path: "/api/security/code/rules", status: 404, want: []string{`"code":"component_not_installed"`}},
		{name: "code rules import relative", method: "POST", path: "/api/security/code/rules/import", body: `{"dir":"rel"}`, status: 400},
		{name: "code rules import not selected", method: "POST", path: "/api/security/code/rules/import", body: `{"dir":"` + plain + `"}`, status: 404},
		{name: "code refresh not selected", method: "POST", path: "/api/security/code/refresh", body: `{}`, status: 404},
		{name: "code refresh no token", method: "POST", path: "/api/security/code/refresh", body: `{}`, noToken: true, status: 403},
		// trivy-db refresh
		{name: "trivy refresh no token", method: "POST", path: "/api/security/scanners/trivydb/refresh", body: `{}`, noToken: true, status: 403},
		// jobs
		{name: "job unknown", method: "GET", path: "/api/security/cli-jobs?id=nope", status: 404},
		{name: "jobs list", method: "GET", path: "/api/security/cli-jobs?kind=none", status: 200, want: []string{`"jobs":[]`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _, raw := f.do(t, tc.method, tc.path, tc.body, tc.noToken)
			if status != tc.status {
				t.Fatalf("%s %s = %d, want %d: %s", tc.method, tc.path, status, tc.status, raw)
			}
			for _, w := range tc.want {
				if !strings.Contains(raw, w) {
					t.Errorf("body %s lacks %q", raw, w)
				}
			}
		})
	}

	t.Run("write needs JSON", func(t *testing.T) {
		for _, p := range []string{"/api/security/deps/import", "/api/security/provenance/export", "/api/security/scanners/db/import", "/api/security/code/rules/import"} {
			req := httptest.NewRequest(http.MethodPost, p, strings.NewReader(`{"dir":"/x"}`))
			rr := httptest.NewRecorder()
			f.mux.ServeHTTP(rr, req)
			if rr.Code != http.StatusUnsupportedMediaType {
				t.Errorf("%s: status %d, want 415", p, rr.Code)
			}
		}
	})

	// The trivy-db refresh is a job; with the Trivy image driver not
	// selected it ends failed with the verb's refusal.
	t.Run("trivy refresh job", func(t *testing.T) {
		status, obj, raw := f.do(t, "POST", "/api/security/scanners/trivydb/refresh", `{}`, false)
		if status != http.StatusAccepted {
			t.Fatalf("status %d, want 202: %s", status, raw)
		}
		j := waitSecTwinJob(t, f, obj["id"].(string))
		if j.Status != "failed" || !strings.Contains(j.Error, "is not selected") {
			t.Fatalf("job %+v, want failed with the selection refusal", j)
		}
	})
}

// waitSecTwinJob polls a job until it ends.
func waitSecTwinJob(t *testing.T, f cliTwinFixture, id string) secTwinJob {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		_, _, raw := f.do(t, "GET", "/api/security/cli-jobs?id="+id, "", false)
		var j secTwinJob
		if err := json.Unmarshal([]byte(raw), &j); err != nil {
			t.Fatalf("poll: %v: %s", err, raw)
		}
		if j.Status != "running" {
			return j
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("job %s did not end", id)
	return secTwinJob{}
}

// TestCLITwinSecurityReportMatchesVerb: the route's rows are what `security
// report --json` prints, from the same securityFrameworkReport.
func TestCLITwinSecurityReportMatchesVerb(t *testing.T) {
	requireComponents(t, "security")
	f := newCLITwinFixture(t)
	out, err := runCLITwinVerb(t, f.cfgPath, "security", "report", "--json")
	if err != nil {
		t.Fatalf("verb: %v: %s", err, out)
	}
	var verb struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal([]byte(out), &verb); err != nil {
		t.Fatalf("verb output: %v: %s", err, out)
	}
	_, _, raw := f.do(t, "GET", "/api/security/report", "", false)
	var route struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal([]byte(raw), &route); err != nil {
		t.Fatal(err)
	}
	if len(verb.Rows) == 0 || !reflect.DeepEqual(verb.Rows, route.Rows) {
		t.Fatalf("route rows %v, verb rows %v", route.Rows, verb.Rows)
	}
}

// TestCLITwinSecurityJobs pins the job table: one run of a kind at a time,
// the output kept, a failure's error kept.
func TestCLITwinSecurityJobs(t *testing.T) {
	release := make(chan struct{})
	j, err := startSecTwinJob("test-kind", time.Minute, func(_ context.Context, w io.Writer) error {
		_, _ = w.Write([]byte("hello\n"))
		<-release
		return errors.New("boom")
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := startSecTwinJob("test-kind", time.Minute, func(context.Context, io.Writer) error { return nil }); !errors.Is(err, errSecTwinJobRunning) {
		t.Fatalf("second start: %v, want errSecTwinJobRunning", err)
	}
	close(release)
	deadline := time.Now().Add(10 * time.Second)
	for {
		secTwinJobs.Lock()
		s := secTwinJobs.m[j.ID]
		secTwinJobs.Unlock()
		got := s.snapshot()
		if got.Status != "running" {
			if got.Status != "failed" || got.Error != "boom" || got.Output != "hello\n" || got.EndedAt == nil {
				t.Fatalf("job %+v", got)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("job did not end")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
