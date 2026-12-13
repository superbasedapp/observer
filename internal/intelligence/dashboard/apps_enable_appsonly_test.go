package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/planechoice"
)

// apps_enable_appsonly_test.go covers apps seam 2.10 and 2.12 on the
// dashboard routes: the apps_only control (the dashboard's parity with
// `observer apps on --app-only|--full`) and the served apps in the status.

func listeningApps() *fakeApps {
	return &fakeApps{
		status: planechoice.AppsStatus{InBuild: true, Component: planechoice.ComponentActive, HotEnable: true},
		report: planechoice.ClassifyEnable(planechoice.EnableFacts{
			InBuild: true, Component: planechoice.ComponentActive,
			Receiver: planechoice.Receiver{State: planechoice.ReceiverListening, HTTPAddr: "127.0.0.1:4318"},
		}),
	}
}

// TestAppsEnableAppsOnlyParity: POST /api/apps/enable {"apps_only":...}
// reaches the one apps_only writer with the value the CLI's --app-only /
// --full send, names the change pending the next start, audits it, and a
// refused change is a 409 carrying the reason; no apps_only leaves the
// writer alone.
func TestAppsEnableAppsOnlyParity(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      string
		refuse    error
		wantCode  int
		wantCalls []bool
		pending   bool
	}{
		{"app-only", `{"source":"cli","apps_only":true}`, nil, http.StatusOK, []bool{true}, true},
		{"full", `{"source":"dashboard","apps_only":false}`, nil, http.StatusOK, []bool{false}, true},
		{"unchanged", `{"source":"dashboard"}`, nil, http.StatusOK, nil, false},
		{"refused", `{"source":"dashboard","apps_only":true}`, errors.New("Acme requires coding-agent capture on this machine"), http.StatusConflict, []bool{true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFirstRunFixture(t, true)
			a := listeningApps()
			a.bind(f.server)
			var calls []bool
			f.server.SetAppsOnly(func(_ context.Context, on bool) error {
				calls = append(calls, on)
				return tc.refuse
			})
			rr := f.post(t, "/api/apps/enable", tc.body)
			if rr.Code != tc.wantCode {
				t.Fatalf("code %d, want %d: %s", rr.Code, tc.wantCode, rr.Body.String())
			}
			if !slices.Equal(calls, tc.wantCalls) {
				t.Fatalf("writer calls %v, want %v", calls, tc.wantCalls)
			}
			if tc.refuse != nil {
				if !strings.Contains(rr.Body.String(), "Acme requires") || a.enabled != 0 {
					t.Fatalf("refusal body %q, enables %d", rr.Body.String(), a.enabled)
				}
				return
			}
			var rep planechoice.EnableReport
			if err := json.Unmarshal(rr.Body.Bytes(), &rep); err != nil {
				t.Fatal(err)
			}
			if got := slices.Contains(rep.Pending, AppsPendingAppsOnly); got != tc.pending {
				t.Fatalf("pending %v, want apps-only mode listed = %v", rep.Pending, tc.pending)
			}
			if tc.wantCalls != nil {
				rows, err := f.store.RecentRemoteAudit(context.Background(), 10)
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, r := range rows {
					found = found || strings.HasPrefix(r.Detail, "apps_only ")
				}
				if !found {
					t.Fatalf("no apps_only audit row: %+v", rows)
				}
			}
		})
	}
	// A daemon with no writer answers 501 naming the dashboard to open
	// (never a command, v1.49.2).
	f := newFirstRunFixture(t, true)
	listeningApps().bind(f.server)
	if rr := f.post(t, "/api/apps/enable", `{"apps_only":true}`); rr.Code != http.StatusNotImplemented {
		t.Fatalf("no writer: %d %s", rr.Code, rr.Body.String())
	} else {
		checkUnavailableWords(t, "no writer", rr.Body.String())
	}
}

// TestAppsStatusServedApps: GET /api/apps/status carries the served apps
// (never null), the apps_only posture, the sign-in block and the sign-out
// copy record.
func TestAppsStatusServedApps(t *testing.T) {
	f := newFirstRunFixture(t, true)
	a := listeningApps()
	a.status.On = true
	a.status.AppsOnly = planechoice.AppsOnlyStatus{Set: true, Refused: "Acme requires coding-agent capture on this machine"}
	a.status.ServedApps = []planechoice.ServedApp{{Service: "checkout", Route: "in-sdk", RouteSource: "sdk_file", PolicyVersion: 11, OrgPublishedVersion: 12, Stale: true}}
	a.status.SignIn = planechoice.SignInStatus{SignedIn: true, Managed: true, OrgName: "Acme", DashboardURL: "https://org.example"}
	a.bind(f.server)
	rr := f.getPath(t, "/api/apps/status")
	var out map[string]json.RawMessage
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, rr.Body.String())
	}
	for _, key := range []string{"apps_only", "apps_only_effective", "apps_only_refused", "served_apps", "sign_in", "admission_copy"} {
		if _, ok := out[key]; !ok {
			t.Errorf("status lacks %q: %s", key, rr.Body.String())
		}
	}
	var apps []planechoice.ServedApp
	_ = json.Unmarshal(out["served_apps"], &apps)
	if len(apps) != 1 || apps[0].Service != "checkout" || !apps[0].Stale || apps[0].OrgPublishedVersion != 12 {
		t.Errorf("served_apps = %+v", apps)
	}
	if string(out["admission_copy"]) != "null" || !strings.Contains(string(out["sign_in"]), `"managed":true`) {
		t.Errorf("sign_in %s admission_copy %s", out["sign_in"], out["admission_copy"])
	}
	// No apps served: an empty list, never null.
	f2 := newFirstRunFixture(t, true)
	b := listeningApps()
	b.status.AdmissionCopy = &planechoice.AdmissionCopy{Org: "Acme", Version: 12, JudgedRemoved: []string{"Support only"}}
	b.bind(f2.server)
	body := f2.getPath(t, "/api/apps/status").Body.String()
	if !strings.Contains(body, `"served_apps":[]`) || !strings.Contains(body, `"judged_removed":["Support only"]`) {
		t.Errorf("status: %s", body)
	}
}

// getPath GETs path from the fixture's server.
func (f *firstRunFixture) getPath(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	f.server.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, rr.Code, rr.Body.String())
	}
	return rr
}

// TestAppsOnlyAuditedBeforeTheWrite is review L5: the apps_only request's
// audit row exists before the writer runs (audit before effect), and a
// refused write adds its outcome row after it.
func TestAppsOnlyAuditedBeforeTheWrite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		refuse  error
		wantOut []string // the audit details after the request, oldest first
	}{
		{"written", nil, []string{"apps_only source=dashboard apps_only=true requested"}},
		{"refused", errors.New("Acme requires coding-agent capture on this machine"), []string{
			"apps_only source=dashboard apps_only=true requested", "apps_only source=dashboard refused",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFirstRunFixture(t, true)
			listeningApps().bind(f.server)
			var atWrite []string
			f.server.SetAppsOnly(func(ctx context.Context, _ bool) error {
				rows, err := f.store.RecentRemoteAudit(ctx, 10)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range rows {
					atWrite = append(atWrite, r.Detail)
				}
				return tc.refuse
			})
			f.post(t, "/api/apps/enable", `{"source":"dashboard","apps_only":true}`)
			if !slices.Contains(atWrite, "apps_only source=dashboard apps_only=true requested") {
				t.Fatalf("no apps_only row when the writer ran: %v", atWrite)
			}
			rows, err := f.store.RecentRemoteAudit(context.Background(), 10)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range rows {
				if strings.HasPrefix(r.Detail, "apps_only ") {
					got = append(got, r.Detail)
				}
			}
			slices.Sort(got)
			want := slices.Clone(tc.wantOut)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("apps_only rows %v, want %v", got, want)
			}
		})
	}
}
