package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// telemetryConsoleStore adds the Telemetry screen's reads to the console
// store fake and records the filters it was asked for.
type telemetryConsoleStore struct {
	*memConsoleStore
	got  []store.OpsFilter
	opts store.OpsInstallOpts
}

func (m *telemetryConsoleStore) StaffTelemetryOverview(_ context.Context, f store.OpsFilter, now time.Time) (store.OpsOverview, error) {
	m.got = append(m.got, f)
	return store.OpsOverview{Filter: f, GeneratedAt: now}, nil
}

func (m *telemetryConsoleStore) StaffTelemetryModels(_ context.Context, f store.OpsFilter, _ time.Time) (store.OpsModels, error) {
	m.got = append(m.got, f)
	return store.OpsModels{Filter: f}, nil
}

func (m *telemetryConsoleStore) StaffTelemetryErrors(_ context.Context, f store.OpsFilter, _ time.Time) (store.OpsErrors, error) {
	m.got = append(m.got, f)
	return store.OpsErrors{Filter: f}, nil
}

func (m *telemetryConsoleStore) StaffTelemetryInstall(_ context.Context, f store.OpsFilter, o store.OpsInstallOpts, _ time.Time) (store.OpsInstallPage, error) {
	m.got = append(m.got, f)
	m.opts = o
	if f.Install == "inst-000000000000" {
		return store.OpsInstallPage{}, store.ErrOpsNoInstall
	}
	return store.OpsInstallPage{Filter: f}, nil
}

func TestStaffTelemetryScreen(t *testing.T) {
	t.Parallel()
	h, cs, sess := consoleHarness(t, staffauth.RoleOps)
	get := func(path string) *httptest.ResponseRecorder {
		return h.do(staffReq{method: "GET", path: path, cookies: []*http.Cookie{sess}})
	}
	features := func() map[string]bool {
		var f struct {
			Features map[string]bool `json:"features"`
		}
		_ = json.Unmarshal(get("/staff/api/features").Body.Bytes(), &f)
		return f.Features
	}
	// A store without the reads: the screen is off and its routes say so.
	if features()["telemetry"] {
		t.Error("telemetry feature on without a telemetry store")
	}
	if rec := get("/staff/api/telemetry/overview"); rec.Code != http.StatusNotImplemented {
		t.Errorf("overview without reads = %d, want 501", rec.Code)
	}
	ts := &telemetryConsoleStore{memConsoleStore: cs}
	h.srv.staff.db = ts
	if !features()["telemetry"] {
		t.Error("telemetry feature off with a telemetry store")
	}
	for _, p := range []string{"overview", "models", "errors"} {
		if rec := get("/staff/api/telemetry/" + p + "?from=2026-09-01&to=2026-09-30"); rec.Code != http.StatusOK {
			t.Errorf("%s = %d %s", p, rec.Code, rec.Body)
		}
	}
	if f := ts.got[0]; f.From.Format("2006-01-02") != "2026-09-01" || f.To.Format("2006-01-02") != "2026-09-30" {
		t.Errorf("filter = %+v", f)
	}
	if rec := get("/staff/api/telemetry/overview?from=yesterday"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad date = %d, want 400", rec.Code)
	}
	if rec := get("/staff/api/telemetry/install"); rec.Code != http.StatusBadRequest {
		t.Errorf("install without an install = %d, want 400", rec.Code)
	}
	if rec := get("/staff/api/telemetry/install?install=inst-000000000000"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown install = %d, want 404", rec.Code)
	}
	if rec := get("/staff/api/telemetry/install?install=inst-0123456789ab&event_page=3&event=error"); rec.Code != http.StatusOK || ts.opts.EventPage != 3 || ts.opts.Event != "error" {
		t.Errorf("install = %d, opts %+v", rec.Code, ts.opts)
	}
	// The operator verbs serve the same reads.
	rec := httptest.NewRecorder()
	h.srv.StaffOperatorHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/staff/api/telemetry/models", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("operator models = %d", rec.Code)
	}
	// No session: refused.
	if rec := h.do(staffReq{method: "GET", path: "/staff/api/telemetry/overview"}); rec.Code != http.StatusUnauthorized {
		t.Errorf("no session = %d, want 401", rec.Code)
	}
}

// Support may not read the fleet's telemetry (decision 2026-12-11).
func TestStaffTelemetryRefusesSupport(t *testing.T) {
	t.Parallel()
	h, cs, sess := consoleHarness(t, staffauth.RoleSupport)
	h.srv.staff.db = &telemetryConsoleStore{memConsoleStore: cs}
	if rec := h.do(staffReq{method: "GET", path: "/staff/api/telemetry/overview", cookies: []*http.Cookie{sess}}); rec.Code != http.StatusForbidden {
		t.Errorf("support overview = %d, want 403", rec.Code)
	}
}

// With the lane off the screen is not mounted at all.
func TestStaffTelemetryOffWithTheLane(t *testing.T) {
	t.Parallel()
	srv := New(Options{ExternalBaseURL: staffTestOrigin, StaffBaseURL: staffTestOrigin, RateLimit: &RateLimitConfig{}})
	srv.staff.db = &telemetryConsoleStore{memConsoleStore: &memConsoleStore{memStaffStore: newMemStaffStore()}}
	for _, h := range []http.Handler{srv.StaffHandler(), srv.StaffOperatorHandler()} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", staffTestOrigin+"/staff/api/telemetry/overview", nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("lane off: %d, want 404", rec.Code)
		}
	}
	if srv.hasStaffTelemetryStore() && srv.staff.mounted["GET /staff/api/telemetry/overview"] {
		t.Error("lane off: telemetry route marked mounted")
	}
}
