package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/intelligence/cost"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/pricingfeed"
	"github.com/marmutapp/superbased-observer/internal/pricingposture"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// GET /api/config/pricing reports a standalone node's synced feed rows as
// source "feed" (not "org"), with the feed version + per-model economics, while
// the engine composes them through the same org-rows input.
func TestConfigPricingReportsFeedSource(t *testing.T) {
	const model = "claude-opus-4-8"
	tdir := t.TempDir()
	database, err := openTestDB(context.Background(), db.Options{Path: filepath.Join(tdir, "d.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })

	// Persist a verified feed envelope (no enrolment => standalone => feed active).
	env := pricingfeed.Envelope{
		SchemaVersion: pricingfeed.SupportedSchemaVersion,
		FeedVersion:   12,
		KeyID:         pricingfeed.PricingFeedKeyIDV1,
		Digest:        "dig",
		Signature:     "sig",
		Rows: []pricingfeed.Row{{
			PricingPolicyRow: orgcontract.PricingPolicyRow{
				Model: model, InputPerMTok: orgcontract.Rate(7), OutputPerMTok: orgcontract.Rate(35), Source: "list",
			},
			Economics: &pricingfeed.Economics{
				CacheMode:        pricingfeed.CacheModeExplicit,
				ReasoningBilling: pricingfeed.ReasoningBillingOutputRate,
			},
		}},
	}
	if err := store.New(database).SavePricingFeed(context.Background(), env, "verified"); err != nil {
		t.Fatalf("SavePricingFeed: %v", err)
	}

	// Compose the feed rows into the engine NON-authoritatively (the standalone
	// ladder), exactly as the cost-engine loader does.
	feedRows := cost.OrgRows{
		Version: 12,
		Rows: []cost.OrgPrice{{
			Model:   model,
			Pricing: cost.Pricing{Input: 7, Output: 35},
			Set:     cost.OrgPriceSet{Input: true, Output: true},
		}},
	}
	engine := cost.NewEngine(config.IntelligenceConfig{}, cost.WithOrgRows(func() (cost.OrgRows, bool) { return feedRows, true }))

	server, err := New(Options{DB: database, CostEngine: engine})
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	server.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/config/pricing", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}

	var resp struct {
		Models map[string]struct {
			Source    string `json:"source"`
			Economics *struct {
				CacheMode        string `json:"cache_mode"`
				ReasoningBilling string `json:"reasoning_billing"`
			} `json:"economics"`
		} `json:"models"`
		FeedVersion int64 `json:"feed_version"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v - body %s", err, rr.Body.String())
	}
	if resp.FeedVersion != 12 {
		t.Errorf("feed_version = %d, want 12", resp.FeedVersion)
	}
	m, ok := resp.Models[model]
	if !ok {
		t.Fatalf("model %q missing from the effective table", model)
	}
	if m.Source != "feed" {
		t.Errorf("source = %q, want feed", m.Source)
	}
	if m.Economics == nil || m.Economics.CacheMode != pricingfeed.CacheModeExplicit {
		t.Errorf("economics = %+v, want the feed-carried cache mode", m.Economics)
	}
}

// TestConfigPricingIncludesPeakVariant pins the peak/off-peak Phase 1
// slice D display contract: GET /api/config/pricing's per-model row
// EMBEDS cost.Pricing directly (pricedModel{cost.Pricing; Source;
// Economics}), so a model carrying a Peak variant — today only
// deepseek-v4-pro — serializes its `peak` object with NO extra Go
// wiring. This is the "confirm, don't re-plumb" check: the endpoint
// needs no production change for the dashboard's Settings -> Pricing
// table to render the 2x peak rates + the peak schedule.
func TestConfigPricingIncludesPeakVariant(t *testing.T) {
	const model = "deepseek-v4-pro"
	tdir := t.TempDir()
	database, err := openTestDB(context.Background(), db.Options{Path: filepath.Join(tdir, "d.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })

	engine := cost.NewEngine(config.IntelligenceConfig{})
	server, err := New(Options{DB: database, CostEngine: engine})
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	server.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/config/pricing", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}

	var resp struct {
		Models map[string]struct {
			Input  float64 `json:"input"`
			Output float64 `json:"output"`
			Source string  `json:"source"`
			Peak   *struct {
				Input     float64 `json:"input"`
				Output    float64 `json:"output"`
				CacheRead float64 `json:"cache_read"`
				Schedule  struct {
					Windows []struct {
						Days     []int  `json:"days"`
						StartUTC string `json:"start_utc"`
						EndUTC   string `json:"end_utc"`
					} `json:"windows"`
				} `json:"schedule"`
			} `json:"peak"`
		} `json:"models"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v - body %s", err, rr.Body.String())
	}

	m, ok := resp.Models[model]
	if !ok {
		t.Fatalf("model %q missing from the effective table", model)
	}
	if m.Input != 0.66 || m.Output != 1.98 {
		t.Fatalf("off-peak base rates = %+v, want input=0.66 output=1.98", m)
	}
	if m.Peak == nil {
		t.Fatalf("peak object missing from %s's effective pricing row", model)
	}
	// Peak is EXACTLY 2x the off-peak base, per the deepseek-v4-pro seed row.
	if m.Peak.Input != 1.32 || m.Peak.Output != 3.96 || m.Peak.CacheRead != 0.044 {
		t.Errorf("peak rates = %+v, want input=1.32 output=3.96 cache_read=0.044", m.Peak)
	}
	if len(m.Peak.Schedule.Windows) != 2 {
		t.Fatalf("peak schedule windows = %d, want 2", len(m.Peak.Schedule.Windows))
	}
	for _, w := range m.Peak.Schedule.Windows {
		if len(w.Days) != 5 {
			t.Errorf("window %+v: want 5 weekdays (Mon-Fri)", w)
		}
		if w.StartUTC == "" || w.EndUTC == "" {
			t.Errorf("window %+v: missing start/end", w)
		}
	}
}

// TestFeedPostureFollowsFeedApplies pins lane L-495 on the dashboard: the
// public feed is the active source on a standalone node AND on an individual
// node that declined its organization's prices (the config's from_org default
// is off), never on a managed node or one that takes its organization's
// prices.
func TestFeedPostureFollowsFeedApplies(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		enr     *store.Enrolment
		fromOrg bool
		want    bool
	}{
		{"standalone", nil, false, true},
		{"individual, from_org off", &store.Enrolment{OrgID: "o", OrgServerURL: "https://o.example"}, false, true},
		{"individual, from_org on", &store.Enrolment{OrgID: "o", OrgServerURL: "https://o.example"}, true, false},
		{"managed, from_org off", &store.Enrolment{OrgID: "o", OrgServerURL: "https://o.example", Tenancy: orgcontract.TenancyManaged}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tdir := t.TempDir()
			database, err := openTestDB(ctx, db.Options{Path: filepath.Join(tdir, "d.db")})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { database.Close() })
			st := store.New(database)
			env := pricingfeed.Envelope{SchemaVersion: pricingfeed.SupportedSchemaVersion, FeedVersion: 15, KeyID: pricingfeed.PricingFeedKeyIDV1, Digest: "d", Signature: "s"}
			if err := st.SavePricingFeed(ctx, env, "verified"); err != nil {
				t.Fatal(err)
			}
			if tc.enr != nil {
				if err := st.WriteEnrolment(ctx, *tc.enr); err != nil {
					t.Fatal(err)
				}
			}
			cfgPath := filepath.Join(tdir, "config.toml")
			cfg := config.Default()
			cfg.Guard.Budget.FromOrg = tc.fromOrg
			if err := config.WriteToml(cfgPath, cfg); err != nil {
				t.Fatal(err)
			}
			server, err := New(Options{DB: database, ConfigPath: cfgPath})
			if err != nil {
				t.Fatal(err)
			}
			if got := server.feedPosture(ctx).Active; got != tc.want {
				t.Errorf("feed active = %v, want %v", got, tc.want)
			}
		})
	}
}

// fakePricing is a dashapi.PricingService double that counts checks.
type fakePricing struct {
	posture pricingposture.Posture
	checks  int
}

func (f *fakePricing) Posture(context.Context) pricingposture.Posture { return f.posture }
func (f *fakePricing) CheckNow(context.Context) (string, error) {
	f.checks++
	return "pricing feed unchanged", nil
}

// TestConfigPricingCarriesThePostureAndCheckNow pins lane L-495 part 5 on the
// dashboard: GET /api/config/pricing carries where prices come from, and Check
// now checks only where a check is possible (409 and no check elsewhere).
func TestConfigPricingCarriesThePostureAndCheckNow(t *testing.T) {
	database, err := openTestDB(context.Background(), db.Options{Path: filepath.Join(t.TempDir(), "d.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	fp := &fakePricing{posture: pricingposture.Posture{Kind: pricingposture.KindPriceList, Line: "Public price list v15", CanCheckNow: true}}
	server, err := New(Options{DB: database, CostEngine: cost.NewEngine(config.IntelligenceConfig{}), Pricing: fp})
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	server.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/config/pricing", nil))
	var got struct {
		Posture pricingposture.Posture `json:"posture"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || got.Posture.Line != "Public price list v15" {
		t.Fatalf("posture missing: %v %s", err, rr.Body.String())
	}

	check := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/config/pricing/check", strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		server.Handler().ServeHTTP(rr, req)
		return rr
	}
	if rr := check(); rr.Code != http.StatusOK || fp.checks != 1 {
		t.Fatalf("Check now = %d (%d checks): %s", rr.Code, fp.checks, rr.Body.String())
	}
	fp.posture = pricingposture.Posture{Kind: pricingposture.KindOrganization, Line: "Your organization's list v4"}
	if rr := check(); rr.Code != http.StatusConflict || fp.checks != 1 {
		t.Fatalf("Check now where no check is possible = %d (%d checks): %s", rr.Code, fp.checks, rr.Body.String())
	}
}

// TestConfigPricingListsThePricesInUse: GET /api/config/pricing carries the
// prices in use, one row per model with where it came from, including a model
// used here that no row names (an estimate from a similar model, or no price).
func TestConfigPricingListsThePricesInUse(t *testing.T) {
	database, err := openTestDB(context.Background(), db.Options{Path: filepath.Join(t.TempDir(), "d.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	now := time.Now().UTC()
	if _, err := database.Exec(`INSERT INTO projects (root_path, name, created_at) VALUES ('/inuse', 'inuse', ?)`,
		now.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO sessions (id, project_id, tool, started_at)
		 VALUES ('inuse', (SELECT id FROM projects WHERE root_path = '/inuse'), 'claude-code', ?)`,
		now.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	for i, model := range []string{"claude-opus-4-8-preview-x", "zz-inuse-never-priced"} {
		if _, err := database.Exec(
			`INSERT INTO token_usage (session_id, timestamp, tool, model, input_tokens, output_tokens,
			    cache_read_tokens, cache_creation_tokens, source, source_file, source_event_id)
			 VALUES ('inuse', ?, 'claude-code', ?, 10, 1, 0, 0, 'jsonl', 'f1', ?)`,
			now.Add(-time.Hour).Format(time.RFC3339Nano), model, fmt.Sprintf("evt-%d", i),
		); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.IntelligenceConfig{Pricing: config.PricingConfig{Models: map[string]config.ModelPricing{
		"claude-opus-4-8": {Input: 1, Output: 2},
	}}}
	server, err := New(Options{DB: database, CostEngine: cost.NewEngine(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	server.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/config/pricing", nil))
	var got struct {
		InUse []cost.PriceInUse `json:"in_use"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v %s", err, rr.Body.String())
	}
	byModel := map[string]cost.PriceInUse{}
	for _, r := range got.InUse {
		byModel[r.Model] = r
	}
	if r := byModel["claude-opus-4-8"]; r.Origin != cost.OriginYours || r.Replaces == nil || r.Replaces.Origin != cost.OriginBuiltIn {
		t.Errorf("claude-opus-4-8 = %+v, want yours replacing a built-in price", r)
	}
	if r := byModel["zz-inuse-never-priced"]; r.Origin != cost.OriginNone {
		t.Errorf("a used model no row names = %+v, want no price", r)
	}
	if r, ok := byModel["claude-opus-4-8-preview-x"]; !ok || r.Origin == cost.OriginNone {
		t.Errorf("a used model priced through the ladder = %+v (listed %v)", r, ok)
	}
}
