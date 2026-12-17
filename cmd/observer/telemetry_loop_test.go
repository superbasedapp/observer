//go:build !sbo_omit_telemetry

package main

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// telemetryLoopTestDB applies the full migration lineage to a temp-file
// SQLite DB (temp FILE, not :memory: — the modernc pool lands :memory:
// connections on independent databases).
func telemetryLoopTestDB(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "loop.db")
	database, err := db.Open(context.Background(), db.Options{Path: path})
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

// recordTelemetryNoticeForTest records the notice as shown beside cfg's
// store, as a person seeing it does: without it nothing is collected or sent
// (TEL-S1, telemetry_notice_gate_test.go).
func recordTelemetryNoticeForTest(t *testing.T, cfg config.Config) {
	t.Helper()
	if err := recordTelemetryNoticeShown(cfg, telemetryViaTerminal, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// recordTelemetryNoticeForConfigFile records the notice beside the store
// the config file names.
func recordTelemetryNoticeForConfigFile(t *testing.T, cfgPath string) {
	t.Helper()
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	recordTelemetryNoticeForTest(t, cfg)
}

// telemetryLoopConfigFile writes the on-disk config the running loop
// re-reads each cycle, carrying the given consent tier.
func telemetryLoopConfigFile(t *testing.T, tier string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[telemetry]\ntier = \""+tier+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestRunTelemetryLoopHonoursConsentLoweredWhileRunning pins the stale-tier
// bug: a running daemon holds the tier it started with, so after
// `observer telemetry consent off` it kept deriving and staging. The loop
// must re-read the tier before it stages anything, drop what was staged but
// not sent, and send nothing.
//
// The loop only runs with a sender: with no stored install token it is the
// cloud lane, which a build without cloud intelligence leaves out (the loop
// then logs "no sender; rail idle" and returns at once, before any cycle).
// So each lane the build has runs here: the self-hosted reporter lane (a
// stored install token) in every build, the cloud lane where it is compiled.
func TestRunTelemetryLoopHonoursConsentLoweredWhileRunning(t *testing.T) {
	for _, lane := range []struct {
		name       string
		needsCloud bool
		token      bool
	}{
		{name: "cloud lane", needsCloud: true},
		{name: "reporter lane", token: true},
	} {
		t.Run(lane.name, func(t *testing.T) {
			if lane.needsCloud && compiledOut("cloud.intelligence") {
				t.Skip("this build has no cloud telemetry lane (cloud.intelligence omitted); the reporter lane runs the check")
			}
			t.Parallel()
			database := telemetryLoopTestDB(t)
			c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{
				Tier: contract.TierUsage, ClientVersion: "test",
			})
			ctx := context.Background()
			if _, err := c.Derive(ctx); err != nil {
				t.Fatal(err)
			}
			if n, _ := c.StagedCount(ctx); n == 0 {
				t.Fatal("setup: nothing staged at tier usage")
			}

			var sends atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sends.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"accepted":1,"last_seq":1,"duplicate":false}`))
			}))
			t.Cleanup(srv.Close)

			cfg := config.Config{}
			// The watermark lives beside the database; without a path it would land
			// in the package directory (it was once committed from there).
			cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
			cfg.Telemetry.Tier = contract.TierUsage
			cfg.Telemetry.Enabled = true
			cfg.Telemetry.Endpoint = srv.URL
			cfg.Telemetry.BatchIntervalSeconds = 1
			if lane.token {
				cfg.Telemetry.InstallTokenFile = writeTestInstallToken(t)
			}

			// The daemon started at usage; the operator has since set consent off.
			cfgPath := telemetryLoopConfigFile(t, contract.TierOff)
			loopCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
			defer cancel()
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = runTelemetryLoop(loopCtx, c, cfg, cfgPath, logger)
			}()
			<-done

			if got := sends.Load(); got != 0 {
				t.Errorf("sent %d batches after consent off, want 0", got)
			}
			if n, _ := c.StagedCount(ctx); n != 0 {
				t.Errorf("staged rows = %d after consent off, want 0 (dropped and nothing new staged)", n)
			}
			if got := c.Tier(); got != contract.TierOff {
				t.Errorf("collector tier = %q, want off", got)
			}
		})
	}
}

// TestApplyTelemetryConsentDropsStagedRows pins the CLI half: lowering
// consent drops staged-but-unsent rows the new tier may not emit.
func TestApplyTelemetryConsentDropsStagedRows(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dbPath := filepath.Join(home, "obs.db")
	cfgPath := filepath.Join(home, ".observer", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	body := "[observer]\ndb_path = \"" + dbPath + "\"\n\n[telemetry]\ntier = \"usage\"\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	database, err := db.Open(context.Background(), db.Options{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{Tier: contract.TierUsage, ClientVersion: "test"})
	if _, err := c.Derive(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n, _ := c.StagedCount(context.Background()); n == 0 {
		t.Fatal("setup: nothing staged")
	}
	_ = database.Close()

	if err := applyTelemetryConsent(contract.TierOff); err != nil {
		t.Fatal(err)
	}
	database, err = db.Open(context.Background(), db.Options{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var rows int
	if err := database.QueryRow(`SELECT COUNT(*) FROM telemetry_staged`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Errorf("staged rows = %d after consent off, want 0", rows)
	}
}

// TestRunTelemetryLoopSendsOnceAndAcks pins the W2.1 watermark wiring: the
// loop derives + stages (day_active is allowed at tier usage), sends each
// staged event at most once, acks the server's last_seq into the durable
// watermark, and subsequent cycles build an empty envelope (the derive
// dedup key prevents re-staging and the watermark prevents re-sending).
func TestRunTelemetryLoopSendsOnceAndAcks(t *testing.T) {
	database := telemetryLoopTestDB(t)
	c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{
		Tier: contract.TierUsage, ClientVersion: "test",
	})
	ctx := context.Background()

	var sends atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ingest" {
			http.NotFound(w, r)
			return
		}
		sends.Add(1)
		w.Header().Set("Content-Type", "application/json")
		// Accept one event per batch; last_seq 1 covers the single staged
		// row, so every later cycle must build an empty envelope.
		_, _ = w.Write([]byte(`{"accepted":1,"last_seq":1,"duplicate":false}`))
	}))
	t.Cleanup(srv.Close)

	cfg := config.Config{}
	// The watermark lives beside the database; without a path it would land
	// in the package directory (it was once committed from there).
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	cfg.Telemetry.Tier = contract.TierUsage
	cfg.Telemetry.Enabled = true
	cfg.Telemetry.Endpoint = srv.URL
	// A stored install token selects the self-hosted reporter path (the
	// fake /v1/ingest above); without one the loop uses the cloud lane.
	cfg.Telemetry.InstallTokenFile = writeTestInstallToken(t)
	cfg.Telemetry.BatchIntervalSeconds = 1 // jittered to ~0.9-1.1s per tick
	recordTelemetryNoticeForTest(t, cfg)

	loopCtx, cancel := context.WithTimeout(ctx, 11*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runTelemetryLoop(loopCtx, c, cfg, telemetryLoopConfigFile(t, contract.TierUsage), logger)
	}()

	// Wait for the first send (up to ~10s of ticks).
	deadline := time.Now().Add(10 * time.Second)
	for sends.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if sends.Load() == 0 {
		t.Fatal("loop never sent a batch")
	}
	// A couple more ticks must NOT produce another send: acked rows are
	// excluded by the watermark, not re-selected.
	time.Sleep(2500 * time.Millisecond)
	if got := sends.Load(); got != 1 {
		t.Fatalf("ingest hit %d times after ack, want exactly 1 (acked rows re-sent?)", got)
	}

	var acked int64
	if err := database.QueryRow(`SELECT last_ack_seq FROM telemetry_state WHERE id = 1`).Scan(&acked); err != nil {
		t.Fatal(err)
	}
	if acked != 1 {
		t.Errorf("last_ack_seq = %d, want 1", acked)
	}
	cancel()
	<-done
}

// TestRunTelemetryLoopDropsPermanentlyRejectedBatch pins the poison-batch
// path: a 400 bad_schema answer must drop the batch through the watermark
// (dropped_count, rows deleted, watermark untouched) instead of retrying
// the same batch forever. Freshly derived events MAY re-send next cycle —
// the invariant is that rejected rows never accumulate and the loop keeps
// making progress.
func TestRunTelemetryLoopDropsPermanentlyRejectedBatch(t *testing.T) {
	database := telemetryLoopTestDB(t)
	c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{
		Tier: contract.TierUsage, ClientVersion: "test",
	})
	ctx := context.Background()

	var sends atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ingest" {
			http.NotFound(w, r)
			return
		}
		sends.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad_schema","detail":"synthetic"}`))
	}))
	t.Cleanup(srv.Close)

	cfg := config.Config{}
	// The watermark lives beside the database; without a path it would land
	// in the package directory (it was once committed from there).
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	cfg.Telemetry.Tier = contract.TierUsage
	cfg.Telemetry.Enabled = true
	cfg.Telemetry.Endpoint = srv.URL
	// A stored install token selects the self-hosted reporter path (the
	// fake /v1/ingest above); without one the loop uses the cloud lane.
	cfg.Telemetry.InstallTokenFile = writeTestInstallToken(t)
	cfg.Telemetry.BatchIntervalSeconds = 1
	recordTelemetryNoticeForTest(t, cfg)
	origBackoff := telemetryInitialBackoff
	telemetryInitialBackoff = 100 * time.Millisecond
	t.Cleanup(func() { telemetryInitialBackoff = origBackoff })

	loopCtx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runTelemetryLoop(loopCtx, c, cfg, telemetryLoopConfigFile(t, contract.TierUsage), logger)
	}()

	deadline := time.Now().Add(8 * time.Second)
	for sends.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if sends.Load() < 2 {
		t.Fatalf("loop sent %d batches, want >= 2 (a rejected batch must not stall the queue)", sends.Load())
	}
	time.Sleep(300 * time.Millisecond) // let the drop land

	var rows int
	if err := database.QueryRow(`SELECT COUNT(*) FROM telemetry_staged`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	// Rejected batches are dropped each cycle, but the loop legitimately
	// re-derives fresh events between sends (day_active + a batch_meta for
	// each new drop count), so a small mid-cycle set is correct — what
	// must NOT happen is unbounded accumulation of the rejected rows.
	if rows > 6 {
		t.Errorf("staged rows = %d, want <= 6 (rejected rows must be dropped, not accumulated)", rows)
	}
	var dropped int64
	if err := database.QueryRow(`SELECT dropped_count FROM telemetry_state WHERE id = 1`).Scan(&dropped); err != nil {
		t.Fatal(err)
	}
	if dropped < 1 {
		t.Errorf("dropped_count = %d, want >= 1 (drops are reported honestly)", dropped)
	}
	var acked int64
	if err := database.QueryRow(`SELECT last_ack_seq FROM telemetry_state WHERE id = 1`).Scan(&acked); err != nil {
		t.Fatal(err)
	}
	if acked != 0 {
		t.Errorf("last_ack_seq = %d, want 0 (a 400 never acks)", acked)
	}
	cancel()
	<-done
}

// TestClampTierToCeiling pins the consent-ceiling semantics (live-smoke
// regression, 2026-09-26): max_tier from GET /v1/consent/config is a
// CEILING (the highest admitted tier), so the loop must downgrade only
// when the LOCAL tier exceeds it — a usage client under a deep ceiling
// sends; a deep client under a usage ceiling is clamped to usage; an
// invalid ceiling fails closed; the ceiling never UPGRADES a local tier.
func TestClampTierToCeiling(t *testing.T) {
	cases := []struct {
		local, ceiling, want string
	}{
		{"usage", "deep", "usage"},                 // ceiling above local: unchanged
		{"deep", "usage", "baseline"},              // local above ceiling: clamped
		{"deep", "error", "error"},                 // clamped two steps
		{"usage", "usage", "usage"},                // equal: unchanged
		{"error", "usage", "error"},                // ceiling never upgrades
		{"deep", "off", "off"},                     // server forbids everything
		{"deep", "", "off"},                        // empty ceiling fails closed
		{"deep", "garbage", "off"},                 // invalid ceiling fails closed
		{"off", "deep", "off"},                     // off stays off
		{"enrichment", "deep", "baseline"},         // TEL-4: the ceiling is never adopted
		{"deep", "enrichment", "baseline"},         // nor across the other branch
		{"enrichment", "enrichment", "enrichment"}, // equal branch: unchanged
		{"baseline", "deep", "baseline"},           // the server's usual answer
	}
	for _, tc := range cases {
		if got := clampTierToCeiling(tc.local, tc.ceiling); got != tc.want {
			t.Errorf("clampTierToCeiling(%q, %q) = %q, want %q", tc.local, tc.ceiling, got, tc.want)
		}
	}
}

// TestTelemetryLoadTokenTrims pins the token-file trim (live-smoke
// regression, 2026-09-26): the token file is written with a trailing
// newline, and a newline inside the Authorization header makes net/http
// refuse every request ("invalid header field value").
func TestTelemetryLoadTokenTrims(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{}
	cfg.Observer.DBPath = filepath.Join(dir, "obs.db")
	tokPath := telemetryTokenPath(cfg)
	if err := os.WriteFile(tokPath, []byte("tok_abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := telemetryLoadToken(cfg); got != "tok_abc" {
		t.Errorf("telemetryLoadToken = %q, want %q (no trailing newline)", got, "tok_abc")
	}
}

// writeTestInstallToken stores a reporter install token in a temp file and
// returns its absolute path (InstallTokenFile).
func writeTestInstallToken(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "telemetry_install_token")
	if err := os.WriteFile(p, []byte("tok_test\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	return p
}
