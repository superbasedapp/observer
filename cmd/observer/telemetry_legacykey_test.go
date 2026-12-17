//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// keyedCloudServer models the v1.49.2 telemetry server per device key: an
// exchange with no_create of a key it does not hold answers 404
// not_registered and creates nothing; any other exchange registers the key.
// holdUnknown makes it hold every key it has not deleted (a machine that sent
// with an earlier version). It records requests and exchanges in order.
type keyedCloudServer struct {
	holdUnknown bool
	noLink      bool // the config lists no "link" or "view" feature
	// ignoreNoCreate models a server older than 1.49.2: it registers every
	// key it exchanges, no_create or not.
	ignoreNoCreate bool

	mu        sync.Mutex
	held      map[string]bool // key -> held (false: deleted or never)
	tokens    map[string]string
	log       []string // "METHOD /path" and "exchange <key> nocreate=<bool>"
	exchanged []string // keys in exchange order
}

func (s *keyedCloudServer) start(t *testing.T) string {
	t.Helper()
	s.held, s.tokens = map[string]bool{}, map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.log = append(s.log, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		key := s.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/telemetry/config":
			features := []string{"link", "view"}
			if s.noLink {
				features = nil
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"contract_version": "1.3.0", "max_tier": "baseline", "features": features})
		case "GET /v1/auth/nonce":
			_ = json.NewEncoder(w).Encode(map[string]any{"nonce": "n-1"})
		case "POST /v1/telemetry/exchange":
			var b struct {
				Key      string `json:"device_public_key"`
				NoCreate bool   `json:"no_create"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			s.exchanged = append(s.exchanged, b.Key)
			held, known := s.held[b.Key]
			if !known {
				held = s.holdUnknown
			}
			if !held && b.NoCreate && !s.ignoreNoCreate {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"code":"not_registered"}`))
				return
			}
			s.held[b.Key] = true
			tok := "tt-" + b.Key[:8]
			s.tokens[tok] = b.Key
			_ = json.NewEncoder(w).Encode(map[string]any{
				"install_id": "inst-" + strings.ToLower(b.Key[:12]), "tier": "baseline",
				"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "telemetry_token": tok,
			})
		case "DELETE /v1/telemetry/me":
			s.held[key] = false
			_, _ = w.Write([]byte(`{"deleted":{"install":1}}`))
		case "POST /v1/telemetry/consent":
			_ = json.NewEncoder(w).Encode(map[string]any{"tier": "off"})
		case "POST /v1/telemetry/revoke":
			s.held[key] = false
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = w.Write([]byte(`{"install_id":"inst-x"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (s *keyedCloudServer) heldCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, h := range s.held {
		if h {
			n++
		}
	}
	return n
}

func (s *keyedCloudServer) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.log...)
}

func (s *keyedCloudServer) keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.exchanged...)
}

// keyedHome is registeredHome on a keyedCloudServer.
func keyedHome(t *testing.T, s *keyedCloudServer, tier string) config.Config {
	t.Helper()
	base := s.start(t)
	cfgPath := switchHome(t, "tier = \""+tier+"\"\nenabled = true\n")
	if _, err := config.EditFile(cfgPath, func(c *config.Config) error { return config.SetConfigKey(c, "telemetry.endpoint", base) }); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	recordTelemetryNoticeForTest(t, cfg)
	orig := telemetrySignedIn
	telemetrySignedIn = func(config.Config) (bool, error) { return false, nil }
	t.Cleanup(func() { telemetrySignedIn = orig })
	return cfg
}

func newKeyedSender(t *testing.T, cfg config.Config) telemetrySender {
	t.Helper()
	c := telemetry.NewCollector(telemetryStoreFor(telemetryLoopTestDB(t)), telemetry.CollectorConfig{Tier: contract.TierBaseline, ClientVersion: "test"})
	sender, err := newCloudSender(cfg, func() string { return contract.TierBaseline }, c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return sender
}

// writeLegacyRegistered leaves the records as v1.49.1 left them on a machine
// that sent: telemetry_cloud_registered, and no telemetry_key_v2.
func writeLegacyRegistered(t *testing.T, cfg config.Config) {
	t.Helper()
	dir := telemetryRecordDir(cfg)
	if err := os.WriteFile(filepath.Join(dir, telemetryCloudRegisteredFile), []byte("2026-12-01T00:00:00Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, telemetryKeyV2File))
}

// TestTelemetryDataAfterDeleteDoesNotRegister pins node e2e N1: after
// `observer telemetry delete --yes`, `observer telemetry data` (with
// telemetry still on) asks the server without creating, so the machine is
// not registered again; only the sender's next batch does that.
func TestTelemetryDataAfterDeleteDoesNotRegister(t *testing.T) {
	ctx := context.Background()
	s := &keyedCloudServer{}
	cfg := keyedHome(t, s, "baseline")
	if err := newKeyedSender(t, cfg).prepare(ctx); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if s.heldCount() != 1 || !telemetryCloudRegistered(cfg) {
		t.Fatalf("after the first send: held %d, registered %v", s.heldCount(), telemetryCloudRegistered(cfg))
	}
	if _, stillOn, err := telemetryOwnDelete(ctx); err != nil || !stillOn {
		t.Fatalf("delete: still on %v, %v", stillOn, err)
	}
	if s.heldCount() != 0 || telemetryCloudRegistered(cfg) {
		t.Fatalf("after the delete: held %d, registered %v", s.heldCount(), telemetryCloudRegistered(cfg))
	}
	for i := 0; i < 2; i++ {
		if _, err := telemetryOwnData(ctx, false); !errors.Is(err, errTelemetryNothingHeld) {
			t.Fatalf("data %d after the delete: %v, want errTelemetryNothingHeld", i, err)
		}
	}
	if s.heldCount() != 0 || telemetryCloudRegistered(cfg) {
		t.Fatalf("data registered the machine again: held %d, registered %v", s.heldCount(), telemetryCloudRegistered(cfg))
	}
	if st, err := telemetryLinkStatus(ctx, cfg); err != nil || st.Linked {
		t.Fatalf("link status after the delete: %+v, %v", st, err)
	}
	if s.heldCount() != 0 {
		t.Fatal("link status registered the machine again")
	}
}

// TestTelemetryLegacyRecordDeletedBeforeTheNewKey pins TEL-S3 on an upgraded
// machine: v1.49.1's record (under the device key itself) is deleted, with
// no_create, before the sender registers the derived telemetry key, and only
// once; the two keys differ.
func TestTelemetryLegacyRecordDeletedBeforeTheNewKey(t *testing.T) {
	ctx := context.Background()
	s := &keyedCloudServer{holdUnknown: true}
	cfg := keyedHome(t, s, "baseline")
	sender := newKeyedSender(t, cfg) // makes the device key, as v1.49.1 had
	writeLegacyRegistered(t, cfg)

	if err := sender.prepare(ctx); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	keys, reqs := s.keys(), s.requests()
	if len(keys) != 2 || keys[0] == keys[1] {
		t.Fatalf("exchanged keys %v; want the old key, then a different new one", keys)
	}
	del, second := -1, -1
	seen := 0
	for i, r := range reqs {
		switch r {
		case "DELETE /v1/telemetry/me":
			del = i
		case "POST /v1/telemetry/exchange":
			if seen++; seen == 2 {
				second = i
			}
		}
	}
	if del < 0 || second < 0 || del > second {
		t.Fatalf("the old record was not deleted before the new key registered: %v", reqs)
	}
	if telemetryLegacyRecordPending(cfg) || !telemetryCloudRegistered(cfg) {
		t.Fatalf("records: legacy pending %v, registered %v", telemetryLegacyRecordPending(cfg), telemetryCloudRegistered(cfg))
	}
	if _, err := os.Stat(filepath.Join(telemetryRecordDir(cfg), telemetryKeyV2File)); err != nil {
		t.Fatalf("telemetry_key_v2 not written: %v", err)
	}

	// A later cycle does not reach the old key again.
	n := len(s.keys())
	if err := sender.prepare(ctx); err != nil {
		t.Fatalf("second prepare: %v", err)
	}
	for _, k := range s.keys()[n:] {
		if k == keys[0] {
			t.Fatal("a later cycle reached the old key again")
		}
	}
}

// TestTelemetryLegacyRecordFollowsTheOwnActions pins TEL-S3 with telemetry
// off on an upgraded machine: `consent off` withdraws the old record (as
// v1.49.1 did) and keeps it pending; `data` shows it; `delete --yes` deletes
// it; nothing registers the new key.
func TestTelemetryLegacyRecordFollowsTheOwnActions(t *testing.T) {
	ctx := context.Background()
	s := &keyedCloudServer{holdUnknown: true}
	cfg := keyedHome(t, s, "baseline")
	_ = newKeyedSender(t, cfg) // the device key
	writeLegacyRegistered(t, cfg)

	if _, err := applyTelemetryConsentChange("off", telemetryViaConsent); err != nil {
		t.Fatalf("consent off: %v", err)
	}
	if !strings.Contains(strings.Join(s.requests(), ","), "POST /v1/telemetry/consent") {
		t.Fatalf("consent off did not withdraw the old record: %v", s.requests())
	}
	if !telemetryLegacyRecordPending(cfg) {
		t.Fatal("a withdraw removed the pending delete")
	}
	if _, err := telemetryOwnData(ctx, false); err != nil {
		t.Fatalf("data with an old record held: %v", err)
	}
	raw, _, err := telemetryOwnDelete(ctx)
	if err != nil || len(raw) == 0 {
		t.Fatalf("delete: %s, %v", raw, err)
	}
	if telemetryLegacyRecordPending(cfg) || telemetryCloudRegistered(cfg) {
		t.Fatalf("after the delete: legacy pending %v, registered %v", telemetryLegacyRecordPending(cfg), telemetryCloudRegistered(cfg))
	}
	keys := s.keys()
	for _, k := range keys {
		if k != keys[0] {
			t.Fatalf("an own action reached a second key: %v", keys)
		}
	}
	if _, _, err := telemetryOwnDelete(ctx); !errors.Is(err, errTelemetryNothingHeld) {
		t.Fatalf("second delete: %v", err)
	}
}

// TestTelemetryResetIDRevokesTheLegacyRecord: reset-id revokes the old
// record before it clears the key that reaches it.
func TestTelemetryResetIDRevokesTheLegacyRecord(t *testing.T) {
	s := &keyedCloudServer{holdUnknown: true}
	cfg := keyedHome(t, s, "baseline")
	_ = newKeyedSender(t, cfg)
	writeLegacyRegistered(t, cfg)
	if _, err := telemetryResetID(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(s.requests(), ","), "POST /v1/telemetry/revoke") {
		t.Fatalf("reset-id did not revoke the old record: %v", s.requests())
	}
	if telemetryLegacyRecordPending(cfg) {
		t.Fatal("legacy record still pending after reset-id")
	}
}

// TestTelemetryLinkViewNamesNoPageTheServerLacks pins node e2e F5: when the
// telemetry server does not offer linking, the link view says so and names
// no web page.
func TestTelemetryLinkViewNamesNoPageTheServerLacks(t *testing.T) {
	s := &keyedCloudServer{noLink: true}
	cfg := keyedHome(t, s, "baseline")
	v, err := telemetryLinkStatus(context.Background(), cfg)
	if !errors.Is(err, errTelemetryLinkUnavailable) || v.Supported {
		t.Fatalf("link status on a server without linking: %+v, %v", v, err)
	}
	if v.WebURL != "" || v.WebURLWithCode != "" {
		t.Fatalf("the view names a page the server does not offer: %q %q", v.WebURL, v.WebURLWithCode)
	}
}
