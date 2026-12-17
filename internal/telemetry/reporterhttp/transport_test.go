//go:build !sbo_omit_telemetry

package reporterhttp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// openDB applies the full migration lineage to a temp-file SQLite DB.
func openDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := db.Open(context.Background(), db.Options{Path: filepath.Join(t.TempDir(), "telemetry.db")})
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

func TestTransportSendAndAck(t *testing.T) {
	database := openDB(t)
	c := telemetry.NewCollector(store.NewTelemetryStore(database), telemetry.CollectorConfig{
		Tier: contract.TierUsage, ClientVersion: "test-1.0.0", MaxBatchBytes: 262144,
	})
	c.SetNow(func() time.Time { return time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC) })
	c.SetUUIDFunc(func() string { return "0b5c3d1e-1111-4222-8333-444455556666" })
	ctx := context.Background()
	iid, err := c.InstallID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx,
		`INSERT INTO telemetry_staged (install_id, seq, event, payload, bytes, created_at)
		 VALUES (?, 1, 'day_active', '{}', 2, '2026-09-25T12:00:00Z')`, iid); err != nil {
		t.Fatal(err)
	}
	var gotAuth, gotEncoding string
	var accepted int64 = 7
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ingest" {
			http.NotFound(w, r)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotEncoding = r.Header.Get("Content-Encoding")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": 1, "last_seq": accepted, "duplicate": false})
	}))
	t.Cleanup(srv.Close)

	tr := &Transport{Endpoint: srv.URL, Token: "tok-1", Client: srv.Client()}
	env, maxSeq, err := c.BuildEnvelope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := tr.Send(ctx, env)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if gotAuth != "Bearer tok-1" || gotEncoding != "gzip" {
		t.Errorf("headers wrong: auth %q encoding %q", gotAuth, gotEncoding)
	}
	if acc.LastSeq != accepted || acc.Accepted != 1 {
		t.Errorf("ack wrong: %+v", acc)
	}
	if err := c.Ack(ctx, acc.LastSeq); err != nil {
		t.Fatal(err)
	}
	var acked int64
	if err := database.QueryRow(`SELECT last_ack_seq FROM telemetry_state WHERE id = 1`).Scan(&acked); err != nil {
		t.Fatal(err)
	}
	if acked != accepted {
		t.Errorf("watermark = %d, want %d (maxSeq %d)", acked, accepted, maxSeq)
	}
}

func TestTransportMapsHTTPErrors(t *testing.T) {
	cases := []struct {
		status  int
		wantErr error
	}{
		{http.StatusTooManyRequests, contract.ErrRateLimited},
		{http.StatusUnauthorized, contract.ErrInstallRevoked},
		{http.StatusForbidden, contract.ErrConsentMissing},
		{http.StatusBadRequest, contract.ErrBadSchema},
		{http.StatusInternalServerError, nil}, // 5xx: not a closed-vocab error
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
		}))
		tr := &Transport{Endpoint: srv.URL, Client: srv.Client()}
		env := &contract.Envelope{Events: []contract.Event{{Fields: map[string]any{}}}}
		_, err := tr.Send(context.Background(), env)
		srv.Close()
		if tc.wantErr == nil {
			if err == nil {
				t.Errorf("http %d: want error, got nil", tc.status)
			}
			continue
		}
		if err == nil || !isContractErr(err, tc.wantErr) {
			t.Errorf("http %d: want %v, got %v", tc.status, tc.wantErr, err)
		}
	}
}

func isContractErr(err, want error) bool {
	for err != nil {
		if errors.Is(err, want) {
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// TestTransportStopAnswers: 403 and 410 are the server's stop answers
// (telemetry.ErrServerStop), so the loop holds instead of retrying.
func TestTransportStopAnswers(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusGone} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		}))
		tr := &Transport{Endpoint: srv.URL, Client: srv.Client()}
		_, err := tr.Send(context.Background(), &contract.Envelope{Events: []contract.Event{{Fields: map[string]any{}}}})
		srv.Close()
		if !errors.Is(err, telemetry.ErrServerStop) || !telemetry.StopStatus(status) {
			t.Errorf("http %d: err %v, StopStatus %v; want a stop answer", status, err, telemetry.StopStatus(status))
		}
	}
}
