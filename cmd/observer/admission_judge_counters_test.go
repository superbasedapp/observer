package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAdmissionStatusReadsTheDaemonsJudgeCounters is request R-F of lane
// W1-DETECT-ENGINE: `observer obs admission status` prints the running
// daemon's judge counters from its admission status route, and says they are
// available from the running daemon only when no daemon serves this database
// or its answer carries none.
func TestAdmissionStatusReadsTheDaemonsJudgeCounters(t *testing.T) {
	saved := resolveDaemonHandoff
	t.Cleanup(func() { resolveDaemonHandoff = saved })

	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/obs/admission/status" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	for _, c := range []struct {
		name   string
		use    bool
		body   string
		wantOK bool
		want   string
	}{
		{
			"daemon with counters", true, `{"available":true,"judge_counters":{"parse_failures":2,"reasks":1,"verdict_errors":3,"schema_fallbacks":4}}`, true,
			"judge counters: parse failures=2 re-asks=1 verdict errors=3 schema fallbacks=4 (since the daemon started)",
		},
		{"daemon without counters", true, `{"available":false}`, false, "judge counters: available from the running daemon only"},
		{"no daemon", false, "", false, "judge counters: available from the running daemon only"},
	} {
		body = c.body
		use := c.use
		resolveDaemonHandoff = func(context.Context, string) daemonTarget {
			return daemonTarget{Base: srv.URL, Use: use, Listening: use}
		}
		jc, ok := daemonAdmissionJudgeCounters(context.Background(), "")
		if ok != c.wantOK {
			t.Fatalf("%s: ok = %v, want %v", c.name, ok, c.wantOK)
		}
		var out bytes.Buffer
		printAdmissionJudgeCounters(&out, jc, ok)
		if got := strings.TrimSpace(out.String()); got != c.want {
			t.Errorf("%s: printed %q, want %q", c.name, got, c.want)
		}
	}
}
