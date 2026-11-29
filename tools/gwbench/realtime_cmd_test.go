package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/realtime"
	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
)

// TestRealtimeCommand: the realtime subcommand's row runs cell E1 over two
// paths to an in-process mock (the second standing in for a gateway): it
// writes realtime-<name>.json with each path's summary and the second's
// added figures over the first, reads the cancels back from the mock, and
// sends the target's key only on the wire. Bad verbs and flags are refused.
func TestRealtimeCommand(t *testing.T) {
	cfg := realtime.Defaults()
	cfg.FirstAudioDelay, cfg.DeltaInterval, cfg.AudioDeltas, cfg.DeltaBytes = 20*time.Millisecond, 3*time.Millisecond, 5, 32
	srv := httptest.NewServer(realtime.NewMock(cfg))
	defer srv.Close()
	ws := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/realtime?model=m"
	t.Setenv("GWBENCH_RT_TEST_KEY", "rt-key-not-secret")
	dir := t.TempDir()
	var out, errb bytes.Buffer
	args := []string{
		"realtime", "run", "-out", dir, "-name", "E1T", "-turns", "4", "-barge-in-every", "2", "-barge-in-after", "2",
		"-mock", srv.URL,
		"-target", "name=direct,url=" + ws,
		"-target", "name=again,url=" + ws + ",key-env=GWBENCH_RT_TEST_KEY,key-header=X-Api-Key",
	}
	if err := dispatch(args, &out, &errb); err != nil {
		t.Fatalf("realtime run: %v\n%s", err, errb.String())
	}
	b, err := os.ReadFile(filepath.Join(dir, "realtime-E1T.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "rt-key-not-secret") {
		t.Fatal("the target's key reached the results")
	}
	var doc report.NamedJSON
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(doc.Body)
	var res realtimeResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Paths) != 2 || len(res.Added) != 1 || res.Added[0].Target != "again" || res.Added[0].Baseline != "direct" {
		t.Fatalf("result %+v", res)
	}
	for _, p := range res.Paths {
		if p.Turns != 4 || p.Failed != 0 || p.TTFA.N != 4 || p.TTFA.P50 < 20 || p.BargeInMockSeen.N != 2 {
			t.Fatalf("path %+v", p)
		}
	}
	if !strings.Contains(out.String(), "again adds over direct") {
		t.Fatalf("verdict %q", out.String())
	}

	for _, bad := range [][]string{
		{"realtime"},
		{"realtime", "nope"},
		{"realtime", "run"},
		{"realtime", "run", "-turn", "push-to-talk", "-target", "name=x,url=" + ws},
	} {
		if err := dispatch(bad, &out, &errb); err == nil {
			t.Errorf("%v: want an error", bad)
		}
	}
}
