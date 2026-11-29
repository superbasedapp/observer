package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/realtime"
	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
)

// runRealtime: `gwbench realtime mock ...` (the WebSocket mock upstream) or
// `gwbench realtime run ...` (cell E1: TTFA, added jitter and barge-in
// release, per path; the first -target is the baseline the others are
// compared with). Against the mock only: no cell dials a real provider
// (plan decisions D-12, D-22, D-33 not taken).
func runRealtime(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("realtime: mock | run")
	}
	switch args[0] {
	case "mock":
		return realtimeMock(args[1:], stdout)
	case "run":
		return realtimeRun(args[1:], stdout, stderr)
	}
	return fmt.Errorf("realtime: unknown verb %q (mock, run)", args[0])
}

// realtimeMock serves the realtime mock until interrupted.
func realtimeMock(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("realtime mock", flag.ContinueOnError)
	cfg := realtime.Defaults()
	cfg.BindFlags(fs)
	listen := fs.String("listen", "127.0.0.1:18090", "address to serve on")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: realtime.NewMock(cfg), ReadHeaderTimeout: 10 * time.Second}
	b, _ := json.Marshal(cfg)
	fmt.Fprintf(stdout, "gwbench realtime mock on %s config=%s\n", ln.Addr(), b)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// realtimeResult is what `realtime run` writes, beside the report's
// NamedJSON body.
type realtimeResult struct {
	Paths []realtime.Summary `json:"paths"`
	Added []realtime.Added   `json:"added"`
}

// realtimeRun measures each -target in turn and writes realtime-<name>.json.
func realtimeRun(args []string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("realtime run", flag.ContinueOnError)
	var targets stringsFlag
	fs.Var(&targets, "target", "a realtime path (repeatable): name=x,url=ws://host/v1/realtime?model=m[,key-env=VAR,key-header=H,header=K:V,insecure=1]; the first is the baseline (the mock directly)")
	cfg := realtime.RunDefaults()
	turns := fs.Int("turns", cfg.Turns, "responses asked for per path")
	turn := fs.String("turn", string(cfg.Turn), "how a turn ends: create (response.create) or vad (audio appends; the mock needs -server-vad)")
	appends := fs.Int("appends", cfg.Appends, "audio appends per vad turn")
	appendEvery := fs.Duration("append-interval", cfg.AppendInterval, "gap between a vad turn's appends")
	bargeEvery := fs.Int("barge-in-every", cfg.BargeInEvery, "every Nth turn cancels its response (0: none)")
	bargeAfter := fs.Int("barge-in-after", cfg.BargeInAfter, "audio deltas a barge-in turn waits for before it cancels")
	timeout := fs.Duration("turn-timeout", cfg.TurnTimeout, "per-turn timeout")
	mockURL := fs.String("mock", "", "the mock's http base URL, to read back when it saw each cancel (empty: skip that measure)")
	name := fs.String("name", "E1", "result name")
	note := fs.String("note", "", "the configuration under test")
	outDir := fs.String("out", "gwbench-out", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("realtime run: give at least one -target (the first is the baseline)")
	}
	switch realtime.Turn(*turn) {
	case realtime.TurnCreate, realtime.TurnVAD:
	default:
		return fmt.Errorf("realtime run: bad -turn %q (create, vad)", *turn)
	}
	cfg.Turns, cfg.Turn, cfg.Appends, cfg.AppendInterval = *turns, realtime.Turn(*turn), *appends, *appendEvery
	cfg.BargeInEvery, cfg.BargeInAfter, cfg.TurnTimeout, cfg.MockURL = *bargeEvery, *bargeAfter, *timeout, *mockURL
	var paths []realtime.Target
	for _, s := range targets {
		t, err := parseTarget(s, os.Getenv)
		if err != nil {
			return err
		}
		paths = append(paths, realtimeTarget(t))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var out realtimeResult
	for _, p := range paths {
		res, err := realtime.Run(ctx, p, cfg)
		if err != nil {
			return err
		}
		out.Paths = append(out.Paths, realtime.Summarize(res))
	}
	for _, s := range out.Paths[1:] {
		out.Added = append(out.Added, realtime.Compare(s, out.Paths[0]))
	}
	var parts []string
	for _, s := range out.Paths {
		parts = append(parts, fmt.Sprintf("%s: TTFA p50 %.1f ms p95 %.1f ms, added jitter p95 %.2f ms p99 %.2f ms, barge-in last audio p95 %.1f ms, %d/%d turns failed",
			s.Target, s.TTFA.P50, s.TTFA.P95, s.AddedJitter.P95, s.AddedJitter.P99, s.BargeInLastAudio.P95, s.Failed, s.Turns))
	}
	for _, a := range out.Added {
		parts = append(parts, fmt.Sprintf("%s adds over %s: TTFA p50 %+.1f ms p95 %+.1f ms, jitter p95 %+.2f ms p99 %+.2f ms",
			a.Target, a.Baseline, a.TTFA.P50, a.TTFA.P95, a.Jitter.P95, a.Jitter.P99))
	}
	verdict := strings.Join(parts, "; ")
	if *note != "" {
		verdict = *note + ": " + verdict
	}
	fmt.Fprintln(stdout, verdict)
	var body map[string]any
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	return writeJSON(filepath.Join(*outDir, "realtime-"+*name+".json"), report.NamedJSON{Name: *name, Target: paths[len(paths)-1].Name, Verdict: verdict, Body: body})
}

// realtimeTarget maps a parsed -target onto a realtime path: the first key
// rides in its key header (Authorization: Bearer by default), the extra
// headers as given; the key never reaches the results.
func realtimeTarget(t targetSpec) realtime.Target {
	h := http.Header{}
	for k, v := range t.Headers {
		h.Set(k, v)
	}
	if len(t.Identities) > 0 && t.Identities[0].Key != "" {
		if t.KeyHeader == "" || strings.EqualFold(t.KeyHeader, "authorization") {
			h.Set("Authorization", "Bearer "+t.Identities[0].Key)
		} else {
			h.Set(t.KeyHeader, t.Identities[0].Key)
		}
	}
	return realtime.Target{Name: t.Name, URL: t.URL, Header: h, InsecureTLS: t.InsecureTLS}
}
