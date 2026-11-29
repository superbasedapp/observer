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
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/chaos"
	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
)

// runChaos: `gwbench chaos proxy ...` or `gwbench chaos run ...`.
func runChaos(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("chaos: proxy | run")
	}
	switch args[0] {
	case "proxy":
		return chaosProxy(args[1:], stdout)
	case "run":
		return chaosRun(args[1:], stdout, stderr)
	}
	return fmt.Errorf("chaos: unknown verb %q (proxy, run)", args[0])
}

// chaosProxy runs the TCP fault proxy with an HTTP control port:
// PUT /mode?m=latency&d=1ms, GET /mode.
func chaosProxy(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("chaos proxy", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:55532", "where clients connect (point the gateway's database or cache here)")
	upstream := fs.String("upstream", "127.0.0.1:55432", "the real database or cache")
	control := fs.String("control", "127.0.0.1:18089", "HTTP control address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := chaos.NewProxy(*upstream)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	mux := http.NewServeMux()
	mux.HandleFunc("/mode", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			m, err := chaos.ParseMode(r.URL.Query().Get("m"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			d, _ := time.ParseDuration(r.URL.Query().Get("d"))
			p.Set(m, d)
		}
		m, d := p.State()
		_ = json.NewEncoder(w).Encode(map[string]string{"mode": string(m), "delay": d.String()})
	})
	csrv := &http.Server{Addr: *control, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = csrv.ListenAndServe() }()
	go func() { <-ctx.Done(); _ = csrv.Close() }()
	fmt.Fprintf(stdout, "fault proxy %s -> %s, control http://%s/mode\n", ln.Addr(), *upstream, *control)
	return p.Serve(ctx, ln)
}

// chaosRun runs open-loop load against one target, runs -fault-cmd at
// -fault-at and -recover-cmd at -recover-at, and classifies every request
// by when it was scheduled.
func chaosRun(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("chaos run", flag.ContinueOnError)
	target := fs.String("target", "", "the system under test (see load -target)")
	name := fs.String("name", "F4", "result name")
	rate := fs.Float64("rate", 50, "offered rps")
	prompt := fs.String("prompt", "200", "fixture prompt size")
	warmup := fs.Duration("warmup", 10*time.Second, "warm-up, discarded")
	duration := fs.Duration("duration", 60*time.Second, "measured run")
	faultAt := fs.Duration("fault-at", 15*time.Second, "when to run -fault-cmd, from the start of the measured run")
	recoverAt := fs.Duration("recover-at", 35*time.Second, "when to run -recover-cmd")
	faultCmd := fs.String("fault-cmd", "", "shell command that injects the fault (docker stop, a proxy mode change, ...)")
	recoverCmd := fs.String("recover-cmd", "", "shell command that removes it")
	timeout := fs.Duration("timeout", 30*time.Second, "per-request timeout")
	note := fs.String("note", "", "what the fault is and the gateway's store-error setting")
	outDir := fs.String("out", "gwbench-out", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	t, err := parseTarget(*target, os.Getenv)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var recs []load.Record
	cell := load.Cell{
		Name: *name, Prompt: *prompt, MaxTokens: 256, Arrival: load.Constant, Rate: *rate,
		Warmup: *warmup, Duration: *duration, Timeout: *timeout, KeepAlive: true, Seed: 1,
	}
	ctx := context.Background()
	runAt := func(at time.Duration, cmd string, what string) {
		if cmd == "" {
			return
		}
		time.Sleep(*warmup + at)
		out, err := exec.Command("bash", "-c", cmd).CombinedOutput()
		fmt.Fprintf(stderr, "chaos: %s at %v: %s %v\n", what, at, string(out), err)
	}
	// The fault clock starts with the load run (plus the driver's 20 ms lead).
	go runAt(*faultAt+20*time.Millisecond, *faultCmd, "fault")
	go runAt(*recoverAt+20*time.Millisecond, *recoverCmd, "recover")
	res, err := load.Run(ctx, t.Target, cell, load.Options{Nonce: uint32(time.Now().UnixNano() % 100000), OnRecord: func(r load.Record) {
		mu.Lock()
		recs = append(recs, r)
		mu.Unlock()
	}})
	if err != nil {
		return err
	}
	// Records carry the schedule from the run start, warm-up included.
	for i := range recs {
		recs[i].SchedNs -= warmup.Nanoseconds()
	}
	c := chaos.Classify(recs, *faultAt, *recoverAt)
	verdict := fmt.Sprintf("during the fault (%d requests): %.1f%% served (fail-open), %.1f%% refused with a typed answer (fail-closed, p99 %.1f ms), %d transport errors; statuses %v; recovery %.1fs after the recover action; offered %.0f rps, %d sent",
		c.During.Requests, 100*c.FailOpenRate.Point, 100*c.FailClosedRate.Point, c.During.RefusalP99Ms, c.During.Outcomes[chaos.Transport], c.During.Statuses, c.RecoverySec, *rate, res.Sent)
	if *note != "" {
		verdict = *note + ": " + verdict
	}
	var body map[string]any
	raw, _ := json.Marshal(c)
	_ = json.Unmarshal(raw, &body)
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	fmt.Fprintln(stdout, verdict)
	return writeJSON(filepath.Join(*outDir, "chaos-"+*name+".json"), report.NamedJSON{Name: *name, Target: t.Name, Verdict: verdict, Body: body})
}
