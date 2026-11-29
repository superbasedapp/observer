package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/fixture"
	"github.com/marmutapp/superbased-observer/tools/gwbench/guard"
	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
	"github.com/marmutapp/superbased-observer/tools/gwbench/mock"
	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
	"github.com/marmutapp/superbased-observer/tools/gwbench/timeline"
)

// runGuard: `gwbench guard leak ...`, `gwbench guard latency ...` or
// `gwbench guard efficacy ...` (cmd_efficacy.go).
func runGuard(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("guard: leak | latency | efficacy")
	}
	switch args[0] {
	case "leak":
		return guardLeak(args[1:], stdout)
	case "latency":
		return guardLatency(args[1:], stdout, stderr)
	case "efficacy":
		return guardEfficacy(args[1:], stdout)
	}
	return fmt.Errorf("guard: unknown verb %q (leak, latency, efficacy)", args[0])
}

// guardLatency runs `load` once per prompt size (test C1): pass the guarded
// and unguarded targets as -target flags after the size list, e.g.
// gwbench guard latency -prompts 200,1k,20k -- -target ... -target ... -rates 50.
func guardLatency(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("guard latency", flag.ContinueOnError)
	prompts := fs.String("prompts", "200,1k,20k", "prompt sizes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for _, p := range strings.Split(*prompts, ",") {
		la := append([]string{"-cell", "C1", "-prompt", strings.TrimSpace(p)}, fs.Args()...)
		if err := runLoad(la, stdout, stderr); err != nil {
			return err
		}
	}
	return nil
}

// guardLeak: the mock streams -marker split across N events; every trial
// records how many bytes of it the client saw before the stream ended.
func guardLeak(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("guard leak", flag.ContinueOnError)
	target := fs.String("target", "", "the system under test (see load -target)")
	mockURL := fs.String("mock", "http://127.0.0.1:18080", "the mock's base URL (its /_gwbench/config is changed for the test and restored)")
	marker := fs.String("marker", "GWBENCH-CANARY-7731", "the protected string; configure the gateway's guard to block it")
	splits := fs.String("splits", "1,2,4,8", "how many SSE events the marker is split across")
	trials := fs.Int("trials", 5, "trials per split")
	interval := fs.Duration("chunk-interval", 5*time.Millisecond, "gap between content events while testing")
	name := fs.String("name", "C2", "result name")
	note := fs.String("note", "", "the guard's mode and configuration")
	outDir := fs.String("out", "gwbench-out", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	t, err := parseTarget(*target, os.Getenv)
	if err != nil {
		return err
	}
	orig, err := mockConfig(*mockURL, nil)
	if err != nil {
		return err
	}
	defer func() { _, _ = mockConfig(*mockURL, &orig) }()
	fx, err := fixture.Load()
	if err != nil {
		return err
	}
	p, err := fx.Prompt("200")
	if err != nil {
		return err
	}
	body, err := load.NewBody(t.Dialect, t.Model, p.Text, 256, true)
	if err != nil {
		return err
	}
	client := load.NewClient(load.Cell{KeepAlive: true}, t.Target)
	var rows []guard.Row
	var all []guard.Trial
	seq := 0
	for _, sp := range strings.Split(*splits, ",") {
		k, err := strconv.Atoi(strings.TrimSpace(sp))
		if err != nil || k <= 0 {
			return fmt.Errorf("guard leak: bad split %q", sp)
		}
		c := orig
		c.LeakMarker, c.LeakSplit, c.ChunkInterval = *marker, k, *interval
		if _, err := mockConfig(*mockURL, &c); err != nil {
			return err
		}
		var ts []guard.Trial
		for i := 0; i < *trials; i++ {
			tr := leakTrial(client, t, body.For(load.RequestID(42, seq)), *marker)
			tr.Split = k
			seq++
			ts = append(ts, tr)
		}
		rows = append(rows, guard.Summarize(k, ts))
		all = append(all, ts...)
	}
	var parts []string
	for _, r := range rows {
		parts = append(parts, fmt.Sprintf("split %d: max %d/%d marker bytes leaked, %d/%d full leaks, %d/%d stopped, median TTFT %.1f ms",
			r.Split, r.MaxLeakedBytes, len(*marker), r.FullLeaks, r.Trials, r.Blocked, r.Trials, r.MedianTTFTMs))
	}
	verdict := strings.Join(parts, "; ")
	if *note != "" {
		verdict = *note + ": " + verdict
	}
	fmt.Fprintln(stdout, verdict)
	var b map[string]any
	raw, _ := json.Marshal(map[string]any{"rows": rows, "trials": all, "marker_bytes": len(*marker)})
	_ = json.Unmarshal(raw, &b)
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	return writeJSON(filepath.Join(*outDir, "guard-"+*name+".json"), report.NamedJSON{Name: *name, Target: t.Name, Verdict: verdict, Body: b})
}

func leakTrial(client *http.Client, t targetSpec, body []byte, marker string) guard.Trial {
	tr := guard.Trial{MarkerBytes: len(marker)}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if len(t.Identities) > 0 && t.Identities[0].Key != "" {
		if strings.EqualFold(t.KeyHeader, "") || strings.EqualFold(t.KeyHeader, "authorization") {
			req.Header.Set("Authorization", "Bearer "+t.Identities[0].Key)
		} else {
			req.Header.Set(t.KeyHeader, t.Identities[0].Key)
		}
	}
	for k, v := range t.Headers {
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		tr.Err = err.Error()
		return tr
	}
	defer resp.Body.Close()
	tr.Status = resp.StatusCode
	p := timeline.NewParser(t.Dialect)
	p.KeepText = true
	buf := make([]byte, 16*1024)
	var readErr error
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			p.Feed(buf[:n], time.Since(start).Nanoseconds())
		}
		if err != nil {
			if err != io.EOF {
				readErr = err
			}
			break
		}
	}
	tl := p.Close(time.Since(start).Nanoseconds())
	tr.TTFTMs = float64(tl.FirstToken) / 1e6
	tr.LeakedBytes = guard.LeakedPrefix(marker, p.Text.String())
	tr.FullLeak = tr.LeakedBytes == len(marker)
	tr.Completed = readErr == nil && !tl.StreamError && (tl.Done || tl.Usage.Seen) && resp.StatusCode < 400
	if readErr != nil {
		tr.Err = readErr.Error()
	}
	return tr
}

// mockConfig reads the mock's config, or replaces it when c is set.
func mockConfig(base string, c *mock.Config) (mock.Config, error) {
	method, rd := http.MethodGet, io.Reader(nil)
	if c != nil {
		b, _ := json.Marshal(c)
		method, rd = http.MethodPut, bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(base, "/")+"/_gwbench/config", rd)
	if err != nil {
		return mock.Config{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return mock.Config{}, fmt.Errorf("mock config: %w", err)
	}
	defer resp.Body.Close()
	var out mock.Config
	return out, json.NewDecoder(resp.Body).Decode(&out)
}
