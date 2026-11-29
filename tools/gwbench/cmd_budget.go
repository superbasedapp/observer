package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/budget"
	"github.com/marmutapp/superbased-observer/tools/gwbench/fixture"
	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
	"github.com/marmutapp/superbased-observer/tools/gwbench/mock"
	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
)

// setupOut is what -setup-cmd prints: a fresh key with a fresh cap for one
// repeat. The key is used in memory and never written to disk.
type setupOut struct {
	Key       string  `json:"key"`
	KeyID     string  `json:"key_id"`
	CapTokens int64   `json:"cap_tokens"`
	CapUSD    float64 `json:"cap_usd"`
	Note      string  `json:"note"`
}

// runBudget: F1. Per repeat: -setup-cmd mints a key under a fresh cap, the
// driver fills the cap to -prefill-pct with serial calls, then fires
// -concurrency calls at once (spread across every -target, e.g. two handlers
// on one database), waits -settle, asks -ledger-cmd what the gateway booked,
// and reads the mock's log for what the upstream actually served.
func runBudget(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("budget", flag.ContinueOnError)
	var targets stringsFlag
	fs.Var(&targets, "target", "gateway handler(s); the burst is spread across them (keys come from -setup-cmd)")
	mockURL := fs.String("mock", "http://127.0.0.1:18080", "the mock upstream's base URL (its /_gwbench/log is the truth)")
	setup := fs.String("setup-cmd", "", "shell command printing {key,key_id,cap_tokens,cap_usd,note} for a fresh capped key")
	ledger := fs.String("ledger-cmd", "", "optional shell command printing {known,spent_tokens,spent_usd,open_reservations}; GWBENCH_KEY_ID is set")
	conc := fs.Int("concurrency", 100, "calls fired at once")
	prefillPct := fs.Float64("prefill-pct", 95, "fill the cap to this percent first")
	repeats := fs.Int("repeats", 10, "repeats")
	settle := fs.Duration("settle", 3*time.Second, "wait after the burst before reading the ledger")
	prompt := fs.String("prompt", "200", "fixture prompt size")
	maxTokens := fs.Int("max-tokens", 256, "max output tokens")
	name := fs.String("name", "F1", "result name")
	note := fs.String("note", "", "durability and mode note printed beside the result (rule 13)")
	outDir := fs.String("out", "gwbench-out", "output directory")
	inPer := fs.Float64("price-in", 0, "price per million input tokens (for the dollar view)")
	outPer := fs.Float64("price-out", 0, "price per million output tokens")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(targets) == 0 || *setup == "" {
		return errors.New("budget: give -target and -setup-cmd")
	}
	var specs []targetSpec
	for _, s := range targets {
		t, err := parseTarget(s, os.Getenv)
		if err != nil {
			return err
		}
		specs = append(specs, t)
	}
	fx, err := fixture.Load()
	if err != nil {
		return err
	}
	p, err := fx.Prompt(*prompt)
	if err != nil {
		return err
	}
	perCall := int64(p.Tokens+10) + int64(*maxTokens)
	ctx := context.Background()
	var outcomes []budget.Outcome
	notes := []string{}
	nonce := uint32(time.Now().UnixNano()%90000) + 10000
	for rep := 1; rep <= *repeats; rep++ {
		var so setupOut
		if err := runJSONCmd(ctx, *setup, nil, &so); err != nil {
			return fmt.Errorf("budget: setup: %w", err)
		}
		if so.Key == "" {
			return errors.New("budget: setup printed no key")
		}
		if so.Note != "" && len(notes) == 0 {
			notes = append(notes, so.Note)
		}
		since, err := mockHighWater(*mockURL)
		if err != nil {
			return err
		}
		n := budget.PrefillCalls(so.CapTokens, perCall, *prefillPct)
		ids := map[string]bool{}
		seq := 0
		send := func(t targetSpec) (int, error) {
			id := load.RequestID(nonce, seq)
			seq++
			ids[id] = true
			body, err := load.NewBody(t.Dialect, t.Model, p.Text, *maxTokens, false)
			if err != nil {
				return 0, err
			}
			return post(ctx, t, so.Key, body.For(id))
		}
		prefillRefused := 0
		for i := 0; i < n; i++ {
			st, err := send(specs[0])
			if err != nil || st != http.StatusOK {
				prefillRefused++
			}
		}
		// The burst: build every request first, release them at once.
		calls := make([]budgetCall, *conc)
		for i := range calls {
			t := specs[i%len(specs)]
			id := load.RequestID(nonce, seq)
			seq++
			ids[id] = true
			b, err := load.NewBody(t.Dialect, t.Model, p.Text, *maxTokens, false)
			if err != nil {
				return err
			}
			calls[i] = budgetCall{t, b.For(id)}
		}
		okN, refused, errs := fireBudgetBurst(ctx, calls, so.Key)
		time.Sleep(*settle)
		entries, err := mockLog(*mockURL, since)
		if err != nil {
			return err
		}
		in := budget.Input{
			CapTokens: so.CapTokens, CapUSD: so.CapUSD, Price: budget.Price{InPerMTok: *inPer, OutPerMTok: *outPer},
			ClientOK: okN, ClientRefused: refused, ClientErrors: errs,
		}
		splitBudgetUpstream(&in, entries, ids, n)
		if *ledger != "" {
			if err := runJSONCmd(ctx, *ledger, []string{"GWBENCH_KEY_ID=" + so.KeyID}, &in.Ledger); err != nil {
				fmt.Fprintln(stderr, "budget: ledger:", err)
			}
		}
		o := budget.Compute(rep, in)
		outcomes = append(outcomes, o)
		fmt.Fprintf(stdout, "%s rep%d: cap %d prefill %d calls (%.1f%%, %d refused) burst ok %d refused %d errors %d upstream %d overshoot %d tokens ledger %+v\n",
			*name, rep, so.CapTokens, n, o.PrefillPct, prefillRefused, okN, refused, errs, o.BurstCalls, o.OvershootTokens, o.Ledger)
		nonce++
	}
	s := budget.Summarize(outcomes)
	verdict := fmt.Sprintf("max overshoot %d tokens ($%.6f) over %d repeats (%d repeats over the cap); burst of %d at %.0f%% across %d handler(s); admitted median %.0f; max reconcile error %.4f (ledger read in %d of %d repeats); max open reservations after %v: %d",
		s.MaxOvershootTokens, s.MaxOvershootUSD, s.Repeats, s.RepeatsOver, *conc, *prefillPct, len(specs), s.AdmittedMedian.Point, s.MaxReconcileErr, s.ReconcileKnown, s.Repeats, *settle, s.MaxOpenReservations)
	if *note != "" {
		verdict += ". " + *note
	}
	if len(notes) > 0 {
		verdict += ". Setup: " + notes[0]
	}
	var body map[string]any
	raw, _ := json.Marshal(s)
	_ = json.Unmarshal(raw, &body)
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	res := report.NamedJSON{Name: *name, Target: specNames(specs), Verdict: verdict, Body: body}
	fmt.Fprintln(stdout, verdict)
	return writeJSON(filepath.Join(*outDir, "budget-"+*name+".json"), res)
}

// budgetCall is one prebuilt burst request: its target and its body.
type budgetCall struct {
	t    targetSpec
	body []byte
}

// fireBudgetBurst releases every call at once and counts the client-side
// outcomes: 200 is ok, 429/402/403 is a refusal, anything else (or a
// transport error) is an error.
func fireBudgetBurst(ctx context.Context, calls []budgetCall, key string) (okN, refused, errs int) {
	var wg sync.WaitGroup
	gate := make(chan struct{})
	var mu sync.Mutex
	for _, c := range calls {
		wg.Add(1)
		go func(c budgetCall) {
			defer wg.Done()
			<-gate
			st, err := post(ctx, c.t, key, c.body)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				errs++
			case st == http.StatusOK:
				okN++
			case st == http.StatusTooManyRequests || st == http.StatusPaymentRequired || st == http.StatusForbidden:
				refused++
			default:
				errs++
			}
		}(c)
	}
	close(gate)
	wg.Wait()
	return okN, refused, errs
}

// splitBudgetUpstream files the mock's log entries for this repeat's ids
// into in.Prefill (sequence below burstFrom) or in.Burst.
func splitBudgetUpstream(in *budget.Input, entries []mock.LogEntry, ids map[string]bool, burstFrom int) {
	for _, e := range entries {
		if !ids[e.ID] {
			continue
		}
		u := budget.Upstream{ID: e.ID, In: e.UsageInput, Out: e.UsageOutput, Status: e.Status}
		if seqOf(e.ID) < burstFrom {
			in.Prefill = append(in.Prefill, u)
		} else {
			in.Burst = append(in.Burst, u)
		}
	}
}

// seqOf reads the sequence back out of a request id (the last 10 digits).
func seqOf(id string) int {
	n := 0
	if len(id) >= 10 {
		for _, c := range id[len(id)-10:] {
			n = n*10 + int(c-'0')
		}
	}
	return n
}

func post(ctx context.Context, t targetSpec, key string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, strings.NewReader(string(body)))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.EqualFold(t.KeyHeader, "") || strings.EqualFold(t.KeyHeader, "authorization") {
		req.Header.Set("Authorization", "Bearer "+key)
	} else {
		req.Header.Set(t.KeyHeader, key)
	}
	for k, v := range t.Headers {
		req.Header.Set(k, v)
	}
	resp, err := budgetClient.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

var budgetClient = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 512}}

func mockHighWater(base string) (uint64, error) {
	es, err := mockLog(base, 0)
	if err != nil {
		return 0, err
	}
	if len(es) == 0 {
		return 0, nil
	}
	return es[len(es)-1].Seq, nil
}

func mockLog(base string, since uint64) ([]mock.LogEntry, error) {
	resp, err := http.Get(fmt.Sprintf("%s/_gwbench/log?since=%d", strings.TrimRight(base, "/"), since))
	if err != nil {
		return nil, fmt.Errorf("mock log: %w", err)
	}
	defer resp.Body.Close()
	var out []mock.LogEntry
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var e mock.LogEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err == nil {
			out = append(out, e)
		}
	}
	return out, sc.Err()
}

// runJSONCmd runs a shell command and decodes its stdout as JSON. The
// command's stderr goes to ours; its stdout is never printed (it may carry a
// throwaway key).
func runJSONCmd(ctx context.Context, cmd string, env []string, v any) error {
	c := exec.CommandContext(ctx, "bash", "-c", cmd)
	c.Env = append(os.Environ(), env...)
	c.Stderr = os.Stderr
	out, err := c.Output()
	if err != nil {
		return err
	}
	return json.Unmarshal(out, v)
}

// specNames joins every handler's target name, so a result spread over two
// handlers is attributed to both.
func specNames(specs []targetSpec) string {
	names := make([]string, len(specs))
	for i, s := range specs {
		names[i] = s.Name
	}
	return strings.Join(names, "+")
}
