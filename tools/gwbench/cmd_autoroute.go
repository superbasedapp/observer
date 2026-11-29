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
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/autoroute"
	"github.com/marmutapp/superbased-observer/tools/gwbench/fixture"
	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
	"github.com/marmutapp/superbased-observer/tools/gwbench/timeline"
)

// runAutoroute: `gwbench autoroute cells|overhead|ttft|task|standin`, the
// mode for a gateway's `auto` virtual model (cells D4, D5, D2 and target
// T16; tools/gwbench/autoroute).
func runAutoroute(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("autoroute: cells | overhead (D4) | ttft (D5) | task (T16/D2) | standin")
	}
	switch args[0] {
	case "cells":
		return autorouteCells(args[1:], stdout)
	case "overhead":
		return autorouteOverhead(args[1:], stdout, stderr)
	case "ttft":
		return autorouteTTFT(args[1:], stdout, stderr)
	case "task":
		return autorouteTask(args[1:], stdout, stderr)
	case "standin":
		return autorouteStandIn(args[1:], stdout)
	}
	return fmt.Errorf("autoroute: unknown verb %q (cells, overhead, ttft, task, standin)", args[0])
}

// arCommon are the flags every measuring verb shares.
type arCommon struct {
	gateway, keyEnv, keyHeader, dialect, setup, out, name, note string
	headers                                                     stringsFlag
	timeout                                                     time.Duration
}

func (c *arCommon) bind(fs *flag.FlagSet, name string) {
	fs.StringVar(&c.gateway, "gateway", "", "the gateway's model endpoint, e.g. http://127.0.0.1:8090/v1/chat/completions")
	fs.StringVar(&c.keyEnv, "key-env", "", "environment variable holding the gateway key (a -setup-cmd key replaces it)")
	fs.StringVar(&c.keyHeader, "key-header", "", "header the key goes in (default Authorization: Bearer)")
	fs.StringVar(&c.dialect, "dialect", string(timeline.OpenAIChat), "openai-chat, openai-responses or anthropic")
	fs.Var(&c.headers, "header", "an extra request header K:V on every arm (repeatable)")
	fs.StringVar(&c.setup, "setup-cmd", "", "shell command printing the run's configuration as JSON (see the verb's help); its stdout is never printed (it may carry a throwaway key)")
	fs.StringVar(&c.out, "out", "gwbench-out", "output directory")
	fs.StringVar(&c.name, "name", name, "result name (the cell id)")
	fs.StringVar(&c.note, "note", "", "the effective profile and durability note printed with the result (rule 4, rule 13)")
	fs.DurationVar(&c.timeout, "timeout", 120*time.Second, "per-request timeout")
}

// target builds one arm's target through the gateway.
func (c *arCommon) target(name, model, key string, headers map[string]string) targetSpec {
	t := targetSpec{Target: load.Target{Name: name, URL: c.gateway, Dialect: timeline.Dialect(c.dialect), Model: model, KeyHeader: c.keyHeader}}
	if key == "" && c.keyEnv != "" {
		key = strings.TrimSpace(strings.Split(os.Getenv(c.keyEnv), ",")[0])
	}
	t.Identities = []load.Identity{{Key: key}}
	t.Headers = map[string]string{}
	for _, h := range c.headers {
		k, v, _ := strings.Cut(h, ":")
		t.Headers[k] = v
	}
	for k, v := range headers {
		t.Headers[k] = v
	}
	return t
}

// call turns a target and a body into one autoroute call.
func arCall(t targetSpec, body []byte, timingHeader, timingMetric string) autoroute.Call {
	c := autoroute.Call{
		URL: t.URL, KeyHeader: t.KeyHeader, Headers: t.Headers, Dialect: t.Dialect, Body: body,
		TimingHeader: timingHeader, TimingMetric: timingMetric,
	}
	if len(t.Identities) > 0 {
		c.Key, c.Host = t.Identities[0].Key, t.Identities[0].Host
	}
	return c
}

func (c *arCommon) meta(plumbing bool, notes ...string) autoroute.RunMeta {
	m := autoroute.RunMeta{Plumbing: plumbing, Gateway: c.gateway}
	if c.note != "" {
		m.Notes = append(m.Notes, "Profile: "+c.note)
	}
	for _, n := range notes {
		if n != "" {
			m.Notes = append(m.Notes, n)
		}
	}
	return m
}

// arDoc is what every verb writes as JSON beside its Markdown summary.
type arDoc struct {
	Cell  string            `json:"cell"`
	Meta  autoroute.RunMeta `json:"meta"`
	Host  HostFacts         `json:"host"`
	Label string            `json:"label"`
	Body  any               `json:"result"`
}

func writeArOutputs(out, name string, doc arDoc, md func(io.Writer)) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(out, "autoroute-"+name+".json"), doc); err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(out, "autoroute-"+name+".md"))
	if err != nil {
		return err
	}
	md(f)
	return f.Close()
}

func autorouteCells(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("autoroute cells", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON instead of a Markdown table")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *asJSON {
		b, err := json.MarshalIndent(autoroute.Cells(), "", " ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, string(b))
		return err
	}
	autoroute.WriteCellTable(stdout, autoroute.Cells())
	return nil
}

// overheadSetup is what -setup-cmd prints for D4 (GWBENCH_CELL=D4,
// GWBENCH_N=<n> in its environment): a throwaway key and the arms for pool
// size N.
type overheadSetup struct {
	Key  string `json:"key"`
	Arms []struct {
		Name    string            `json:"name"`
		Model   string            `json:"model"`
		Headers map[string]string `json:"headers"`
	} `json:"arms"`
	Note string `json:"note"`
}

// autorouteOverhead: D4. Per N: the arms (from -arm with {n} replaced, or
// from -setup-cmd), a preflight call per arm, then repeats x arms of an
// open-loop load.Run each, interleaved with the arm order rotated per
// repeat. Every repeat file is also written in load's format under
// <out>/<cell>/<arm>/, so `gwbench report` can join them.
func autorouteOverhead(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("autoroute overhead", flag.ContinueOnError)
	var c arCommon
	c.bind(fs, "D4")
	var arms stringsFlag
	fs.Var(&arms, "arm", "an arm: name=X,model=M[,header=K:V] ({n} is replaced by the pool size); repeatable. -setup-cmd replaces them")
	ns := fs.String("n", "2,4,8,16", "pool sizes")
	baseline := fs.String("baseline", "direct", "the direct-plan arm")
	repeats := fs.Int("repeats", 5, "repeats per N (plan: >= 5)")
	rate := fs.Float64("rate", 50, "offered rate per arm, rps (open loop)")
	warmup := fs.Duration("warmup", 60*time.Second, "warm-up per arm repeat, discarded (plan: 60s)")
	duration := fs.Duration("duration", 5*time.Minute, "measured run per arm repeat (plan: >= 5m)")
	prompt := fs.String("prompt", "1k", "fixture prompt size")
	stream := fs.Bool("stream", false, "stream the response")
	maxTokens := fs.Int("max-tokens", 256, "max output tokens")
	decHeader := fs.String("decision-header", "", "response header with the gateway's decision time in Server-Timing syntax (empty: not read)")
	decMetric := fs.String("decision-metric", "route", "the Server-Timing metric name in -decision-header")
	decSamples := fs.Int("decision-samples", 50, "serial probe requests per arm repeat that read -decision-header")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if c.gateway == "" || (len(arms) == 0 && c.setup == "") {
		return errors.New("autoroute overhead: give -gateway and -arm (or -setup-cmd)")
	}
	sizes, err := parsePoolSizes(*ns)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fx, err := fixture.Load()
	if err != nil {
		return err
	}
	p, err := fx.Prompt(*prompt)
	if err != nil {
		return err
	}
	o := &overheadRun{
		c: &c, arms: arms, baseline: *baseline, prompt: *prompt, text: p.Text,
		decHeader: *decHeader, decMetric: *decMetric,
		repeats: *repeats, maxTokens: *maxTokens, decSamples: *decSamples,
		rate: *rate, warmup: *warmup, duration: *duration, stream: *stream,
		host: hostFacts(), client: autoroute.NewClient(8), stdout: stdout,
		nonce: uint32(time.Now().UnixNano()%90000) + 10000,
	}
	var results []autoroute.OverheadResult
	for _, n := range sizes {
		r, err := o.pool(ctx, n)
		if err != nil {
			return err
		}
		results = append(results, r)
	}
	meta := c.meta(o.plumbing, o.notes...)
	title := fmt.Sprintf("gwbench autoroute %s: routing overhead of auto (D4)", c.name)
	if err := writeArOutputs(c.out, c.name, arDoc{Cell: c.name, Meta: meta, Host: o.host, Label: autoroute.FirstToPublish, Body: results}, func(w io.Writer) {
		autoroute.WriteOverhead(w, title, results, meta)
	}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "autoroute overhead: %d pool sizes -> %s (plumbing=%v)\n", len(results), filepath.Join(c.out, "autoroute-"+c.name+".md"), o.plumbing)
	return nil
}

// parsePoolSizes reads -n: comma-separated positive pool sizes.
func parsePoolSizes(ns string) ([]int, error) {
	var sizes []int
	for _, s := range strings.Split(ns, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("autoroute overhead: bad -n %q", s)
		}
		sizes = append(sizes, n)
	}
	return sizes, nil
}

// overheadRun holds one D4 run's flags and the state shared across its
// pool sizes: the request nonce, whether a stand-in answered, and the
// setup note.
type overheadRun struct {
	c                              *arCommon
	arms                           stringsFlag
	baseline, prompt, text         string
	decHeader, decMetric           string
	repeats, maxTokens, decSamples int
	rate                           float64
	warmup, duration               time.Duration
	stream                         bool
	host                           HostFacts
	client                         *http.Client
	stdout                         io.Writer
	nonce                          uint32
	plumbing                       bool
	notes                          []string
}

// pool measures one pool size n: it resolves and preflights the arms, runs
// every planned arm repeat and computes the overhead result.
func (o *overheadRun) pool(ctx context.Context, n int) (autoroute.OverheadResult, error) {
	specs, names, err := o.armsFor(ctx, n)
	if err != nil {
		return autoroute.OverheadResult{}, err
	}
	if _, ok := specs[o.baseline]; !ok {
		return autoroute.OverheadResult{}, fmt.Errorf("autoroute overhead: no %q arm (the -baseline)", o.baseline)
	}
	cellBase := fmt.Sprintf("%s-n%d", o.c.name, n)
	if err := o.preflight(ctx, n, specs, names); err != nil {
		return autoroute.OverheadResult{}, err
	}
	mode := "nonstream"
	if o.stream {
		mode = "stream"
	}
	cell := load.Cell{
		Name: fmt.Sprintf("%s-%s-%s-r%g", cellBase, o.prompt, mode, o.rate), Prompt: o.prompt, Stream: o.stream, MaxTokens: o.maxTokens,
		Arrival: load.Constant, Rate: o.rate, Warmup: o.warmup, Duration: o.duration, Timeout: o.c.timeout, KeepAlive: true, Seed: 1,
	}
	var reps []autoroute.ArmRepeat
	for _, step := range autoroute.Plan(names, o.repeats) {
		ar, err := o.armRepeat(ctx, cell, cellBase, specs[step.Arm], step.Repeat)
		if err != nil {
			return autoroute.OverheadResult{}, err
		}
		reps = append(reps, ar)
	}
	r := autoroute.ComputeOverhead(cellBase, n, names, o.baseline, o.decHeader, reps)
	if d := cell.Methodology(); len(d) > 0 {
		r.Deviations = append(r.Deviations, d...)
	}
	return r, nil
}

// armsFor resolves pool size n's arms and their order: from -setup-cmd
// when given (its first note is kept), else from -arm with {n} replaced.
func (o *overheadRun) armsFor(ctx context.Context, n int) (map[string]targetSpec, []string, error) {
	c := o.c
	specs := map[string]targetSpec{}
	var names []string
	if c.setup != "" {
		var so overheadSetup
		if err := runJSONCmd(ctx, c.setup, []string{"GWBENCH_CELL=" + c.name, "GWBENCH_N=" + strconv.Itoa(n)}, &so); err != nil {
			return nil, nil, fmt.Errorf("autoroute overhead: setup: %w", err)
		}
		for _, a := range so.Arms {
			specs[a.Name] = c.target(a.Name, a.Model, so.Key, a.Headers)
			names = append(names, a.Name)
		}
		if so.Note != "" && len(o.notes) == 0 {
			o.notes = append(o.notes, "Setup: "+so.Note)
		}
		return specs, names, nil
	}
	for _, a := range o.arms {
		spec := fmt.Sprintf("url=%s,dialect=%s,%s", c.gateway, c.dialect, strings.ReplaceAll(a, "{n}", strconv.Itoa(n)))
		t, err := parseTarget(spec, os.Getenv)
		if err != nil {
			return nil, nil, err
		}
		base := c.target(t.Name, t.Model, "", t.Headers)
		specs[t.Name] = base
		names = append(names, t.Name)
	}
	return specs, names, nil
}

// preflight sends one call per arm and fails on the first that does not
// succeed; a stand-in answer marks the run as plumbing.
func (o *overheadRun) preflight(ctx context.Context, n int, specs map[string]targetSpec, names []string) error {
	for _, name := range names {
		b, err := load.NewBody(specs[name].Dialect, specs[name].Model, o.text, o.maxTokens, o.stream)
		if err != nil {
			return err
		}
		r := autoroute.Do(ctx, o.client, arCall(specs[name], b.For(load.RequestID(o.nonce, 0)), "", ""))
		o.nonce++
		if !r.OK {
			return fmt.Errorf("autoroute overhead: preflight %s (N=%d) failed: status %d %s", name, n, r.Status, r.Err)
		}
		o.plumbing = o.plumbing || r.StandIn
	}
	return nil
}

// armRepeat runs one planned arm repeat: the open-loop load run, whose
// repeat file is written in load's format, then the decision-header probes
// when -decision-header is set.
func (o *overheadRun) armRepeat(ctx context.Context, cell load.Cell, cellBase string, t targetSpec, repeat int) (autoroute.ArmRepeat, error) {
	dir := filepath.Join(o.c.out, cell.Name, t.Name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return autoroute.ArmRepeat{}, err
	}
	res, err := load.Run(ctx, t.Target, cell, load.Options{Repeat: repeat, Nonce: o.nonce, RawPath: filepath.Join(dir, fmt.Sprintf("rep%d.jsonl.gz", repeat))})
	o.nonce++
	if res == nil {
		return autoroute.ArmRepeat{}, fmt.Errorf("autoroute overhead: %s rep%d: %w", t.Name, repeat, err)
	}
	if werr := writeJSON(filepath.Join(dir, fmt.Sprintf("rep%d.json", repeat)), repeatFile{Result: res, Host: o.host, Label: "autoroute " + o.c.name}); werr != nil {
		return autoroute.ArmRepeat{}, werr
	}
	if err != nil {
		return autoroute.ArmRepeat{}, err
	}
	ar := autoroute.ArmRepeat{
		Arm: t.Name, Repeat: repeat, P50Ms: nsToMs(res.Total.Percentile(50)), P99Ms: nsToMs(res.Total.Percentile(99)),
		OK: res.OK, Sent: res.Sent, Valid: res.Valid, Invalid: res.Invalid,
	}
	if o.decHeader != "" {
		samples, err := o.decisionSamples(ctx, t)
		if err != nil {
			return autoroute.ArmRepeat{}, err
		}
		ar.SetDecision(samples)
	}
	fmt.Fprintf(o.stdout, "%s %s rep%d: sent %d ok %d p50 %.3fms p99 %.3fms decision p50 %.4fms (%d samples) valid=%v\n",
		cellBase, t.Name, repeat, res.Sent, res.OK, ar.P50Ms, ar.P99Ms, ar.DecisionP50Ms, ar.DecisionN, res.Valid)
	return ar, nil
}

// decisionSamples sends -decision-samples serial probes to t and returns
// the decision times the successful ones carried in -decision-header.
func (o *overheadRun) decisionSamples(ctx context.Context, t targetSpec) ([]float64, error) {
	var samples []float64
	for i := 0; i < o.decSamples; i++ {
		b, err := load.NewBody(t.Dialect, t.Model, o.text, o.maxTokens, o.stream)
		if err != nil {
			return nil, err
		}
		r := autoroute.Do(ctx, o.client, arCall(t, b.For(load.RequestID(o.nonce, i)), o.decHeader, o.decMetric))
		if r.OK && r.HasDecision {
			samples = append(samples, r.DecisionMs)
		}
	}
	o.nonce++
	return samples, nil
}

func nsToMs(ns int64) float64 { return float64(ns) / float64(time.Millisecond) }

// ttftSetup is what -setup-cmd prints for D5 (GWBENCH_CELL, GWBENCH_REPEAT
// in its environment): a throwaway key, the auto model of a FRESH pool for
// this repeat (so the latency estimates start empty), and the direct model
// for each mock upstream.
type ttftSetup struct {
	Key       string            `json:"key"`
	AutoModel string            `json:"auto_model"`
	Direct    map[string]string `json:"direct"`
	Note      string            `json:"note"`
}

// parseMock reads "name=a,url=http://127.0.0.1:18181[,delay=20ms]".
func parseMock(spec string) (autoroute.Mock, error) {
	m := autoroute.Mock{Delay: -1}
	for _, kv := range strings.Split(spec, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return m, fmt.Errorf("mock %q: %q is not key=value", spec, kv)
		}
		switch k {
		case "name":
			m.Name = v
		case "url":
			m.URL = v
		case "delay":
			d, err := time.ParseDuration(v)
			if err != nil {
				return m, fmt.Errorf("mock %q: %w", spec, err)
			}
			m.Delay = d
		default:
			return m, fmt.Errorf("mock %q: unknown field %q", spec, k)
		}
	}
	if m.Name == "" || m.URL == "" {
		return m, fmt.Errorf("mock %q: name and url are required", spec)
	}
	return m, nil
}

// autorouteTTFT: D5.
func autorouteTTFT(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("autoroute ttft", flag.ContinueOnError)
	var c arCommon
	c.bind(fs, "D5")
	autoModel := fs.String("auto-model", "", "the auto policy's model name ({rep} is replaced by the repeat; -setup-cmd replaces it)")
	var directs, mocks stringsFlag
	fs.Var(&directs, "direct", "mock=MODEL: the direct-plan model to that mock's upstream ({rep} replaced); repeatable")
	fs.Var(&mocks, "mock", "name=a,url=http://...,delay=20ms: a mock upstream in auto's pool, its base first-byte delay; repeatable")
	repeats := fs.Int("repeats", 5, "repeats (plan: >= 5), each on a fresh pool")
	warm := fs.Int("warm", 10, "auto requests before measuring, so every member gets a latency sample")
	samples := fs.Int("samples", 20, "streamed requests per arm per repeat")
	raiseTo := fs.Duration("raise-to", 300*time.Millisecond, "the chosen upstream's first-byte delay after the raise")
	settleK := fs.Int("settle-k", 5, "consecutive requests elsewhere that count as moved off")
	maxShift := fs.Int("max-shift", 100, "requests sent after the raise before giving up")
	alpha := fs.Float64("ewma-alpha", 0, "when > 0, print the EWMA reference for this weight beside the switch count")
	prompt := fs.String("prompt", "200", "fixture prompt size")
	maxTokens := fs.Int("max-tokens", 256, "max output tokens")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if c.gateway == "" || len(mocks) < 2 || (*autoModel == "" && c.setup == "") {
		return errors.New("autoroute ttft: give -gateway, -auto-model (or -setup-cmd) and at least two -mock")
	}
	ms, base, err := parseTTFTMocks(mocks)
	if err != nil {
		return err
	}
	directFlag, err := parseDirects(directs)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fx, err := fixture.Load()
	if err != nil {
		return err
	}
	p, err := fx.Prompt(*prompt)
	if err != nil {
		return err
	}
	r := &ttftRun{
		c: &c, autoModel: *autoModel, directFlag: directFlag, ms: ms, base: base, text: p.Text,
		warm: *warm, samples: *samples, settleK: *settleK, maxShift: *maxShift, maxTokens: *maxTokens,
		raiseTo: *raiseTo, alpha: *alpha, client: autoroute.NewClient(8), stdout: stdout,
		nonce: uint32(time.Now().UnixNano()%90000) + 10000,
	}
	for rep := 1; rep <= *repeats; rep++ {
		if err := r.repeat(ctx, rep); err != nil {
			return err
		}
	}
	res := autoroute.ComputeTTFT(c.name, "auto", "direct", *settleK, r.reps, r.shifts)
	notes := r.notes
	if r.offChosen > 0 {
		notes = append(notes, fmt.Sprintf("%d measured auto request(s) were served by an upstream other than the chosen one", r.offChosen))
	}
	meta := c.meta(r.plumbing, notes...)
	title := fmt.Sprintf("gwbench autoroute %s: TTFT through auto (D5)", c.name)
	if err := writeArOutputs(c.out, c.name, arDoc{Cell: c.name, Meta: meta, Host: hostFacts(), Label: autoroute.FirstToPublish, Body: res}, func(w io.Writer) {
		autoroute.WriteTTFT(w, title, res, meta)
	}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "autoroute ttft: -> %s (plumbing=%v)\n", filepath.Join(c.out, "autoroute-"+c.name+".md"), r.plumbing)
	return nil
}

// parseTTFTMocks reads the -mock flags of D5; every mock needs delay= (its
// base first-byte delay), returned by name beside the mocks.
func parseTTFTMocks(mocks []string) ([]autoroute.Mock, map[string]time.Duration, error) {
	var ms []autoroute.Mock
	base := map[string]time.Duration{}
	for _, s := range mocks {
		m, err := parseMock(s)
		if err != nil {
			return nil, nil, err
		}
		if m.Delay < 0 {
			return nil, nil, fmt.Errorf("autoroute ttft: -mock %q needs delay= (the base first-byte delay)", s)
		}
		ms = append(ms, m)
		base[m.Name] = m.Delay
	}
	return ms, base, nil
}

// parseDirects reads the -direct mock=MODEL flags of D5.
func parseDirects(directs []string) (map[string]string, error) {
	directFlag := map[string]string{}
	for _, d := range directs {
		k, v, ok := strings.Cut(d, "=")
		if !ok {
			return nil, fmt.Errorf("autoroute ttft: -direct %q is not mock=MODEL", d)
		}
		directFlag[k] = v
	}
	return directFlag, nil
}

// ttftRun holds one D5 run's flags and the state shared across its
// repeats: the request ids, whether a stand-in answered, the setup note,
// and the measured repeats and shifts.
type ttftRun struct {
	c                                           *arCommon
	autoModel, text                             string
	directFlag                                  map[string]string
	ms                                          []autoroute.Mock
	base                                        map[string]time.Duration
	warm, samples, settleK, maxShift, maxTokens int
	raiseTo                                     time.Duration
	alpha                                       float64
	client                                      *http.Client
	stdout                                      io.Writer
	nonce                                       uint32
	seq                                         int
	plumbing                                    bool
	notes                                       []string
	reps                                        []autoroute.ArmRepeat
	shifts                                      []autoroute.ShiftRepeat
	offChosen                                   int
}

// repeat runs one D5 repeat on a fresh pool: reset the mocks' delays, warm
// up to find the chosen upstream, measure auto against direct, then raise
// the chosen upstream's delay and count the requests until auto moves off.
func (r *ttftRun) repeat(ctx context.Context, rep int) error {
	key, am, direct, err := r.setupRepeat(ctx, rep)
	if err != nil {
		return err
	}
	for _, m := range r.ms {
		if err := m.SetFirstByteDelay(ctx, r.client, m.Delay); err != nil {
			return err
		}
	}
	tr, err := autoroute.NewTracker(ctx, r.client, r.ms)
	if err != nil {
		return err
	}
	autoT := r.c.target("auto", am, key, nil)
	chosen, err := r.warmUp(ctx, tr, autoT, am)
	if err != nil {
		return err
	}
	dm, ok := direct[chosen]
	if chosen == "" || !ok {
		return fmt.Errorf("autoroute ttft: auto settled on %q, which has no -direct model", chosen)
	}
	directT := r.c.target("direct", dm, key, nil)
	if err := r.measure(ctx, tr, rep, chosen, autoT, directT); err != nil {
		return err
	}
	sh, err := r.shift(ctx, tr, rep, chosen, autoT)
	if err != nil {
		return err
	}
	r.shifts = append(r.shifts, sh)
	fmt.Fprintf(r.stdout, "%s rep%d: chosen %s, auto ttft p50 %.2fms direct ttft p50 %.2fms; raised %s to %v: switch after %d (switched=%v to %s)\n",
		r.c.name, rep, chosen, r.reps[len(r.reps)-2].P50Ms, r.reps[len(r.reps)-1].P50Ms, chosen, r.raiseTo, sh.SwitchAfter, sh.Switched, sh.To)
	return nil
}

// setupRepeat resolves repeat rep's key, auto model and direct models: the
// flags with {rep} replaced, overridden by -setup-cmd when given (its first
// note is kept).
func (r *ttftRun) setupRepeat(ctx context.Context, rep int) (key, am string, direct map[string]string, err error) {
	am, direct = strings.ReplaceAll(r.autoModel, "{rep}", strconv.Itoa(rep)), map[string]string{}
	for k, v := range r.directFlag {
		direct[k] = strings.ReplaceAll(v, "{rep}", strconv.Itoa(rep))
	}
	if r.c.setup == "" {
		return "", am, direct, nil
	}
	var so ttftSetup
	if err := runJSONCmd(ctx, r.c.setup, []string{"GWBENCH_CELL=" + r.c.name, "GWBENCH_REPEAT=" + strconv.Itoa(rep)}, &so); err != nil {
		return "", "", nil, fmt.Errorf("autoroute ttft: setup: %w", err)
	}
	key, am = so.Key, so.AutoModel
	for k, v := range so.Direct {
		direct[k] = v
	}
	if so.Note != "" && len(r.notes) == 0 {
		r.notes = append(r.notes, "Setup: "+so.Note)
	}
	return key, am, direct, nil
}

// send makes one streamed call to t under the next request id; a stand-in
// answer marks the run as plumbing.
func (r *ttftRun) send(ctx context.Context, t targetSpec) (autoroute.Reply, string, error) {
	id := load.RequestID(r.nonce, r.seq)
	r.seq++
	b, err := load.NewBody(t.Dialect, t.Model, r.text, r.maxTokens, true)
	if err != nil {
		return autoroute.Reply{}, "", err
	}
	reply := autoroute.Do(ctx, r.client, arCall(t, b.For(id), "", ""))
	r.plumbing = r.plumbing || reply.StandIn
	return reply, id, nil
}

// warmUp sends -warm auto requests so every member gets a sample, and
// returns the chosen upstream: the one serving most of the second half.
func (r *ttftRun) warmUp(ctx context.Context, tr *autoroute.Tracker, autoT targetSpec, am string) (string, error) {
	count := map[string]int{}
	for i := 0; i < r.warm; i++ {
		reply, id, err := r.send(ctx, autoT)
		if err != nil {
			return "", err
		}
		if err := tr.Poll(ctx); err != nil {
			return "", err
		}
		if !reply.OK {
			return "", fmt.Errorf("autoroute ttft: warm request through %s failed: status %d %s", am, reply.Status, reply.Err)
		}
		if i >= r.warm/2 {
			count[tr.Served(id)]++
		}
	}
	return majority(count), nil
}

// measure alternates -samples streamed requests per arm, records each
// arm's TTFT repeat, and counts the measured auto requests served by an
// upstream other than chosen.
func (r *ttftRun) measure(ctx context.Context, tr *autoroute.Tracker, rep int, chosen string, autoT, directT targetSpec) error {
	var autoTTFT, directTTFT []float64
	var autoSent, directSent int
	var autoIDs []string
	for _, arm := range autoroute.Alternate([]string{"auto", "direct"}, r.samples, rep) {
		t := autoT
		if arm == "direct" {
			t = directT
		}
		reply, id, err := r.send(ctx, t)
		if err != nil {
			return err
		}
		if arm == "auto" {
			autoSent++
			autoIDs = append(autoIDs, id)
			if reply.OK {
				autoTTFT = append(autoTTFT, nsToMs(int64(reply.TTFT)))
			}
		} else {
			directSent++
			if reply.OK {
				directTTFT = append(directTTFT, nsToMs(int64(reply.TTFT)))
			}
		}
	}
	if err := tr.Poll(ctx); err != nil {
		return err
	}
	for _, id := range autoIDs {
		if tr.Served(id) != chosen {
			r.offChosen++
		}
	}
	r.reps = append(r.reps, autoroute.NewSampleRepeat("auto", rep, autoTTFT, autoSent), autoroute.NewSampleRepeat("direct", rep, directTTFT, directSent))
	return nil
}

// shift raises the chosen upstream's first-byte delay and keeps sending
// auto requests until -settle-k in a row are served elsewhere (or
// -max-shift is reached), adds the EWMA reference when -ewma-alpha is set,
// and restores the chosen upstream's base delay.
func (r *ttftRun) shift(ctx context.Context, tr *autoroute.Tracker, rep int, chosen string, autoT targetSpec) (autoroute.ShiftRepeat, error) {
	var cm autoroute.Mock
	for _, m := range r.ms {
		if m.Name == chosen {
			cm = m
		}
	}
	if err := cm.SetFirstByteDelay(ctx, r.client, r.raiseTo); err != nil {
		return autoroute.ShiftRepeat{}, err
	}
	sh := autoroute.ShiftRepeat{Repeat: rep, From: chosen, BaseDelayMs: nsToMs(int64(r.base[chosen])), RaisedDelayMs: nsToMs(int64(r.raiseTo))}
	for i := 0; i < r.maxShift; i++ {
		_, id, err := r.send(ctx, autoT)
		if err != nil {
			return autoroute.ShiftRepeat{}, err
		}
		if err := tr.Poll(ctx); err != nil {
			return autoroute.ShiftRepeat{}, err
		}
		sh.Served = append(sh.Served, tr.Served(id))
		if n, to, ok := autoroute.SwitchAfter(sh.Served, chosen, r.settleK); ok {
			sh.SwitchAfter, sh.To, sh.Switched = n, to, true
			break
		}
	}
	if !sh.Switched {
		sh.SwitchAfter = len(sh.Served)
	}
	if r.alpha > 0 {
		ref := autoroute.EWMASwitchReference(r.alpha, sh.BaseDelayMs, sh.RaisedDelayMs, r.fastestOtherMs(chosen))
		sh.Reference = &ref
	}
	if err := cm.SetFirstByteDelay(ctx, r.client, r.base[chosen]); err != nil {
		return autoroute.ShiftRepeat{}, err
	}
	return sh, nil
}

// fastestOtherMs is the lowest base first-byte delay, in ms, among the
// pool members other than chosen (-1 when there is none).
func (r *ttftRun) fastestOtherMs(chosen string) float64 {
	other := -1.0
	for _, m := range r.ms {
		if m.Name != chosen && (other < 0 || nsToMs(int64(r.base[m.Name])) < other) {
			other = nsToMs(int64(r.base[m.Name]))
		}
	}
	return other
}

func majority(count map[string]int) string {
	best, n := "", 0
	keys := make([]string, 0, len(count))
	for k := range count {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k != "" && count[k] > n {
			best, n = k, count[k]
		}
	}
	return best
}

// parseSkill reads "model=0.9,model2=0.6".
func parseSkill(s string) (map[string]float64, error) {
	out := map[string]float64{}
	for _, kv := range strings.Split(s, ",") {
		if strings.TrimSpace(kv) == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		f, err := strconv.ParseFloat(v, 64)
		if !ok || err != nil {
			return nil, fmt.Errorf("judge skill %q: want model=0.9", kv)
		}
		out[k] = f
	}
	return out, nil
}

// autorouteTask: T16 / D2.
func autorouteTask(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("autoroute task", flag.ContinueOnError)
	var c arCommon
	c.bind(fs, "D2")
	frontier := fs.String("frontier", "", "the always-frontier arm's model (a direct plan)")
	auto := fs.String("auto", "", "the auto arm's model (the auto policy's name)")
	taskSet := fs.String("taskset", "synthetic", "task-set adapter: synthetic (routerarena is not built: plan decision D-24)")
	tasks := fs.Int("tasks", 40, "synthetic: number of tasks")
	taskSeed := fs.Uint64("task-seed", 1, "synthetic: seed")
	hardShare := fs.Float64("hard-share", 0.5, "synthetic: share of hard tasks")
	judge := fs.String("judge", "scripted", "judge: scripted (difficulty < the serving model's skill)")
	skill := fs.String("judge-skill", "", "scripted judge: model=skill,... in [0,1]")
	prices := fs.String("prices", "", "JSON file {model: {in_per_mtok, out_per_mtok, cache_read_per_mtok, cache_write_per_mtok}}")
	costSource := fs.String("cost-source", "mock-log", "where attempts come from: mock-log (the mocks' logs, retries included), attempts-cmd, or reply (the client's view only: retries not observable)")
	var mocks stringsFlag
	fs.Var(&mocks, "mock", "name=a,url=http://...: a mock whose log is read for -cost-source mock-log; repeatable")
	attemptsCmd := fs.String("attempts-cmd", "", "for -cost-source attempts-cmd: a shell command printing a JSON array of attempts for the ids in $GWBENCH_IDS_FILE")
	classifierUSD := fs.Float64("classifier-usd", 0, "the router's classifier cost per auto request (0: no model in the loop)")
	gatewayUSD := fs.Float64("gateway-usd", 0, "the gateway's own cost per request, both arms (0: not modelled)")
	repeats := fs.Int("repeats", 5, "repeats over the task set (plan: >= 5)")
	maxTokens := fs.Int("max-tokens", 64, "max output tokens")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if c.gateway == "" || *frontier == "" || *auto == "" || *prices == "" {
		return errors.New("autoroute task: give -gateway, -frontier, -auto and -prices")
	}
	ts, err := taskSetFor(*taskSet, *tasks, *taskSeed, *hardShare)
	if err != nil {
		return err
	}
	j, err := taskJudgeFor(*judge, *skill)
	if err != nil {
		return err
	}
	pt, err := loadPriceTable(*prices)
	if err != nil {
		return err
	}
	var ms []autoroute.Mock
	for _, s := range mocks {
		m, err := parseMock(s)
		if err != nil {
			return err
		}
		ms = append(ms, m)
	}
	if err := checkCostSource(*costSource, len(ms), *attemptsCmd); err != nil {
		return err
	}
	list, err := ts.Tasks()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	key, notes, err := taskSetupKey(ctx, &c)
	if err != nil {
		return err
	}
	run := &taskRun{
		c: &c, list: list, judge: j, prices: pt, ms: ms,
		arms: map[string]targetSpec{"always-frontier": c.target("always-frontier", *frontier, key, nil), "auto": c.target("auto", *auto, key, nil)},
		over: map[string]autoroute.Overheads{
			"always-frontier": {GatewayUSDPerRequest: *gatewayUSD},
			"auto":            {ClassifierUSDPerRequest: *classifierUSD, GatewayUSDPerRequest: *gatewayUSD},
		},
		costSource: *costSource, attemptsCmd: *attemptsCmd, maxTokens: *maxTokens,
		client: autoroute.NewClient(8), stdout: stdout,
		nonce:    uint32(time.Now().UnixNano()%90000) + 10000,
		plumbing: ts.Name() != autoroute.RouterArenaName || *judge == "scripted",
	}
	for rep := 1; rep <= *repeats; rep++ {
		if err := run.repeat(ctx, rep); err != nil {
			return err
		}
	}
	if run.noLog > 0 {
		notes = append(notes, fmt.Sprintf("%d request(s) had no attempt in the cost source and were priced from the client's view", run.noLog))
	}
	rows := run.rows
	res := autoroute.TaskResult{
		Cell: c.name, TaskSet: ts.Name(), Licence: ts.Licence(), Judge: j.Name(), Tasks: len(list), Repeats: *repeats,
		CostSource: *costSource, Overheads: run.over["auto"],
		Frontier: autoroute.Totals("always-frontier", rows), Auto: autoroute.Totals("auto", rows),
	}
	res.Verdict = autoroute.PassRule(ts.Name(), res.Frontier, res.Auto)
	if d := autoroute.RepeatDeviation(*repeats); d != "" {
		res.Deviations = append(res.Deviations, d)
	}
	meta := c.meta(run.plumbing, notes...)
	label := "D2 (internal); " + autoroute.T16Scope
	title := fmt.Sprintf("gwbench autoroute %s: cost per successful task (T16 / D2 harness)", c.name)
	if err := writeArOutputs(c.out, c.name, arDoc{Cell: c.name, Meta: meta, Host: hostFacts(), Label: label, Body: res}, func(w io.Writer) {
		autoroute.WriteTask(w, title, res, meta)
	}); err != nil {
		return err
	}
	if err := writeTaskRows(filepath.Join(c.out, "autoroute-"+c.name+"-rows.jsonl"), rows); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "autoroute task: pass=%v (t16=%v) -> %s (plumbing=%v)\n", res.Verdict.Pass, res.Verdict.T16, filepath.Join(c.out, "autoroute-"+c.name+".md"), run.plumbing)
	return nil
}

// taskSetFor builds the -taskset adapter; only synthetic is built.
func taskSetFor(name string, tasks int, seed uint64, hardShare float64) (autoroute.TaskSet, error) {
	switch name {
	case "synthetic":
		return autoroute.Synthetic{N: tasks, Seed: seed, HardShare: hardShare}, nil
	case autoroute.RouterArenaName:
		return nil, errors.New("autoroute task: the RouterArena adapter is not built; plan decision D-24 (RouterArena licence) is not taken and nothing is downloaded")
	default:
		return nil, fmt.Errorf("autoroute task: unknown -taskset %q", name)
	}
}

// taskJudgeFor builds the -judge; only the scripted judge (from
// -judge-skill) is built.
func taskJudgeFor(judge, skill string) (autoroute.Judge, error) {
	switch judge {
	case "scripted":
		sk, err := parseSkill(skill)
		if err != nil {
			return nil, err
		}
		if len(sk) == 0 {
			return nil, errors.New("autoroute task: the scripted judge needs -judge-skill")
		}
		return autoroute.ScriptedJudge{Skill: sk}, nil
	default:
		return nil, fmt.Errorf("autoroute task: unknown -judge %q (scripted; a real judge waits on D-22 and D-24)", judge)
	}
}

// loadPriceTable reads the -prices JSON file.
func loadPriceTable(path string) (autoroute.PriceTable, error) {
	pf, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	pt, err := autoroute.LoadPrices(pf)
	_ = pf.Close()
	if err != nil {
		return nil, err
	}
	return pt, nil
}

// checkCostSource validates -cost-source against what it needs: mock-log
// needs a -mock, attempts-cmd needs -attempts-cmd, reply needs nothing.
func checkCostSource(costSource string, mocks int, attemptsCmd string) error {
	switch costSource {
	case "mock-log":
		if mocks == 0 {
			return errors.New("autoroute task: -cost-source mock-log needs -mock")
		}
	case "attempts-cmd":
		if attemptsCmd == "" {
			return errors.New("autoroute task: -cost-source attempts-cmd needs -attempts-cmd")
		}
	case "reply":
	default:
		return fmt.Errorf("autoroute task: unknown -cost-source %q", costSource)
	}
	return nil
}

// taskSetupKey runs -setup-cmd when given and returns its key and, when it
// printed one, its note.
func taskSetupKey(ctx context.Context, c *arCommon) (string, []string, error) {
	if c.setup == "" {
		return "", nil, nil
	}
	var so struct {
		Key  string `json:"key"`
		Note string `json:"note"`
	}
	if err := runJSONCmd(ctx, c.setup, []string{"GWBENCH_CELL=" + c.name}, &so); err != nil {
		return "", nil, fmt.Errorf("autoroute task: setup: %w", err)
	}
	var notes []string
	if so.Note != "" {
		notes = append(notes, "Setup: "+so.Note)
	}
	return so.Key, notes, nil
}

// writeTaskRows writes every task row as one JSON line.
func writeTaskRows(path string, rows []autoroute.TaskRow) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	for _, r := range rows {
		_ = enc.Encode(r)
	}
	return f.Close()
}

// taskRun holds one T16/D2 run's inputs and the state shared across its
// repeats: the request ids, whether a stand-in answered, the count of
// requests priced from the client's view, and the accumulated rows.
type taskRun struct {
	c                       *arCommon
	list                    []autoroute.Task
	judge                   autoroute.Judge
	prices                  autoroute.PriceTable
	ms                      []autoroute.Mock
	arms                    map[string]targetSpec
	over                    map[string]autoroute.Overheads
	costSource, attemptsCmd string
	maxTokens               int
	client                  *http.Client
	stdout                  io.Writer
	nonce                   uint32
	seq                     int
	plumbing                bool
	noLog                   int
	rows                    []autoroute.TaskRow
}

// taskPending is one sent request waiting to be priced.
type taskPending struct {
	row   autoroute.TaskRow
	id    string
	reply autoroute.Reply
}

// repeat runs one pass over the task set: send every task to both arms,
// read the attempts from the cost source, price and keep the rows.
func (run *taskRun) repeat(ctx context.Context, rep int) error {
	var tr *autoroute.Tracker
	if run.costSource == "mock-log" {
		var err error
		if tr, err = autoroute.NewTracker(ctx, run.client, run.ms); err != nil {
			return err
		}
	}
	batch, err := run.sendBatch(ctx, rep)
	if err != nil {
		return err
	}
	attempts, err := run.attemptsFor(ctx, rep, tr, batch)
	if err != nil {
		return err
	}
	run.account(batch, attempts)
	run.nonce++
	run.seq = 0
	ft, at := autoroute.Totals("always-frontier", rowsOf(run.rows, rep)), autoroute.Totals("auto", rowsOf(run.rows, rep))
	fmt.Fprintf(run.stdout, "%s rep%d: always-frontier %d/%d $%.6f, auto %d/%d $%.6f\n", run.c.name, rep, ft.Passes, ft.Tasks, ft.Cost.TotalUSD, at.Passes, at.Tasks, at.Cost.TotalUSD)
	return nil
}

// sendBatch sends every task to both arms (the arm order rotated per task
// and repeat) and judges each reply.
func (run *taskRun) sendBatch(ctx context.Context, rep int) ([]taskPending, error) {
	var batch []taskPending
	for i, t := range run.list {
		for _, arm := range autoroute.Order([]string{"always-frontier", "auto"}, rep+i) {
			tgt := run.arms[arm]
			id := load.RequestID(run.nonce, run.seq)
			run.seq++
			b, err := load.NewBody(tgt.Dialect, tgt.Model, t.Prompt, run.maxTokens, false)
			if err != nil {
				return nil, err
			}
			cctx, cancel := context.WithTimeout(ctx, run.c.timeout)
			r := autoroute.Do(cctx, run.client, arCall(tgt, b.For(id), "", ""))
			cancel()
			run.plumbing = run.plumbing || r.StandIn
			batch = append(batch, taskPending{id: id, reply: r, row: autoroute.TaskRow{
				Repeat: rep, Arm: arm, TaskID: t.ID, Category: t.Category, Model: r.Model, Status: r.Status,
				Pass: run.judge.Pass(t, autoroute.Answer{Model: r.Model, Status: r.Status, OK: r.OK}),
			}})
		}
	}
	return batch, nil
}

// attemptsFor reads each batch request's upstream attempts from the cost
// source: the mocks' logs, or -attempts-cmd; the reply source reads none.
func (run *taskRun) attemptsFor(ctx context.Context, rep int, tr *autoroute.Tracker, batch []taskPending) (map[string][]autoroute.Attempt, error) {
	attempts := map[string][]autoroute.Attempt{}
	switch run.costSource {
	case "mock-log":
		if err := tr.Poll(ctx); err != nil {
			return nil, err
		}
		for _, pnd := range batch {
			var final *autoroute.Usage
			if pnd.reply.OK && pnd.reply.UsageSeen {
				u := pnd.reply.Usage
				final = &u
			}
			attempts[pnd.id] = autoroute.AttemptsFromMock(tr.Entries(pnd.id), final)
		}
	case "attempts-cmd":
		as, err := run.runAttemptsCmd(ctx, rep, batch)
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			attempts[a.ID] = append(attempts[a.ID], a)
		}
	}
	return attempts, nil
}

// runAttemptsCmd writes the batch's request ids to a file under -out and
// runs -attempts-cmd on it ($GWBENCH_IDS_FILE), returning its attempts.
func (run *taskRun) runAttemptsCmd(ctx context.Context, rep int, batch []taskPending) ([]autoroute.Attempt, error) {
	ids := make([]string, len(batch))
	for i, pnd := range batch {
		ids[i] = pnd.id
	}
	f := filepath.Join(run.c.out, fmt.Sprintf("autoroute-%s-ids-rep%d.txt", run.c.name, rep))
	if err := os.MkdirAll(run.c.out, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(f, []byte(strings.Join(ids, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	var as []autoroute.Attempt
	if err := runJSONCmd(ctx, run.attemptsCmd, []string{"GWBENCH_IDS_FILE=" + f}, &as); err != nil {
		return nil, fmt.Errorf("autoroute task: attempts-cmd: %w", err)
	}
	return as, nil
}

// account prices each batch request from its attempts, or from the
// client's view when the cost source had none for a successful reply
// (counted unless the cost source is the reply itself), and keeps its row.
func (run *taskRun) account(batch []taskPending, attempts map[string][]autoroute.Attempt) {
	for _, pnd := range batch {
		as := attempts[pnd.id]
		if len(as) == 0 && pnd.reply.OK {
			if run.costSource != "reply" {
				run.noLog++
			}
			as = []autoroute.Attempt{{ID: pnd.id, Model: pnd.reply.Model, Usage: pnd.reply.Usage, Status: pnd.reply.Status, Billed: true, Final: true}}
		}
		pnd.row.Cost = autoroute.Account(as, run.prices, run.over[pnd.row.Arm])
		run.rows = append(run.rows, pnd.row)
	}
}

func rowsOf(rows []autoroute.TaskRow, rep int) []autoroute.TaskRow {
	var out []autoroute.TaskRow
	for _, r := range rows {
		if r.Repeat == rep {
			out = append(out, r)
		}
	}
	return out
}

// autorouteStandIn serves the loopback stand-in gateway (plumbing only).
func autorouteStandIn(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("autoroute standin", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:18190", "loopback address to serve on")
	cfgPath := fs.String("config", "", "stand-in config JSON (upstreams, routes, families)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return errors.New("autoroute standin: give -config")
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("autoroute standin: %s is not a loopback address (the stand-in is plumbing only)", *listen)
	}
	b, err := os.ReadFile(*cfgPath)
	if err != nil {
		return err
	}
	var cfg autoroute.StandInConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return fmt.Errorf("autoroute standin: config: %w", err)
	}
	si, err := autoroute.NewStandIn(cfg)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "gwbench autoroute stand-in on %s (PLUMBING ONLY: not a gateway; never benchmark it) routes=%s\n", ln.Addr(), strings.Join(si.Routes(), ","))
	srv := &http.Server{Handler: si, ReadHeaderTimeout: 10 * time.Second}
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
