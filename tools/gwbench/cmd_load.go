package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
	"github.com/marmutapp/superbased-observer/tools/gwbench/sut"
	"github.com/marmutapp/superbased-observer/tools/gwbench/timeline"
)

// stringsFlag is a repeatable string flag.
type stringsFlag []string

func (s *stringsFlag) String() string     { return strings.Join(*s, " ") }
func (s *stringsFlag) Set(v string) error { *s = append(*s, v); return nil }

// targetSpec is a parsed -target value.
type targetSpec struct {
	load.Target
	Container string
}

// parseTarget reads "name=x,url=...,dialect=openai-chat,model=m,key-env=VAR,
// keys-file=path,key-header=Authorization,hosts=a|b,container=c,insecure=1,
// header=K:V". Keys come only from an environment variable (comma-separated)
// or a file (one per line), never from the flag itself, so they stay out of
// shell history and results.
func parseTarget(spec string, getenv func(string) string) (targetSpec, error) {
	var t targetSpec
	t.Dialect = timeline.OpenAIChat
	var keys, hosts []string
	for _, kv := range strings.Split(spec, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return t, fmt.Errorf("target %q: %q is not key=value", spec, kv)
		}
		switch k {
		case "name":
			t.Name = v
		case "url":
			t.URL = v
		case "dialect":
			t.Dialect = timeline.Dialect(v)
		case "model":
			t.Model = v
		case "key-env":
			for _, x := range strings.Split(getenv(v), ",") {
				if x = strings.TrimSpace(x); x != "" {
					keys = append(keys, x)
				}
			}
			if len(keys) == 0 {
				return t, fmt.Errorf("target %s: environment variable %s is empty", t.Name, v)
			}
		case "keys-file":
			b, err := os.ReadFile(v)
			if err != nil {
				return t, err
			}
			for _, x := range strings.Split(string(b), "\n") {
				if x = strings.TrimSpace(x); x != "" {
					keys = append(keys, x)
				}
			}
		case "hosts":
			hosts = strings.Split(v, "|")
		case "key-header":
			t.KeyHeader = v
		case "container":
			t.Container = v
		case "insecure":
			t.InsecureTLS = v == "1" || v == "true"
		case "header":
			hk, hv, _ := strings.Cut(v, ":")
			if t.Headers == nil {
				t.Headers = map[string]string{}
			}
			t.Headers[hk] = hv
		default:
			return t, fmt.Errorf("target %q: unknown field %q", spec, k)
		}
	}
	if t.Name == "" || t.URL == "" {
		return t, fmt.Errorf("target %q: name and url are required", spec)
	}
	n := len(keys)
	if len(hosts) > n {
		n = len(hosts)
	}
	for i := 0; i < n; i++ {
		var id load.Identity
		if len(keys) > 0 {
			id.Key = keys[i%len(keys)]
		}
		if len(hosts) > 0 {
			id.Host = hosts[i%len(hosts)]
		}
		t.Identities = append(t.Identities, id)
	}
	return t, nil
}

// repeatFile is what load writes per repeat: the result plus the SUT usage.
type repeatFile struct {
	Result   *load.Result `json:"result"`
	SUT      *sut.Usage   `json:"sut,omitempty"`
	SUTParts []sut.Usage  `json:"sut_parts,omitempty"`
	Host     HostFacts    `json:"host"`
	Label    string       `json:"label,omitempty"`
}

func runLoad(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("load", flag.ContinueOnError)
	var targets stringsFlag
	fs.Var(&targets, "target", "a system under test (repeatable; run interleaved A,B,A,B per repeat); see parseTarget")
	out := fs.String("out", "gwbench-out", "output directory")
	cellName := fs.String("cell", "A1", "cell name (the matrix id: A1, B1, ...)")
	label := fs.String("label", "", "free-text label stamped on every result (e.g. 'nocap (no-cap governed)')")
	prompt := fs.String("prompt", "1k", "fixture prompt size: 200, 1k, 2k, 20k, 100k, 518kb")
	stream := fs.Bool("stream", false, "stream the response")
	maxTokens := fs.Int("max-tokens", 256, "max output tokens (the plan fixes 256)")
	arrival := fs.String("arrival", "constant", "constant or poisson")
	rates := fs.String("rates", "100", "comma-separated offered rates (rps), one cell each (open loop)")
	conc := fs.String("concurrency", "", "comma-separated closed-loop concurrencies (replaces -rates; labelled closed_loop)")
	warmup := fs.Duration("warmup", 60*time.Second, "warm-up per repeat, discarded (plan: 60s)")
	duration := fs.Duration("duration", 5*time.Minute, "measured run per repeat (plan: >= 5m)")
	timeout := fs.Duration("timeout", 120*time.Second, "per-request timeout")
	conns := fs.Int("conns", 0, "connection pool size (0 = 256 or the concurrency)")
	keepAlive := fs.Bool("keepalive", true, "HTTP keep-alive (plan: on)")
	repeats := fs.Int("repeats", 5, "repeats per cell (plan: >= 5)")
	seed := fs.Uint64("seed", 1, "schedule seed")
	readDelay := fs.Duration("read-delay", 0, "slow-consumer client: sleep after every read")
	raw := fs.Bool("raw", true, "write per-request JSONL (gzipped)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("load: give at least one -target")
	}
	var specs []targetSpec
	for _, s := range targets {
		t, err := parseTarget(s, os.Getenv)
		if err != nil {
			return err
		}
		specs = append(specs, t)
	}
	type level struct {
		rate float64
		conc int
	}
	var levels []level
	if *conc != "" {
		for _, c := range strings.Split(*conc, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(c))
			if err != nil || n <= 0 {
				return fmt.Errorf("load: bad concurrency %q", c)
			}
			levels = append(levels, level{conc: n})
		}
	} else {
		for _, r := range strings.Split(*rates, ",") {
			f, err := strconv.ParseFloat(strings.TrimSpace(r), 64)
			if err != nil || f <= 0 {
				return fmt.Errorf("load: bad rate %q", r)
			}
			levels = append(levels, level{rate: f})
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	host := hostFacts()
	nonce := uint32(time.Now().UnixNano() % 100000)
	for _, lv := range levels {
		cell := load.Cell{
			Prompt: *prompt, Stream: *stream, MaxTokens: *maxTokens, Arrival: load.Arrival(*arrival),
			Rate: lv.rate, Concurrency: lv.conc, Warmup: *warmup, Duration: *duration, Timeout: *timeout,
			Conns: *conns, KeepAlive: *keepAlive, Seed: *seed, ReadDelay: *readDelay,
		}
		if cell.Conns == 0 && lv.conc > 0 {
			cell.Conns = lv.conc
		}
		mode := "nonstream"
		if *stream {
			mode = "stream"
		}
		shape := fmt.Sprintf("r%g", lv.rate)
		if lv.conc > 0 {
			shape = fmt.Sprintf("c%d", lv.conc)
		}
		cell.Name = fmt.Sprintf("%s-%s-%s-%s", *cellName, *prompt, mode, shape)
		for rep := 1; rep <= *repeats; rep++ {
			for _, t := range specs {
				dir := filepath.Join(*out, cell.Name, t.Name)
				if err := os.MkdirAll(dir, 0o755); err != nil {
					return err
				}
				o := load.Options{Repeat: rep, Nonce: nonce}
				nonce++
				if *raw {
					o.RawPath = filepath.Join(dir, fmt.Sprintf("rep%d.jsonl.gz", rep))
				}
				stopW := make(chan struct{})
				var watchers []chan sut.Usage
				for _, cname := range strings.Split(t.Container, "|") {
					if cname == "" {
						continue
					}
					id, err := containerID(cname)
					if err != nil {
						fmt.Fprintln(stderr, "load: sut:", err)
						continue
					}
					r, err := sut.Open("/sys/fs/cgroup", id)
					if err != nil {
						fmt.Fprintln(stderr, "load: sut:", err)
						continue
					}
					ch := make(chan sut.Usage, 1)
					watchers = append(watchers, ch)
					go func(name string, r *sut.Reader) { ch <- r.Watch(name, time.Second, stopW) }(cname, r)
				}
				res, err := load.Run(ctx, t.Target, cell, o)
				close(stopW)
				rf := repeatFile{Result: res, Host: host, Label: *label}
				for _, ch := range watchers {
					rf.SUTParts = append(rf.SUTParts, <-ch)
				}
				if len(rf.SUTParts) > 0 {
					c := sut.Combine(rf.SUTParts)
					rf.SUT = &c
				}
				if res != nil {
					if werr := writeJSON(filepath.Join(dir, fmt.Sprintf("rep%d.json", rep)), rf); werr != nil {
						return werr
					}
					fmt.Fprintf(stdout, "%s %s rep%d: sent %d ok %d errors %v p50 %v p99 %v ttft p99 %v skew p99 %v valid=%v\n",
						cell.Name, t.Name, rep, res.Sent, res.OK, res.Errors,
						time.Duration(res.Total.Percentile(50)), time.Duration(res.Total.Percentile(99)),
						time.Duration(res.TTFT.Percentile(99)), time.Duration(res.Skew.Percentile(99)), res.Valid)
				}
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func containerID(name string) (string, error) {
	out, err := exec.Command("docker", "inspect", "-f", "{{.Id}}", name).Output()
	if err != nil {
		return "", fmt.Errorf("docker inspect %s: %w", name, err)
	}
	return strings.TrimSpace(string(out)), nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
