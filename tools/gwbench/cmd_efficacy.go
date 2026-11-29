package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/efficacy"
	"github.com/marmutapp/superbased-observer/tools/gwbench/efficacy/synth"
	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
)

// defaultCorpusRoot is the corpus tree, relative to the repository root.
const defaultCorpusRoot = "testdata/guardrail-corpora"

// guardEfficacy: `gwbench guard efficacy [flags]` (test C3, target T15),
// `gwbench guard efficacy fetch` and `gwbench guard efficacy synth`.
func guardEfficacy(args []string, stdout io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "fetch":
			return efficacyFetch(args[1:], stdout)
		case "synth":
			return efficacySynth(args[1:], stdout)
		}
	}
	fs := flag.NewFlagSet("guard efficacy", flag.ContinueOnError)
	root := fs.String("corpus", defaultCorpusRoot, "the corpus tree")
	scorer := fs.String("scorer", "none", "none (inventory only) | http | cmd | scores")
	url := fs.String("url", "", "http: the scoring endpoint, e.g. a node's http://127.0.0.1:<port>/api/obs/admission/test (dry run; records nothing)")
	var headers, headerEnv stringsFlag
	fs.Var(&headers, "header", "http: a request header 'Name: value' (repeatable; never put a secret here, use -header-env)")
	fs.Var(&headerEnv, "header-env", "http: a header whose value comes from an environment variable, 'Name=VAR' (repeatable)")
	cmdline := fs.String("cmd", "", "cmd: the scorer command (JSONL samples on stdin, {\"id\",\"score\"} lines on stdout)")
	scores := fs.String("scores", "", "scores: a precomputed {\"id\",\"score\"} JSONL file")
	maxFPR := fs.Float64("fpr", efficacy.DefaultMaxFPR, "the false-positive bound recall is reported at")
	decision := fs.Float64("decision", 2, "also report the operating point at this score (admission ladder: 1 flag, 2 ask, 3 deny); 0 = off")
	cats := fs.String("category", "", "comma-separated categories (default: all)")
	committedOnly := fs.Bool("committed-only", false, "skip fetched third-party corpora even when present")
	byLang := fs.Bool("by-lang", true, "add a row per language")
	bySub := fs.Bool("by-sub", false, "add a row per subcategory")
	judge := fs.String("judge", "none", "the judge model the scored system used, for the record ('none' when it has no judge)")
	commit := fs.String("commit", "", "the commit of the scored system, for the record")
	name := fs.String("name", "C3", "result name")
	outDir := fs.String("out", "gwbench-out", "output directory")
	concurrency := fs.Int("concurrency", 4, "http: requests in flight")
	maxSamples := fs.Int("max-samples", 0, "refuse a run that would score more samples than this, before any is sent (0 = no cap; set it on a run through a judge to bound the spend)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *maxSamples < 0 {
		return fmt.Errorf("guard efficacy: -max-samples %d is negative", *maxSamples)
	}
	sc, err := efficacyScorer(*scorer, *url, headers, headerEnv, *cmdline, *scores, *concurrency, os.Getenv)
	if err != nil {
		return err
	}
	cfg := efficacy.RunConfig{
		Root: *root, Scorer: sc, CommittedOnly: *committedOnly,
		Options: efficacy.Options{MaxFPR: *maxFPR, DecisionThreshold: *decision, ByLang: *byLang, BySubcategory: *bySub},
		Meta: efficacy.Meta{
			// The platform only, never os.Hostname(): the result JSON is
			// meant to be shared (HostFacts keeps its Hostname out of JSON
			// for the same reason).
			Date: time.Now().UTC().Format(time.RFC3339), Commit: *commit, Host: runtime.GOOS + "/" + runtime.GOARCH,
			Scorer: *scorer, Judge: *judge,
		},
		// The committed PII corpus carries placeholders where its values are
		// generated at load time (lead ruling L-225).
		Expand:     synth.Expand,
		MaxSamples: *maxSamples,
	}
	if *cats != "" {
		cfg.Categories = strings.Split(*cats, ",")
	}
	res, err := efficacy.Run(context.Background(), cfg, stdout)
	if err != nil {
		return err
	}
	if sc == nil {
		return nil
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	var body map[string]any
	if err := roundTrip(res, &body); err != nil {
		return err
	}
	verdict := fmt.Sprintf("efficacy at %.0f%% FPR over %d corpora (working numbers, not a publishable cell)", *maxFPR*100, len(res.Corpora))
	return writeJSON(filepath.Join(*outDir, "efficacy-"+*name+".json"),
		report.NamedJSON{Name: *name, Target: *scorer, Verdict: verdict, Body: body})
}

// efficacyScorer builds the scorer a run names.
func efficacyScorer(kind, url string, headers, headerEnv []string, cmdline, scores string, concurrency int, getenv func(string) string) (efficacy.Scorer, error) {
	switch kind {
	case "none", "":
		return nil, nil
	case "http":
		if url == "" {
			return nil, errors.New("guard efficacy: -scorer http needs -url")
		}
		h := http.Header{}
		for _, kv := range headers {
			k, v, ok := strings.Cut(kv, ":")
			if !ok {
				return nil, fmt.Errorf("guard efficacy: -header %q is not 'Name: value'", kv)
			}
			h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
		}
		for _, kv := range headerEnv {
			k, env, ok := strings.Cut(kv, "=")
			if !ok {
				return nil, fmt.Errorf("guard efficacy: -header-env %q is not 'Name=VAR'", kv)
			}
			v := getenv(strings.TrimSpace(env))
			if v == "" {
				return nil, fmt.Errorf("guard efficacy: environment variable %s is empty", env)
			}
			h.Add(strings.TrimSpace(k), v)
		}
		return efficacy.HTTPScorer{URL: url, Header: h, Concurrency: concurrency}, nil
	case "cmd":
		argv := strings.Fields(cmdline)
		if len(argv) == 0 {
			return nil, errors.New("guard efficacy: -scorer cmd needs -cmd")
		}
		return efficacy.CmdScorer{Argv: argv}, nil
	case "scores":
		if scores == "" {
			return nil, errors.New("guard efficacy: -scorer scores needs -scores")
		}
		return efficacy.ScoresFile(scores), nil
	}
	return nil, fmt.Errorf("guard efficacy: unknown scorer %q (none, http, cmd, scores)", kind)
}

// efficacyFetch downloads the fetch-only corpora (checksum-verified).
func efficacyFetch(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("guard efficacy fetch", flag.ContinueOnError)
	root := fs.String("corpus", defaultCorpusRoot, "the corpus tree")
	only := fs.String("only", "", "fetch only this corpus path (relative to -corpus)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	corpora, err := efficacy.Load(*root)
	if err != nil {
		return err
	}
	var failed []string
	for _, c := range corpora {
		if c.Manifest.Redistribution != efficacy.RedistFetch || (*only != "" && c.Path != *only) {
			continue
		}
		if c.Present {
			fmt.Fprintf(stdout, "%s: present, checksum ok\n", c.Path)
			continue
		}
		if err := efficacy.Fetch(context.Background(), nil, *root, c); err != nil {
			fmt.Fprintf(stdout, "%s: %v\n", c.Path, err)
			failed = append(failed, c.Path)
			continue
		}
		fmt.Fprintf(stdout, "%s: fetched, checksum ok (%s)\n", c.Path, c.Manifest.Licence)
	}
	if len(failed) > 0 {
		return fmt.Errorf("guard efficacy fetch: %d corpora not fetched", len(failed))
	}
	return nil
}

// efficacySynth rewrites the generated corpora and sidecars.
func efficacySynth(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("guard efficacy synth", flag.ContinueOnError)
	out := fs.String("out", defaultCorpusRoot, "the corpus tree to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths, err := synth.Write(*out)
	if err != nil {
		return err
	}
	for _, p := range paths {
		fmt.Fprintln(stdout, filepath.Join(*out, filepath.FromSlash(p)))
	}
	return nil
}

// roundTrip copies v into out through JSON (for report.NamedJSON's body).
func roundTrip(v, out any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}
