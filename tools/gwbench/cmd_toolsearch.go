package main

import (
	"context"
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

	"github.com/marmutapp/superbased-observer/tools/gwbench/toolsearch"
)

// runToolSearch: `gwbench toolsearch offline|live|generate` (test T17, cell
// D3).
func runToolSearch(args []string, stdout, stderr io.Writer) error {
	verb := ""
	if len(args) > 0 {
		verb = args[0]
	}
	switch verb {
	case "offline":
		return toolSearchOffline(args[1:], stdout)
	case "live":
		return toolSearchLive(args[1:], stdout, os.Getenv, nil)
	case "generate":
		return toolSearchGenerate(args[1:], stdout)
	}
	fmt.Fprintln(stderr, "usage: gwbench toolsearch offline [--fixture path] [--out dir] [--sizes 10,100,500,508]")
	fmt.Fprintln(stderr, "       gwbench toolsearch live --mcp [mode=]URL ... --token-env NAME [--query q ...] [--k 5] [--out dir]")
	fmt.Fprintln(stderr, "       gwbench toolsearch generate [--out path] [--tools 508] [--seed N]")
	return fmt.Errorf("toolsearch: unknown verb %q (offline, live, generate)", verb)
}

// toolSearchOffline counts schema tokens per turn at each size, prints the
// table and writes results.json and trace.json to --out.
func toolSearchOffline(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("toolsearch offline", flag.ContinueOnError)
	fixturePath := fs.String("fixture", "", "a tools_json array of descriptors (default: the committed 508-tool synthetic fixture)")
	outDir := fs.String("out", filepath.Join("gwbench-out", "toolsearch"), "output directory for results.json and trace.json")
	sizes := fs.String("sizes", "10,100,500,508", "catalogue sizes (the first N tools of the fixture)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fixture, name := toolsearch.Catalog508(), toolsearch.FixtureName
	if *fixturePath != "" {
		b, err := os.ReadFile(*fixturePath)
		if err != nil {
			return fmt.Errorf("toolsearch offline: %w", err)
		}
		fixture, name = b, filepath.Base(*fixturePath)
	}
	ns, err := parseSizes(*sizes)
	if err != nil {
		return err
	}
	res, tr, err := toolsearch.Offline(fixture, name, ns)
	if err != nil {
		return err
	}
	toolsearch.WriteTable(stdout, res)
	if *outDir == "" {
		return nil
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	for file, v := range map[string]any{"results.json": res, "trace.json": tr} {
		b, err := toolsearch.MarshalIndent(v)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*outDir, file), b, 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "wrote %s and %s\n", filepath.Join(*outDir, "results.json"), filepath.Join(*outDir, "trace.json"))
	return nil
}

// toolSearchLive measures a running MCP policy front. The bearer token comes
// from the environment variable --token-env names and is never printed.
func toolSearchLive(args []string, stdout io.Writer, getenv func(string) string, client *http.Client) error {
	fs := flag.NewFlagSet("toolsearch live", flag.ContinueOnError)
	var targets, queries stringsFlag
	fs.Var(&targets, "mcp", "an MCP endpoint, '[full|search|code=]URL' (repeatable; no mode = inferred from tools/list)")
	tokenEnv := fs.String("token-env", "", "the environment variable holding the bearer token (required; the token is never printed)")
	fs.Var(&queries, "query", "a search_tools query (repeatable; default: a fixed generic set)")
	k := fs.Int("k", toolsearch.DefaultK, "hits per search_tools call (1..20)")
	outDir := fs.String("out", "", "write live.json here (default: none)")
	timeout := fs.Duration("timeout", 60*time.Second, "the whole run's deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg := toolsearch.LiveConfig{TokenEnv: *tokenEnv, Getenv: getenv, Queries: queries, K: *k, Client: client}
	for _, t := range targets {
		lt, err := parseLiveTarget(t)
		if err != nil {
			return err
		}
		cfg.Targets = append(cfg.Targets, lt)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	res, err := toolsearch.Live(ctx, cfg)
	if err != nil {
		return err
	}
	toolsearch.WriteLiveTable(stdout, res)
	if *outDir == "" {
		return nil
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	b, err := toolsearch.MarshalIndent(res)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(*outDir, "live.json"), b, 0o600)
}

// toolSearchGenerate writes the deterministic synthetic catalogue.
func toolSearchGenerate(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("toolsearch generate", flag.ContinueOnError)
	out := fs.String("out", "", "write the catalogue here (default: stdout)")
	n := fs.Int("tools", toolsearch.GeneratorTools, "how many descriptors")
	seed := fs.Uint64("seed", toolsearch.GeneratorSeed, "the generator seed")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *n <= 0 || *n > 10000 {
		return fmt.Errorf("toolsearch generate: --tools %d out of range 1..10000", *n)
	}
	b, err := toolsearch.Generate(*seed, *n)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err := stdout.Write(b)
		return err
	}
	if err := os.WriteFile(*out, b, 0o600); err != nil {
		return err
	}
	total, err := toolsearch.CatalogTokensJSON(b)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s: %d tools, %d schema tokens (%s)\n", *out, *n, total, toolsearch.TokenizerVersion)
	return nil
}

// parseSizes reads "10,100,500,508".
func parseSizes(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		n, err := strconv.Atoi(f)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("toolsearch: size %q is not a positive integer", f)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, errors.New("toolsearch: no sizes")
	}
	return out, nil
}

// parseLiveTarget reads "[mode=]URL".
func parseLiveTarget(s string) (toolsearch.LiveTarget, error) {
	for _, mode := range []string{toolsearch.ModeFull, toolsearch.ModeSearch, toolsearch.ModeCode} {
		if u, ok := strings.CutPrefix(s, mode+"="); ok {
			return toolsearch.LiveTarget{Mode: mode, URL: u}, validLiveURL(u)
		}
	}
	return toolsearch.LiveTarget{URL: s}, validLiveURL(s)
}

func validLiveURL(u string) error {
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return fmt.Errorf("toolsearch live: --mcp %q is not an http(s) URL (use [full|search|code=]URL)", u)
	}
	return nil
}
