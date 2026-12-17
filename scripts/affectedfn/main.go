package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secaffected"
)

const usage = `affectedfn: from an advisory id to a reviewed affected-functions record.

  affectedfn prepare     -work DIR -eco npm|PyPI [-osv-zip FILE] ID...
  affectedfn decide      -work DIR [ID...]
  affectedfn review      -work DIR -side a|b|c -endpoint URL -model NAME -key-env NAME [-max N]
  affectedfn review-cost -work DIR -packet ID.SIDE -seconds N [-input-tokens N] [-output-tokens N]
  affectedfn report      -work DIR [ID...]
  affectedfn feed        -work DIR -out FILE
  affectedfn check       -dir DIR -pub BASE64
  affectedfn inspect     -work DIR -id ID [-file PATH | -show PATH | -dump NEWDIR]
  affectedfn queue init   -work DIR -eco npm|PyPI -names FILE -osv-zip FILE [-top 5000] [-since YYYY-MM-DD]
  affectedfn queue run    -work DIR -eco npm|PyPI [-osv-zip FILE] [-limit N]
  affectedfn queue status -work DIR -eco npm|PyPI`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run dispatches a verb.
func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	verbs := map[string]func(context.Context, []string, io.Writer) error{
		"prepare": runPrepare, "decide": runDecide, "review": runReviewVerb, "review-cost": runReviewCost,
		"report": runReport, "feed": runFeed, "check": runCheck, "queue": runQueue, "inspect": runInspect,
	}
	f, ok := verbs[args[0]]
	if !ok {
		return errors.New(usage)
	}
	return f(ctx, args[1:], out)
}

func newFlags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	return fs, fs.String("work", "", "work directory (packets, verdicts, records; never committed)")
}

func needWork(w string) (work, error) {
	if w == "" {
		return "", errors.New("affectedfn: -work is required")
	}
	return work(w), nil
}

func runPrepare(ctx context.Context, args []string, out io.Writer) error {
	fs, wf := newFlags("prepare")
	eco := fs.String("eco", "", "npm or PyPI")
	osvZip := fs.String("osv-zip", "", "a local OSV all.zip for the ecosystem (default: the public OSV bucket)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	w, err := needWork(*wf)
	if err != nil {
		return err
	}
	var failed []string
	for _, id := range fs.Args() {
		pr, err := prepareOne(ctx, w, *eco, id, *osvZip)
		if err != nil {
			failed = append(failed, id)
			fmt.Fprintf(out, "%s failed: %v\n", id, err)
			continue
		}
		state := fmt.Sprintf("packets out: %d changed functions, %d candidates, surface %d", len(pr.Sinks), len(pr.Candidates), pr.Surface)
		if pr.Reason != "" {
			state = "recorded could_not_tell: " + pr.Reason
		}
		fmt.Fprintf(out, "%s %s %s (%s %s..%s) %s; %.1fs, %d KB\n", id, pr.Ecosystem, pr.Package, pr.Method, pr.LastAffected, pr.FirstFixed, state, pr.Cost.PrepareSeconds, pr.Cost.FetchBytes/1024)
	}
	if len(failed) > 0 {
		return fmt.Errorf("affectedfn prepare: %d failed: %s", len(failed), strings.Join(failed, " "))
	}
	return nil
}

func runDecide(_ context.Context, args []string, out io.Writer) error {
	fs, wf := newFlags("decide")
	if err := fs.Parse(args); err != nil {
		return err
	}
	w, err := needWork(*wf)
	if err != nil {
		return err
	}
	ids := fs.Args()
	if len(ids) == 0 {
		if ids, err = w.advisoryIDs(); err != nil {
			return err
		}
	}
	for _, id := range ids {
		res, err := decideOne(w, id)
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%s %s", id, res.State)
		if res.Record != nil {
			line += fmt.Sprintf(" %s %s %s", res.Record.Outcome, res.Record.Reason, res.Rule)
		}
		if len(res.Untraced) > 0 {
			line += " (not reached by the trace: " + strings.Join(res.Untraced, ", ") + ")"
		}
		if len(res.Unknown) > 0 {
			line += " (not among the package's public units: " + strings.Join(res.Unknown, ", ") + ")"
		}
		fmt.Fprintln(out, line)
	}
	return nil
}

func runReviewVerb(ctx context.Context, args []string, out io.Writer) error {
	fs, wf := newFlags("review")
	cfg := runnerConfig{}
	fs.StringVar(&cfg.Side, "side", "", "a, b or c")
	fs.StringVar(&cfg.Endpoint, "endpoint", "", "the model endpoint (Messages API shape, https); off when empty")
	fs.StringVar(&cfg.Model, "model", "", "the model name the endpoint takes")
	fs.StringVar(&cfg.KeyEnv, "key-env", "", "the NAME of the environment variable holding the key (the key is never printed)")
	fs.IntVar(&cfg.Max, "max", 0, "send at most this many packets (0: all waiting)")
	fs.DurationVar(&cfg.Timeout, "timeout", 3*time.Minute, "per-packet timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	w, err := needWork(*wf)
	if err != nil {
		return err
	}
	res, err := runReview(ctx, w, cfg)
	fmt.Fprintf(out, "%d verdicts written\n", res.Written)
	if len(res.Failed) > 0 {
		fmt.Fprintf(out, "not a valid verdict this time: %s\n", strings.Join(res.Failed, ", "))
	}
	if len(res.Left) > 0 {
		fmt.Fprintf(out, "left for a person after %d tries (still waiting): %s\n", maxReviewTries, strings.Join(res.Left, ", "))
	}
	if err == nil && len(res.Failed)+len(res.Left) > 0 {
		err = fmt.Errorf("affectedfn review: %d packets have no verdict", len(res.Failed)+len(res.Left))
	}
	return err
}

func runReviewCost(_ context.Context, args []string, out io.Writer) error {
	fs, wf := newFlags("review-cost")
	var u runnerUsage
	fs.StringVar(&u.Packet, "packet", "", "the packet id (ID.SIDE)")
	fs.Float64Var(&u.Seconds, "seconds", 0, "time the review took")
	fs.IntVar(&u.InputTokens, "input-tokens", 0, "input tokens, when known")
	fs.IntVar(&u.OutputTokens, "output-tokens", 0, "output tokens, when known")
	fs.IntVar(&u.Tokens, "tokens", 0, "total tokens, when the input and output split is not known")
	if err := fs.Parse(args); err != nil {
		return err
	}
	w, err := needWork(*wf)
	if err != nil {
		return err
	}
	i := strings.LastIndex(u.Packet, ".")
	if i < 0 || !validSide(u.Packet[i+1:]) {
		return errors.New("affectedfn review-cost: -packet is ID.SIDE")
	}
	if err := appendJSONL(w.costFile(u.Packet[i+1:]), u); err != nil {
		return err
	}
	fmt.Fprintln(out, "recorded")
	return nil
}

func (w work) costFile(side string) string {
	return filepath.Join(string(w), "cost", "review-"+side+".jsonl")
}

func runReport(_ context.Context, args []string, out io.Writer) error {
	fs, wf := newFlags("report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	w, err := needWork(*wf)
	if err != nil {
		return err
	}
	ids := fs.Args()
	if len(ids) == 0 {
		if ids, err = w.advisoryIDs(); err != nil {
			return err
		}
	}
	reviews, err := reviewCosts(w)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "| Advisory | Package | Method | Changed / located | Candidates / surface | Outcome | Entries | Reviews | Prepare | Packets | Review |")
	fmt.Fprintln(out, "|---|---|---|---|---|---|---|---|---|---|---|")
	for _, id := range ids {
		var pr prepared
		if err := readJSON(w.prepared(id), &pr); err != nil {
			return err
		}
		outcome, entries, reviewsN := "waiting", "", ""
		var r secaffected.Record
		if err := readJSON(w.record(id), &r); err == nil {
			outcome = string(r.Outcome)
			if r.Reason != "" {
				outcome += " (" + r.Reason + ")"
			}
			var parts []string
			for _, im := range r.Imports {
				parts = append(parts, "`"+strings.Join(im.Modules, ",")+"` "+im.Attribute)
			}
			entries = strings.Join(parts, "; ")
			reviewsN = fmt.Sprint(r.Reviews)
		}
		rv := reviews[id]
		fmt.Fprintf(out, "| %s | %s %s | %s %s..%s | %d / %d | %d / %d | %s | %s | %s | %.0f s, %d KB | %d (~%d tok) | %.0f s, %d tok |\n",
			id, pr.Ecosystem, pr.Package, pr.Method, pr.LastAffected, pr.FirstFixed, len(pr.Sinks), len(pr.Vulnerable),
			len(pr.Candidates), pr.Surface, outcome, entries, reviewsN, pr.Cost.PrepareSeconds, pr.Cost.FetchBytes/1024,
			pr.Cost.Packets, pr.Cost.PacketTokensEst, rv.Seconds, rv.totalTokens())
	}
	return nil
}

func runFeed(_ context.Context, args []string, out io.Writer) error {
	fs, wf := newFlags("feed")
	o := fs.String("out", "", "the feed file to write (affected-functions.json)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	w, err := needWork(*wf)
	if err != nil {
		return err
	}
	if *o == "" {
		return errors.New("affectedfn feed: -out is required")
	}
	b, n, err := buildFeed(w, time.Now())
	if err != nil {
		return err
	}
	if err := writeFile(*o, b); err != nil {
		return err
	}
	fmt.Fprintf(out, "%d records, %d bytes\n", n, len(b))
	return nil
}

func runCheck(_ context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	dir := fs.String("dir", "", "the publish output directory (holding security.affected_functions/)")
	pub := fs.String("pub", "", "the content-feed public key, base64")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *pub == "" {
		return errors.New("affectedfn check: -dir and -pub are required")
	}
	feed, res, err := checkPublish(*dir, *pub, time.Now())
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, r := range feed.Records {
		counts[string(r.Outcome)]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(out, "verified: %s manifest %d, expires %s, %d records\n", res.Manifest.Kind, res.Manifest.ManifestVersion, res.Manifest.ExpiresAt, len(feed.Records))
	for _, k := range keys {
		fmt.Fprintf(out, "  %s %d\n", k, counts[k])
	}
	return nil
}

func runQueue(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs, wf := newFlags("queue " + args[0])
	eco := fs.String("eco", "", "npm or PyPI")
	names := fs.String("names", "", "the ranked package names (a JSON array or one per line)")
	osvZip := fs.String("osv-zip", "", "the ecosystem's OSV all.zip")
	top := fs.Int("top", 5000, "how many names from the top")
	since := fs.String("since", "", "only advisories published on or after this date")
	limit := fs.Int("limit", 0, "prepare at most this many (0: all pending)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	w, err := needWork(*wf)
	if err != nil {
		return err
	}
	if *eco != "npm" && *eco != "PyPI" {
		return errors.New("affectedfn queue: -eco npm or PyPI")
	}
	switch args[0] {
	case "init":
		if *names == "" || *osvZip == "" {
			return errors.New("affectedfn queue init: -names and -osv-zip are required")
		}
		added, total, err := queueInit(w, *eco, *names, *osvZip, *top, *since)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%d advisories added, %d in the queue\n", added, total)
		return nil
	case "run":
		n, err := queueRun(ctx, w, *eco, *osvZip, *limit, out)
		fmt.Fprintf(out, "%d prepared this run\n", n)
		return err
	case "status":
		items, err := loadQueue(w, *eco)
		if err != nil {
			return err
		}
		reviews, err := reviewCosts(w)
		if err != nil {
			return err
		}
		printCost(out, summarizeCost(items, reviews))
		return nil
	}
	return errors.New(usage)
}

// runInspect shows why a record came out as it did: the last affected
// release's files, its entry points and public units, and (with -file)
// one file's units.
func runInspect(ctx context.Context, args []string, out io.Writer) error {
	fs, wf := newFlags("inspect")
	id := fs.String("id", "", "a prepared advisory")
	file := fs.String("file", "", "list this release file's units")
	show := fs.String("show", "", "print the start of this release file (as text)")
	dump := fs.String("dump", "", "write the release's source files as plain text under this new directory (never run)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	w, err := needWork(*wf)
	if err != nil {
		return err
	}
	var pr prepared
	if err := readJSON(w.prepared(*id), &pr); err != nil {
		return err
	}
	h := newHTTPGetter()
	versions, err := registryVersions(ctx, h, pr.Ecosystem, pr.Package)
	if err != nil {
		return err
	}
	rel, ok := versions[pr.LastAffected]
	if !ok {
		return fmt.Errorf("affectedfn inspect: %s %s is not published", pr.Package, pr.LastAffected)
	}
	files, err := fetchRelease(ctx, h, rel, sourceFilter(pr.Ecosystem))
	if err != nil {
		return err
	}
	if *show != "" {
		fmt.Fprintln(out, clip(string(files.Files[*show]), 64<<10))
		return nil
	}
	if *dump != "" {
		return dumpRelease(*dump, files)
	}
	p, err := newParser()
	if err != nil {
		return err
	}
	var sinkFiles []string
	for _, s := range pr.Sinks {
		sinkFiles = append(sinkFiles, s.File)
	}
	ix, err := buildIndex(ctx, p, pr.Ecosystem, pr.Package, files, sinkFiles)
	if err != nil {
		return err
	}
	if *file == "" {
		for _, f := range files.Paths() {
			pub := 0
			for _, u := range ix.Files[f].Units {
				if u.Public {
					pub++
				}
			}
			fmt.Fprintf(out, "%8d %4d units %4d public  %s\n", len(files.Files[f]), len(ix.Files[f].Units), pub, f)
		}
		fmt.Fprintln(out, strings.Join(files.Notes, "\n"))
		return nil
	}
	for _, u := range ix.Files[*file].Units {
		fmt.Fprintf(out, "%-6s %-40s %5d-%-5d public=%v %s %v\n", u.Kind, u.Name, u.StartLine, u.EndLine, u.Public, u.Attribute, u.Modules)
	}
	return nil
}

// dumpRelease writes a release's kept source files under dir, a directory
// that must not exist yet, so a person or a checker can read and search
// them. The reader already refused entries that climb out, are absolute or
// are links; each path is checked again here. Files are written 0600 and
// never made executable or run.
func dumpRelease(dir string, files archiveFiles) error {
	if _, err := os.Lstat(dir); err == nil {
		return fmt.Errorf("affectedfn inspect: %s already exists", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("affectedfn inspect: %w", err)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("affectedfn inspect: %w", err)
	}
	for _, p := range files.Paths() {
		dst := filepath.Join(root, filepath.FromSlash(p))
		if rel, err := filepath.Rel(root, dst); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(p) {
			return fmt.Errorf("affectedfn inspect: refused path %q", p)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return fmt.Errorf("affectedfn inspect: %w", err)
		}
		if err := os.WriteFile(dst, files.Files[p], 0o600); err != nil {
			return fmt.Errorf("affectedfn inspect: %w", err)
		}
	}
	return nil
}
