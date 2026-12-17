package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// queue.go is the run over the most-used packages of a registry: init
// picks the advisories of the top N package names from an OSV export,
// run prepares them in order and can stop and resume at any point (the
// state is rewritten after every advisory), and status reports the cost
// per advisory so far and what the rest would cost.

// queueItem is one advisory of the queue.
type queueItem struct {
	ID        string `json:"id"`
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Rank      int    `json:"rank"`
	Published string `json:"published"`
	// State is pending, prepared (packets out), recorded (nothing to
	// review) or failed.
	State string `json:"state"`
	Error string `json:"error,omitempty"`
	Cost  *cost  `json:"cost,omitempty"`
}

func (w work) queueFile(eco string) string {
	return filepath.Join(string(w), "queue", eco+".jsonl")
}

// pypiNormRE is PEP 503's name normalization.
var pypiNormRE = regexp.MustCompile(`[-_.]+`)

func normName(eco, n string) string {
	if eco == "PyPI" {
		return pypiNormRE.ReplaceAllString(strings.ToLower(n), "-")
	}
	return n
}

// readNames reads the ranked names: a JSON array (the registry list
// publish.sh fetches) or one name per line.
func readNames(p string, top int) ([]string, error) {
	raw, err := readCapped(p, 64<<20)
	if err != nil {
		return nil, err
	}
	var names []string
	if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '[' {
		if err := json.Unmarshal(t, &names); err != nil {
			return nil, fmt.Errorf("affectedfn queue: %s: %w", p, err)
		}
	} else {
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			if n := strings.TrimSpace(sc.Text()); n != "" && !strings.HasPrefix(n, "#") {
				names = append(names, n)
			}
		}
	}
	if top > 0 && len(names) > top {
		names = names[:top]
	}
	return names, nil
}

// queueInit adds the advisories of the top names to the queue, keeping the
// state of items already there.
func queueInit(w work, eco, namesFile, osvZip string, top int, since string) (added, total int, err error) {
	names, err := readNames(namesFile, top)
	if err != nil {
		return 0, 0, err
	}
	rank := map[string]int{}
	for i, n := range names {
		if _, dup := rank[normName(eco, n)]; !dup {
			rank[normName(eco, n)] = i + 1
		}
	}
	items, err := loadQueue(w, eco)
	if err != nil {
		return 0, 0, err
	}
	have := map[string]bool{}
	for _, it := range items {
		have[it.ID] = true
	}
	zr, err := zip.OpenReader(osvZip)
	if err != nil {
		return 0, 0, fmt.Errorf("affectedfn queue: %w", err)
	}
	defer func() { _ = zr.Close() }()
	for _, f := range zr.File {
		id := strings.TrimSuffix(f.Name, ".json")
		if !advisoryIDRE.MatchString(id) || have[id] {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return 0, 0, fmt.Errorf("affectedfn queue: %w", err)
		}
		raw, err := io.ReadAll(io.LimitReader(rc, maxAdvisoryBytes))
		_ = rc.Close()
		if err != nil {
			return 0, 0, fmt.Errorf("affectedfn queue: %w", err)
		}
		var a osvAdvisory
		if json.Unmarshal(raw, &a) != nil || a.Withdrawn != "" || (since != "" && a.Published < since) {
			continue
		}
		best := 0
		pkg := ""
		for _, af := range a.Affected {
			if af.Package.Ecosystem != eco {
				continue
			}
			if r, ok := rank[normName(eco, af.Package.Name)]; ok && (best == 0 || r < best) {
				best, pkg = r, af.Package.Name
			}
		}
		if best == 0 {
			continue
		}
		items = append(items, queueItem{ID: id, Ecosystem: eco, Package: pkg, Rank: best, Published: a.Published, State: "pending"})
		have[id] = true
		added++
	}
	sortQueue(items)
	return added, len(items), saveQueue(w, eco, items)
}

// sortQueue orders the queue: the most-used package first, then the newest
// advisory.
func sortQueue(items []queueItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Rank != items[j].Rank {
			return items[i].Rank < items[j].Rank
		}
		if items[i].Published != items[j].Published {
			return items[i].Published > items[j].Published
		}
		return items[i].ID < items[j].ID
	})
}

func loadQueue(w work, eco string) ([]queueItem, error) {
	raw, err := os.ReadFile(w.queueFile(eco))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("affectedfn queue: %w", err)
	}
	var items []queueItem
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var it queueItem
		if err := json.Unmarshal(sc.Bytes(), &it); err != nil {
			return nil, fmt.Errorf("affectedfn queue: %s: %w", w.queueFile(eco), err)
		}
		items = append(items, it)
	}
	return items, sc.Err()
}

func saveQueue(w work, eco string, items []queueItem) error {
	var b bytes.Buffer
	for _, it := range items {
		line, err := json.Marshal(it)
		if err != nil {
			return fmt.Errorf("affectedfn queue: %w", err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return writeFile(w.queueFile(eco), bytes.TrimRight(b.Bytes(), "\n"))
}

// queueRun prepares up to limit pending advisories in order, saving the
// state after each; a cancelled ctx stops it, and an advisory it stopped
// part way through stays pending.
func queueRun(ctx context.Context, w work, eco, osvZip string, limit int, progress io.Writer) (done int, err error) {
	items, err := loadQueue(w, eco)
	if err != nil {
		return 0, err
	}
	for i := range items {
		if ctx.Err() != nil || (limit > 0 && done >= limit) {
			break
		}
		if items[i].State != "pending" {
			continue
		}
		pr, perr := prepareOne(ctx, w, eco, items[i].ID, osvZip)
		if perr != nil && ctx.Err() != nil {
			// Stopped part way: the advisory stays pending for the next run.
			break
		}
		c := pr.Cost
		items[i].Cost = &c
		switch {
		case perr != nil:
			items[i].State, items[i].Error = "failed", perr.Error()
		case pr.Reason != "":
			items[i].State = "recorded"
		default:
			items[i].State = "prepared"
		}
		done++
		fmt.Fprintf(progress, "%s %s %s %.1fs\n", items[i].ID, items[i].Package, items[i].State, c.PrepareSeconds)
		if err := saveQueue(w, eco, items); err != nil {
			return done, err
		}
	}
	return done, nil
}

// costSummary is the cost per advisory so far and the projection.
type costSummary struct {
	States             map[string]int
	Measured           int
	FetchBytes         float64
	PrepareSeconds     float64
	Packets            float64
	PacketTokensEst    float64
	Reviewed           int
	ReviewInputTokens  float64
	ReviewOutputTokens float64
	ReviewTokens       float64 // all review tokens, split or not
	ReviewSeconds      float64
	Pending            int
}

// totalTokens is every token a review used, split or not.
func (u runnerUsage) totalTokens() int { return u.InputTokens + u.OutputTokens + u.Tokens }

// reviewCosts sums the review cost files per advisory.
func reviewCosts(w work) (map[string]runnerUsage, error) {
	out := map[string]runnerUsage{}
	for _, side := range []string{"a", "b", "c"} {
		raw, err := os.ReadFile(w.costFile(side))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("affectedfn: %w", err)
		}
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			var u runnerUsage
			if json.Unmarshal(sc.Bytes(), &u) != nil {
				continue
			}
			id := u.Packet
			if i := strings.LastIndex(id, "."); i > 0 {
				id = id[:i]
			}
			t := out[id]
			t.InputTokens += u.InputTokens
			t.OutputTokens += u.OutputTokens
			t.Tokens += u.Tokens
			t.Seconds += u.Seconds
			out[id] = t
		}
	}
	return out, nil
}

// summarizeCost averages the measured items.
func summarizeCost(items []queueItem, reviews map[string]runnerUsage) costSummary {
	s := costSummary{States: map[string]int{}}
	for _, it := range items {
		s.States[it.State]++
		if it.State == "pending" {
			s.Pending++
		}
		if it.Cost == nil {
			continue
		}
		s.Measured++
		s.FetchBytes += float64(it.Cost.FetchBytes)
		s.PrepareSeconds += it.Cost.PrepareSeconds
		s.Packets += float64(it.Cost.Packets)
		s.PacketTokensEst += float64(it.Cost.PacketTokensEst)
		if r, ok := reviews[it.ID]; ok {
			s.Reviewed++
			s.ReviewInputTokens += float64(r.InputTokens)
			s.ReviewOutputTokens += float64(r.OutputTokens)
			s.ReviewTokens += float64(r.totalTokens())
			s.ReviewSeconds += r.Seconds
		}
	}
	if s.Measured > 0 {
		n := float64(s.Measured)
		s.FetchBytes /= n
		s.PrepareSeconds /= n
		s.Packets /= n
		s.PacketTokensEst /= n
	}
	if s.Reviewed > 0 {
		n := float64(s.Reviewed)
		s.ReviewInputTokens /= n
		s.ReviewOutputTokens /= n
		s.ReviewTokens /= n
		s.ReviewSeconds /= n
	}
	return s
}

func printCost(out io.Writer, s costSummary) {
	keys := make([]string, 0, len(s.States))
	for k := range s.States {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(out, "%-9s %d\n", k, s.States[k])
	}
	fmt.Fprintf(out, "per advisory (%d measured): %.0f KB fetched, %.1f s to prepare, %.1f packets, about %.0f packet tokens\n",
		s.Measured, s.FetchBytes/1024, s.PrepareSeconds, s.Packets, s.PacketTokensEst)
	if s.Reviewed > 0 {
		fmt.Fprintf(out, "per reviewed advisory (%d): %.0f review tokens (%.0f input and %.0f output where the split is known), %.0f s of review\n",
			s.Reviewed, s.ReviewTokens, s.ReviewInputTokens, s.ReviewOutputTokens, s.ReviewSeconds)
	}
	if s.Pending > 0 && s.Measured > 0 {
		p := float64(s.Pending)
		fmt.Fprintf(out, "the %d pending: about %.1f hours to prepare, %.0f MB fetched, %.0f packets of about %.1f M tokens",
			s.Pending, p*s.PrepareSeconds/3600, p*s.FetchBytes/(1<<20), p*s.Packets, p*s.PacketTokensEst/1e6)
		if s.Reviewed > 0 {
			fmt.Fprintf(out, ", %.1f M review tokens", p*s.ReviewTokens/1e6)
		}
		fmt.Fprintln(out)
	}
}
