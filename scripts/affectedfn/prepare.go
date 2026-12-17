package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secaffected"
	"github.com/marmutapp/superbased-observer/internal/secdepdetail"
	"github.com/marmutapp/superbased-observer/internal/textdiff"
)

// prepare.go takes one advisory from its id to the two review packets:
// the advisory, the releases, the changed functions (from the fix commit
// or, without one, the release diff), the trace up to the public surface,
// and the packets. An advisory with nothing to review (no fix source, the
// source unreadable) gets its record here, as "could not tell".

// prepared is one advisory's preparation, kept in the work directory as
// adv/<id>/prepare.json. It carries code names and paths, no package code.
type prepared struct {
	ID               string             `json:"id"`
	Aliases          []string           `json:"aliases,omitempty"`
	Ecosystem        string             `json:"ecosystem"`
	Package          string             `json:"package"`
	AdvisoryModified string             `json:"advisory_modified"`
	Summary          string             `json:"summary"`
	Method           secaffected.Method `json:"method"`
	FixCommits       []string           `json:"fix_commits,omitempty"`
	LastAffected     string             `json:"last_affected,omitempty"`
	FirstFixed       string             `json:"first_fixed,omitempty"`
	ChangedPaths     []string           `json:"changed_paths,omitempty"`
	// Sinks are the changed functions; Vulnerable those found in the
	// published release ("<file>:<name>").
	Sinks      []sink   `json:"sinks,omitempty"`
	Vulnerable []string `json:"vulnerable,omitempty"`
	// Candidates are the public units the trace reached.
	Candidates []secaffected.Candidate `json:"candidates,omitempty"`
	Surface    int                     `json:"public_surface"`
	// Public is every public unit, "<module>:<attribute>", so a reviewer's
	// entry can be checked against the package.
	Public []string `json:"public,omitempty"`
	// Reason is set when nothing goes to review: the could_not_tell reason.
	Reason string   `json:"reason,omitempty"`
	Notes  []string `json:"notes,omitempty"`
	Cost   cost     `json:"cost"`
}

// cost is one advisory's measured cost.
type cost struct {
	FetchBytes     int64   `json:"fetch_bytes"`
	PrepareSeconds float64 `json:"prepare_seconds"`
	Packets        int     `json:"packets"`
	PacketBytes    int     `json:"packet_bytes"`
	// PacketTokensEst is the packets' size over four, a rough input token
	// count; the runner records the real counts below when it sends them.
	PacketTokensEst     int     `json:"packet_tokens_est"`
	ReviewInputTokens   int     `json:"review_input_tokens,omitempty"`
	ReviewOutputTokens  int     `json:"review_output_tokens,omitempty"`
	ReviewSeconds       float64 `json:"review_seconds,omitempty"`
	ReviewSecondsSource string  `json:"review_seconds_source,omitempty"`
}

// Packet caps.
const (
	maxPacketSinks      = 12
	maxPacketCandidates = 40
	maxPacketNotes      = 40
	maxPacketRefs       = 30
	maxSinkExcerpt      = 6 << 10
	maxEntryExcerpt     = 3 << 10
	maxFixCommits       = 3
)

// nativeExts are source files a package compiles; a fix only there leaves
// no function to trace in the language read.
var nativeExts = map[string]bool{".c": true, ".cc": true, ".cpp": true, ".cxx": true, ".h": true, ".hpp": true, ".rs": true, ".go": true, ".pyx": true, ".pxd": true, ".zig": true}

func isNative(p string) bool { return nativeExts[strings.ToLower(path.Ext(p))] }

// work is the work directory's layout.
type work string

func (w work) adv(id string) string       { return filepath.Join(string(w), "adv", id) }
func (w work) prepared(id string) string  { return filepath.Join(w.adv(id), "prepare.json") }
func (w work) record(id string) string    { return filepath.Join(w.adv(id), "record.json") }
func (w work) packets(side string) string { return filepath.Join(string(w), "packets", side) }
func (w work) verdicts(side string) string {
	return filepath.Join(string(w), "verdicts", side)
}
func (w work) packet(id, side string) string {
	return filepath.Join(w.packets(side), secaffected.PacketID(id, side)+".json")
}
func (w work) verdict(id, side string) string {
	return filepath.Join(w.verdicts(side), secaffected.PacketID(id, side)+".json")
}

// prepareOne prepares advisory id and writes its packets (or its record).
// The cost is filled in on every return, a failure included.
func prepareOne(ctx context.Context, w work, eco, id, osvZip string) (pr prepared, err error) {
	start := time.Now()
	h := newHTTPGetter()
	setCost := func() { pr.Cost.FetchBytes, pr.Cost.PrepareSeconds = h.fetched, time.Since(start).Seconds() }
	defer setCost()
	if pr, err = prepareAdvisory(ctx, w, h, eco, id, osvZip); err != nil {
		return pr, err
	}
	// A stop part way makes every later fetch and parse fail, and those
	// failures are notes, not errors: without this the advisory would be
	// recorded from a near-empty index instead of staying pending.
	if err := ctx.Err(); err != nil {
		return pr, fmt.Errorf("affectedfn: %s: stopped: %w", id, err)
	}
	if pr.Reason == "" {
		if err := writePackets(w, &pr, []string{"a", "b"}); err != nil {
			return pr, err
		}
	} else if err := writeRecord(w, recordFor(pr, secaffected.Decision{Outcome: secaffected.OutcomeCouldNotTell, Reason: pr.Reason})); err != nil {
		return pr, err
	}
	setCost()
	return pr, writeJSON(w.prepared(id), pr)
}

func prepareAdvisory(ctx context.Context, w work, h *httpGetter, eco, id, osvZip string) (prepared, error) {
	pr := prepared{ID: id, Ecosystem: eco}
	adv, raw, err := fetchAdvisory(ctx, h, eco, id, osvZip)
	if err != nil {
		return pr, err
	}
	if err := os.MkdirAll(w.adv(id), 0o700); err != nil {
		return pr, fmt.Errorf("affectedfn: %w", err)
	}
	if err := os.WriteFile(filepath.Join(w.adv(id), "advisory.json"), raw, 0o600); err != nil {
		return pr, fmt.Errorf("affectedfn: %w", err)
	}
	if adv.Withdrawn != "" {
		return pr, fmt.Errorf("affectedfn: %s was withdrawn on %s", id, adv.Withdrawn)
	}
	pr.Aliases, pr.AdvisoryModified, pr.Summary = adv.Aliases, adv.Modified, adv.Summary
	if pr.Package, err = adv.packageOf(eco); err != nil {
		return pr, err
	}
	keep := sourceFilter(eco)
	keepWithNative := func(p string) bool { return keep(p) || isNative(p) }

	// The published releases: the last affected one is what an app has
	// installed, so the trace runs over it.
	versions, err := registryVersions(ctx, h, eco, pr.Package)
	if err != nil {
		pr.Reason = "source_unavailable"
		pr.Notes = append(pr.Notes, "the registry did not answer: "+err.Error())
		return pr, nil
	}
	last, fixed, ok := pickReleases(eco, adv.fixedVersions(eco, pr.Package), versions)
	if !ok {
		if last, ok = latestRelease(eco, versions); !ok {
			pr.Reason = "source_unavailable"
			pr.Notes = append(pr.Notes, "no published release to read")
			return pr, nil
		}
		pr.Notes = append(pr.Notes, "no fixed release is published; the latest release was read")
	}
	pr.LastAffected, pr.FirstFixed = last.Version, fixed.Version
	lastFiles, err := fetchRelease(ctx, h, last, keepWithNative)
	if err != nil {
		pr.Reason = "source_unavailable"
		pr.Notes = append(pr.Notes, err.Error())
		return pr, nil
	}
	pr.Notes = append(pr.Notes, lastFiles.Notes...)

	// The changed code: the fix commit first, else the two releases.
	var changed []changedFile
	for _, c := range adv.fixCommits(maxFixCommits) {
		files, paths, notes, err := fetchFixCommit(ctx, string(w), c, keep)
		if err != nil {
			pr.Notes = append(pr.Notes, err.Error())
			continue
		}
		pr.Method = secaffected.MethodFixCommit
		pr.FixCommits = append(pr.FixCommits, c.String())
		pr.ChangedPaths = append(pr.ChangedPaths, paths...)
		pr.Notes = append(pr.Notes, notes...)
		changed = append(changed, files...)
	}
	if pr.Method == "" && fixed.Version != "" {
		fixedFiles, err := fetchRelease(ctx, h, fixed, keepWithNative)
		if err != nil {
			pr.Notes = append(pr.Notes, err.Error())
		} else {
			pr.Method = secaffected.MethodReleaseDiff
			var notes []string
			changed, notes = changedSourceFiles(eco, lastFiles, fixedFiles)
			pr.Notes = append(pr.Notes, notes...)
			for _, p := range unionPaths(lastFiles, fixedFiles) {
				if string(lastFiles.Files[p]) != string(fixedFiles.Files[p]) {
					pr.ChangedPaths = append(pr.ChangedPaths, p)
				}
			}
		}
	}
	if pr.Method == "" {
		pr.Method = secaffected.MethodNone
		pr.Reason = "no_fix_source"
		if len(adv.fixCommits(maxFixCommits)) > 0 || fixed.Version != "" {
			pr.Reason = "source_unavailable"
		}
		return pr, nil
	}

	p, err := newParser()
	if err != nil {
		return pr, err
	}
	var sinks []sink
	for _, f := range changed {
		s, err := changedUnits(ctx, p, eco, f)
		if err != nil {
			pr.Notes = append(pr.Notes, fmt.Sprintf("%s did not parse: %v", f.Path, err))
			continue
		}
		sinks = append(sinks, s...)
	}
	pr.Sinks = dedupeSinks(sinks)
	sinks = pr.Sinks

	var sinkFiles []string
	for _, s := range sinks {
		sinkFiles = append(sinkFiles, s.File)
	}
	ix, err := buildIndex(ctx, p, eco, pr.Package, lastFiles, sinkFiles)
	if err != nil {
		return pr, err
	}
	pr.Notes = append(pr.Notes, ix.Notes...)
	pr.Surface = ix.Surface
	pr.Public = ix.publicNames()
	var refs []unitRef
	for _, s := range sinks {
		found := ix.locate(s)
		if len(found) == 0 {
			pr.Notes = append(pr.Notes, fmt.Sprintf("changed function %s (%s) is not in the published %s", s.Name, s.File, last.Version))
		}
		for _, r := range found {
			refs = append(refs, r)
			if len(pr.Vulnerable) < secaffected.MaxVulnerable {
				pr.Vulnerable = append(pr.Vulnerable, r.File+":"+ix.Files[r.File].Units[r.I].Name)
			}
		}
	}
	pr.Vulnerable = sortedSet(pr.Vulnerable)
	traced, traceNotes := ix.trace(refs)
	pr.Notes = append(pr.Notes, traceNotes...)
	for _, c := range dedupeCandidates(traced, ix) {
		u := ix.Files[c.Ref.File].Units[c.Ref.I]
		pr.Candidates = append(pr.Candidates, secaffected.Candidate{
			Attribute: u.Attribute, Modules: u.Modules, Path: c.Path,
			Unit: codeUnit(ix, c.Ref, maxEntryExcerpt, ""),
		})
	}
	if len(sinks) == 0 {
		// Nothing to trace: the packets still go out, so a reviewer can
		// say the package is an application or the flaw runs on import,
		// and otherwise could not tell.
		native := 0
		for _, p := range pr.ChangedPaths {
			if isNative(p) {
				native++
			}
		}
		if native > 0 {
			pr.Notes = append(pr.Notes, fmt.Sprintf("the fix changes %d native source files, which are not read", native))
		}
		pr.Notes = append(pr.Notes, "no changed function was found in the code read")
	}
	return pr, nil
}

// dedupeSinks keeps one sink per function and file (several fix commits
// can change the same one): the first change seen.
func dedupeSinks(in []sink) []sink {
	seen := map[string]bool{}
	var out []sink
	for _, s := range in {
		if k := s.File + "\x00" + s.Name; !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	return out
}

// fetchRelease downloads r and reads its files (keep decides which).
func fetchRelease(ctx context.Context, h *httpGetter, r release, keep func(string) bool) (archiveFiles, error) {
	raw, err := downloadRelease(ctx, h, r)
	if err != nil {
		return archiveFiles{}, err
	}
	files, err := readArchive(r.File, raw, defaultArchiveLimits, keep)
	if err != nil {
		return archiveFiles{}, fmt.Errorf("affectedfn: %s %s: %w", r.File, r.Version, err)
	}
	return files, nil
}

// latestRelease is the highest published non-prerelease version.
func latestRelease(eco string, versions map[string]release) (release, bool) {
	cmp := secdepdetail.ComparatorFor(eco)
	var best string
	for v := range versions {
		if isPrerelease(v) {
			continue
		}
		if c, ok := cmp(best, v); best == "" || (ok && c < 0) {
			best = v
		}
	}
	r, ok := versions[best]
	return r, ok
}

func unionPaths(a, b archiveFiles) []string {
	set := map[string]bool{}
	for _, p := range a.Paths() {
		set[p] = true
	}
	for _, p := range b.Paths() {
		set[p] = true
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// publicNames lists every public unit as "<module>:<attribute>".
func (ix *pkgIndex) publicNames() []string {
	var out []string
	for _, f := range ix.Order {
		for _, u := range ix.Files[f].Units {
			if !u.Public {
				continue
			}
			for _, m := range u.Modules {
				out = append(out, m+":"+u.Attribute)
			}
		}
	}
	return sortedSet(out)
}

// codeUnit is the excerpt of one unit for a packet.
func codeUnit(ix *pkgIndex, r unitRef, limit int, change string) secaffected.CodeUnit {
	fu := ix.Files[r.File]
	u := fu.Units[r.I]
	return secaffected.CodeUnit{
		Name: u.Name, File: r.File, Lines: fmt.Sprintf("%d-%d", u.StartLine, u.EndLine),
		Excerpt: clip(fu.Src[u.StartByte:u.EndByte], limit), Change: change,
	}
}

// clip cuts s to limit bytes on a line boundary, saying so.
func clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := strings.LastIndex(s[:limit], "\n")
	if cut < limit/2 {
		cut = limit
	}
	return s[:cut] + fmt.Sprintf("\n... (%d more bytes not shown)", len(s)-cut)
}

// sinkUnit is a changed function for a packet: its diff, or its removed
// body.
func sinkUnit(s sink) secaffected.CodeUnit {
	ex := s.Before
	if s.After != "" {
		ex, _ = textdiff.Unified("before", "after", s.Before, s.After, 3)
	}
	return secaffected.CodeUnit{Name: s.Name, File: s.File, Excerpt: clip(ex, maxSinkExcerpt), Change: s.Change}
}

// packetFor builds side's packet for pr.
func packetFor(w work, pr prepared, side string) (secaffected.Packet, error) {
	var adv osvAdvisory
	raw, err := os.ReadFile(filepath.Join(w.adv(pr.ID), "advisory.json"))
	if err != nil {
		return secaffected.Packet{}, fmt.Errorf("affectedfn: %w", err)
	}
	if err := json.Unmarshal(raw, &adv); err != nil {
		return secaffected.Packet{}, fmt.Errorf("affectedfn: %w", err)
	}
	pk := secaffected.Packet{
		Schema: secaffected.PacketSchema, ID: secaffected.PacketID(pr.ID, side), Advisory: pr.ID, Side: side,
		Ecosystem: pr.Ecosystem, Package: pr.Package, Summary: adv.Summary, Details: clip(adv.Details, 8<<10),
		Method: pr.Method, FixCommits: pr.FixCommits, LastAffected: pr.LastAffected, FirstFixed: pr.FirstFixed,
		PublicSurface: pr.Surface, Notes: pr.Notes, Instructions: secaffected.Instructions,
	}
	for _, r := range adv.References {
		pk.References = append(pk.References, r.URL)
	}
	for i, s := range pr.Sinks {
		if i >= maxPacketSinks {
			pk.Notes = append(pk.Notes, fmt.Sprintf("%d more changed functions are not shown", len(pr.Sinks)-i))
			break
		}
		pk.Changed = append(pk.Changed, sinkUnit(s))
	}
	pk.Candidates = pr.Candidates
	if len(pk.Candidates) > maxPacketCandidates {
		pk.Notes = append(pk.Notes, fmt.Sprintf("the trace reached %d public functions; the %d nearest are shown", len(pk.Candidates), maxPacketCandidates))
		pk.Candidates = pk.Candidates[:maxPacketCandidates]
	}
	if len(pk.References) > maxPacketRefs {
		pk.References = pk.References[:maxPacketRefs]
	}
	pk.Notes = capNotes(pk.Notes)
	// Over the packet cap, shorten the excerpts, then show fewer entries,
	// until it fits; a packet is never dropped for its size.
	candidates, changed := len(pk.Candidates), len(pk.Changed)
	for limit := maxEntryExcerpt; ; {
		b, err := json.Marshal(pk)
		if err != nil {
			return secaffected.Packet{}, fmt.Errorf("affectedfn: %w", err)
		}
		if len(b) <= secaffected.MaxPacketBytes {
			break
		}
		switch {
		case limit >= 256:
			for i := range pk.Candidates {
				pk.Candidates[i].Unit.Excerpt = clip(pk.Candidates[i].Unit.Excerpt, limit)
			}
			for i := range pk.Changed {
				pk.Changed[i].Excerpt = clip(pk.Changed[i].Excerpt, 2*limit)
			}
			limit /= 2
		case len(pk.Candidates) > 1:
			pk.Candidates = pk.Candidates[:len(pk.Candidates)/2]
		case len(pk.Changed) > 1:
			pk.Changed = pk.Changed[:len(pk.Changed)/2]
		default:
			return secaffected.Packet{}, fmt.Errorf("affectedfn: %s: the packet does not fit in %d bytes", pr.ID, secaffected.MaxPacketBytes)
		}
	}
	if n := len(pk.Candidates); n < candidates {
		pk.Notes = append(pk.Notes, fmt.Sprintf("only the %d nearest of %d public functions fit in the packet", n, candidates))
	}
	if n := len(pk.Changed); n < changed {
		pk.Notes = append(pk.Notes, fmt.Sprintf("only %d of %d changed functions fit in the packet", n, changed))
	}
	return pk, nil
}

// capNotes keeps a packet's notes short: at most maxPacketNotes, each
// clipped, with a count of the rest.
func capNotes(in []string) []string {
	var out []string
	for i, n := range in {
		if i >= maxPacketNotes {
			out = append(out, fmt.Sprintf("%d more notes are not shown", len(in)-i))
			break
		}
		out = append(out, clip(n, 400))
	}
	return out
}

// writePackets writes pr's packets for sides and counts their cost.
func writePackets(w work, pr *prepared, sides []string) error {
	for _, side := range sides {
		pk, err := packetFor(w, *pr, side)
		if err != nil {
			return err
		}
		b, err := json.MarshalIndent(pk, "", "  ")
		if err != nil {
			return fmt.Errorf("affectedfn: %w", err)
		}
		if err := writeFile(w.packet(pr.ID, side), b); err != nil {
			return err
		}
		pr.Cost.Packets++
		pr.Cost.PacketBytes += len(b)
		pr.Cost.PacketTokensEst += len(b) / 4
	}
	return nil
}

// recordFor turns a decision into pr's record.
func recordFor(pr prepared, d secaffected.Decision) secaffected.Record {
	return secaffected.Record{
		ID: pr.ID, Aliases: pr.Aliases, Ecosystem: pr.Ecosystem, Package: pr.Package,
		Outcome: d.Outcome, Reason: d.Reason, Imports: d.Imports, Vulnerable: pr.Vulnerable,
		Method: pr.Method, FixCommits: pr.FixCommits, LastAffected: pr.LastAffected, FirstFixed: pr.FirstFixed,
		Reviews: d.Reviews, AdvisoryModified: pr.AdvisoryModified, Sources: secaffected.SourcesFor(pr.ID, pr.Aliases),
	}
}

// writeRecord validates and writes one record.
func writeRecord(w work, r secaffected.Record) error {
	if err := secaffected.ValidateRecord(r); err != nil {
		return err
	}
	return writeJSON(w.record(r.ID), r)
}

func writeJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("affectedfn: %w", err)
	}
	return writeFile(p, b)
}

// writeFile writes p atomically.
func writeFile(p string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("affectedfn: %w", err)
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("affectedfn: %w", err)
	}
	if err := os.Rename(tmp, p); err != nil {
		return fmt.Errorf("affectedfn: %w", err)
	}
	return nil
}

func readJSON(p string, v any) error {
	b, err := os.ReadFile(p) //nolint:gosec // a work-directory file this tool wrote
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("affectedfn: %s: %w", p, err)
	}
	return nil
}
