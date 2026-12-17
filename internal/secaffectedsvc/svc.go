package secaffectedsvc

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secaffected"
	"github.com/marmutapp/superbased-observer/internal/secaffectedmatch"
	"github.com/marmutapp/superbased-observer/internal/secreach"
)

// Parser parses one file with the named grammar (secaffectedmatch.LangOf)
// into the matcher's shape. internal/secaffectedparse is the one
// implementation; this package never imports the parser, so a build
// without code intelligence leaves it out.
type Parser interface {
	Parse(ctx context.Context, src []byte, grammar, path string) (secaffectedmatch.Parsed, error)
}

// Finding is one open dependency finding.
type Finding struct {
	// Ecosystem is the OSV ecosystem ("npm", "PyPI"); others are skipped.
	Ecosystem, Package, Version string
	// IDs are every advisory id the finding names or was read through.
	IDs []string
	// Paths are the project-relative lockfiles or manifests it was seen
	// at (its location and sightings); each gets its own answer, scoped
	// to the app files under that path's directory.
	Paths []string
}

// Input is one project's run.
type Input struct {
	// Root is the project root on disk.
	Root     string
	Findings []Finding
	// Feed is the verified affected-functions list; nil runs nothing.
	Feed *secaffected.Feed
	// LocalModified returns when the advisory record on this machine was
	// last modified; a list made before that is stale. ok false: unknown
	// (the list is used).
	LocalModified func(eco, id string) (time.Time, bool)
	// Parser parses app files; nil answers "not checked" with NoParser.
	Parser Parser
	// NoParser is why Parser is nil: secreach.ReasonNotInBuild in a
	// build without code intelligence; empty reads
	// secreach.ReasonParserUnavailable.
	NoParser secreach.Reason
	Limits   Limits
}

// Limits bound the walk. A bound that is hit marks the files incomplete,
// which turns a "no call found" into "not checked" (a call found stands).
type Limits struct {
	MaxFileBytes  int64
	MaxFiles      int
	MaxTotalBytes int64
}

// DefaultLimits are the walk's bounds.
var DefaultLimits = Limits{MaxFileBytes: 2 << 20, MaxFiles: 20000, MaxTotalBytes: 400 << 20}

// Answer is one (finding, path)'s answer, for a summary.
type Answer struct {
	Package, Version, Advisory, Path string
	Record                           secreach.SymbolRecord
}

// Result is the run's output.
type Result struct {
	// Runs go to secreachsvc.ReplaceSymbolRuns with
	// secreach.SourceAffectedFunctions and nil targets.
	Runs    []secreach.SymbolRun
	Answers []Answer
	// Files is how many app files were parsed; Incomplete says a bound
	// was hit or a file could not be read or parsed.
	Files      int
	Incomplete bool
}

// skipDirs are directories never read: installed packages, build output,
// virtual environments, caches.
var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, "dist": true, "build": true, "out": true, "coverage": true,
	".next": true, ".nuxt": true, "vendor": true, "__pycache__": true, ".venv": true, "venv": true,
	"env": true, "site-packages": true, ".tox": true, ".mypy_cache": true, ".pytest_cache": true,
}

// work is one (finding, record) to answer.
type work struct {
	f      Finding
	rec    secaffected.Record
	target secaffectedmatch.Target
	reason secreach.Reason
	credit string
}

// Run answers every finding whose advisory has a record.
func Run(ctx context.Context, in Input) Result {
	var res Result
	if in.Feed == nil || len(in.Findings) == 0 {
		return res
	}
	byID := indexRecords(in.Feed.Records)
	var todo []work
	needles := map[string]bool{}
	for _, f := range in.Findings {
		if f.Ecosystem != "npm" && f.Ecosystem != "PyPI" {
			continue
		}
		rec, ok := recordFor(byID, f)
		if !ok {
			continue
		}
		w := work{f: f, rec: rec, credit: credit(in.Feed.Sources, rec.Sources)}
		switch {
		case rec.Outcome == secaffected.OutcomeNoUsefulList:
			w.reason = secreach.ReasonNoUsefulList
		case rec.Outcome != secaffected.OutcomeList:
			w.reason = secreach.ReasonCouldNotTell
		case stale(in.LocalModified, rec):
			w.reason = secreach.ReasonListStale
		case in.Parser == nil:
			w.reason = in.NoParser
			if w.reason == "" {
				w.reason = secreach.ReasonParserUnavailable
			}
		default:
			w.target = secaffectedmatch.Target{Ecosystem: rec.Ecosystem, Package: rec.Package, Imports: rec.Imports}
			for _, n := range needlesOf(w.target) {
				needles[n] = true
			}
		}
		todo = append(todo, w)
	}
	if len(todo) == 0 {
		return res
	}
	var proj *secaffectedmatch.Project
	if len(needles) > 0 {
		files, n, incomplete := readApp(ctx, in.Root, in.Parser, needles, limitsOr(in.Limits))
		res.Files, res.Incomplete = n, incomplete
		proj = secaffectedmatch.NewProject(files)
	}
	runs := map[string]*secreach.SymbolRun{}
	for _, w := range todo {
		for _, p := range w.f.Paths {
			rec := secreach.SymbolRecord{Module: w.f.Package, Version: w.f.Version, ID: w.rec.ID, Credit: w.credit}
			if w.reason != "" {
				rec.Verdict, rec.Reason = secreach.VerdictUnknown, w.reason
			} else {
				answer(&rec, proj.Match(w.target, []string{scopeOf(p)}), w.target, res.Incomplete)
			}
			r := runs[p]
			if r == nil {
				r = &secreach.SymbolRun{Source: secreach.SourceAffectedFunctions, Target: p}
				runs[p] = r
			}
			r.Records = append(r.Records, rec)
			res.Answers = append(res.Answers, Answer{Package: w.f.Package, Version: w.f.Version, Advisory: w.rec.ID, Path: p, Record: rec})
		}
	}
	keys := make([]string, 0, len(runs))
	for k := range runs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		res.Runs = append(res.Runs, *runs[k])
	}
	return res
}

// answer turns the matcher's result into a stored record.
func answer(rec *secreach.SymbolRecord, r secaffectedmatch.Result, t secaffectedmatch.Target, incomplete bool) {
	switch {
	case r.Verdict == secaffectedmatch.Called:
		rec.Verdict, rec.Symbol, rec.In, rec.TestsOnly = secreach.VerdictCalled, r.Hit.Function, r.Hit.In, r.TestsOnly
		rec.At = r.Hit.File + ":" + itoa(r.Hit.Line)
	case incomplete:
		rec.Verdict, rec.Reason = secreach.VerdictUnknown, secreach.ReasonAppFilesIncomplete
	case r.Verdict == secaffectedmatch.NoCallFound:
		rec.Verdict, rec.TestsOnly = secreach.VerdictNoCallFound, r.TestsOnly
		for _, im := range t.Imports {
			rec.Looked = append(rec.Looked, im.Attribute)
		}
	default:
		rec.Verdict, rec.Reason = secreach.VerdictUnknown, secreach.ReasonPackageNotImported
	}
}

// indexRecords maps every id and alias to its records.
func indexRecords(recs []secaffected.Record) map[string][]secaffected.Record {
	out := map[string][]secaffected.Record{}
	for _, r := range recs {
		out[r.ID] = append(out[r.ID], r)
		for _, a := range r.Aliases {
			out[a] = append(out[a], r)
		}
	}
	return out
}

// recordFor is the finding's record: one of its ids, the same ecosystem
// and package.
func recordFor(byID map[string][]secaffected.Record, f Finding) (secaffected.Record, bool) {
	for _, id := range f.IDs {
		for _, r := range byID[id] {
			if r.Ecosystem == f.Ecosystem && samePackage(f.Ecosystem, r.Package, f.Package) {
				return r, true
			}
		}
	}
	return secaffected.Record{}, false
}

func samePackage(eco, a, b string) bool {
	if eco == "PyPI" {
		return pep503(a) == pep503(b)
	}
	return a == b
}

func pep503(s string) string {
	return strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(s))
}

// stale: the advisory on this machine changed after the list was made.
func stale(local func(eco, id string) (time.Time, bool), rec secaffected.Record) bool {
	if local == nil {
		return false
	}
	made, err := time.Parse(time.RFC3339Nano, rec.AdvisoryModified)
	if err != nil {
		return true
	}
	have, ok := local(rec.Ecosystem, rec.ID)
	return ok && have.After(made)
}

// credit names the record's sources and licences.
func credit(table []secaffected.Source, ids []string) string {
	var parts []string
	for _, id := range ids {
		for _, s := range table {
			if s.ID == id {
				parts = append(parts, s.Name+", "+s.License+" ("+s.LicenseURL+")")
			}
		}
	}
	return strings.Join(parts, "; ")
}

// needlesOf are the strings an app file must contain to be worth parsing
// for the target: the package and its listed modules.
func needlesOf(t secaffectedmatch.Target) []string {
	out := []string{t.Package}
	if t.Ecosystem == "PyPI" {
		out = append(out, strings.ReplaceAll(strings.ToLower(t.Package), "-", "_"))
	}
	for _, im := range t.Imports {
		for _, m := range im.Modules {
			if t.Ecosystem == "PyPI" {
				if i := strings.IndexByte(m, '.'); i > 0 {
					m = m[:i]
				}
			}
			out = append(out, m)
		}
	}
	return out
}

// scopeOf is the directory a lockfile or manifest covers.
func scopeOf(p string) string {
	d := path.Dir(p)
	if d == "." {
		return ""
	}
	return d
}

func limitsOr(l Limits) Limits {
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = DefaultLimits.MaxFileBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = DefaultLimits.MaxFiles
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = DefaultLimits.MaxTotalBytes
	}
	return l
}

// maxExpandRounds bounds how far the needle set grows through the app's
// own modules (a file that imports a file that imports the package).
const maxExpandRounds = 4

// candidate is one app source file found by the walk.
type candidate struct {
	rel     string
	lang    secaffectedmatch.Lang
	grammar string
	src     []byte
}

// readApp walks the app's source files and parses those that mention a
// needle, then those that mention a parsed file's module name, up to
// maxExpandRounds rounds.
func readApp(ctx context.Context, root string, p Parser, needles map[string]bool, lim Limits) ([]secaffectedmatch.File, int, bool) {
	var cands []candidate
	var total int64
	incomplete := false
	err := filepath.WalkDir(root, func(abs string, d fs.DirEntry, err error) error {
		if err != nil {
			incomplete = true
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if abs != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, rerr := filepath.Rel(root, abs)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		lang, pl, ok := secaffectedmatch.LangOf(rel)
		if !ok {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() > lim.MaxFileBytes {
			incomplete = true
			return nil
		}
		if len(cands) >= lim.MaxFiles || total+info.Size() > lim.MaxTotalBytes {
			incomplete = true
			return fs.SkipAll
		}
		src, rerr := os.ReadFile(abs) //nolint:gosec // G304: a file under the project root the walk found
		if rerr != nil {
			incomplete = true
			return nil
		}
		total += int64(len(src))
		cands = append(cands, candidate{rel: rel, lang: lang, grammar: pl, src: src})
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		incomplete = true
	}
	picked := make([]bool, len(cands))
	var files []secaffectedmatch.File
	for round := 0; round <= maxExpandRounds && len(needles) > 0; round++ {
		next := map[string]bool{}
		for i, c := range cands {
			if picked[i] || !mentions(c.src, needles) {
				continue
			}
			picked[i] = true
			res, perr := p.Parse(ctx, c.src, c.grammar, c.rel)
			if perr != nil {
				incomplete = true
				continue
			}
			files = append(files, secaffectedmatch.File{Path: c.rel, Lang: c.lang, Src: c.src, Parsed: res})
			for _, n := range moduleNames(c.rel) {
				next[n] = true
			}
		}
		needles = next
	}
	return files, len(files), incomplete
}

func mentions(src []byte, needles map[string]bool) bool {
	for n := range needles {
		if n != "" && bytes.Contains(src, []byte(n)) {
			return true
		}
	}
	return false
}

// moduleNames are the names another app file would import rel by: its
// base name without the extension, or its directory for an index or
// __init__ file.
func moduleNames(rel string) []string {
	base := path.Base(rel)
	if i := strings.IndexByte(base, '.'); i > 0 {
		base = base[:i]
	}
	if base == "index" || base == "__init__" {
		if d := path.Base(path.Dir(rel)); d != "." && d != "/" {
			return []string{d}
		}
		return nil
	}
	return []string{base}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
