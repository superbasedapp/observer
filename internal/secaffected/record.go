package secaffected

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Schema is the feed artifact's schema.
const Schema = "sbo.affected-functions.v1"

// Artifact is the feed artifact's name in the content kind's directory.
const Artifact = "affected-functions.json"

// Caps.
const (
	// MaxArtifactBytes caps one feed artifact.
	MaxArtifactBytes = 64 << 20
	// MaxRecords caps the records one artifact carries.
	MaxRecords = 200000
	// MaxImports is the specific-list bar's entry cap: a list of more
	// public functions than this is not specific (Bar).
	MaxImports = 15
	// MaxModules caps the modules one attribute is reached from.
	MaxModules = 16
	// MaxVulnerable caps the changed functions a record names.
	MaxVulnerable = 50
)

// Outcome is a record's result.
type Outcome string

// The outcomes.
const (
	// OutcomeList: a reviewed, specific list of public functions.
	OutcomeList Outcome = "list"
	// OutcomeNoUsefulList: the reviews agreed there is no specific list,
	// for the record's reason (any use of the package, an application).
	OutcomeNoUsefulList Outcome = "no_useful_list"
	// OutcomeCouldNotTell: the pipeline or the reviews could not decide.
	OutcomeCouldNotTell Outcome = "could_not_tell"
)

// ReasonSpec is one row of the reason table.
type ReasonSpec struct {
	Code    string
	Outcome Outcome
	// Text is what a surface shows.
	Text string
}

// reasonTable is THE reason table, one test case per row; the order is the
// precedence when two reviews agree on an outcome but name different
// reasons.
var reasonTable = []ReasonSpec{
	{"application", OutcomeNoUsefulList, "The package is run as a program, server or command, not imported by an app."},
	{"import_time", OutcomeNoUsefulList, "The flaw runs when the package is imported or installed, before any call."},
	{"too_broad", OutcomeNoUsefulList, "Any use of the package: more public functions reach the flaw than a specific list allows."},
	{"configuration", OutcomeNoUsefulList, "The flaw depends on how the package is set up or deployed, not on one call."},
	{"no_fix_source", OutcomeCouldNotTell, "No fix commit and no pair of affected and fixed releases to compare."},
	{"source_unavailable", OutcomeCouldNotTell, "The fix commit or a release archive could not be fetched, or was refused as unsafe."},
	{"native_code", OutcomeCouldNotTell, "The fix changed only compiled code, which the pipeline does not trace."},
	{"no_changed_function", OutcomeCouldNotTell, "The fix changed no function the pipeline can name."},
	{"reviewers_disagree", OutcomeCouldNotTell, "Three independent reviews did not agree."},
	{"reviewer_unsure", OutcomeCouldNotTell, "The reviews agreed the code does not show which public functions reach the flaw."},
}

// Reasons returns a copy of the reason table.
func Reasons() []ReasonSpec {
	out := make([]ReasonSpec, len(reasonTable))
	copy(out, reasonTable)
	return out
}

// ReasonOf returns the row for code.
func ReasonOf(code string) (ReasonSpec, bool) {
	for _, r := range reasonTable {
		if r.Code == code {
			return r, true
		}
	}
	return ReasonSpec{}, false
}

// reasonRank is a reason's precedence (its row index).
func reasonRank(code string) int {
	for i, r := range reasonTable {
		if r.Code == code {
			return i
		}
	}
	return len(reasonTable)
}

// Import is one public attribute and the modules it is reached from: the
// OSV ecosystem_specific.imports entry PyPI advisories use.
type Import struct {
	Attribute string   `json:"attribute"`
	Modules   []string `json:"modules"`
}

// Method is how the changed code was found.
type Method string

// The methods.
const (
	MethodFixCommit   Method = "fix_commit"
	MethodReleaseDiff Method = "release_diff"
	MethodNone        Method = "none"
)

// Record is one advisory's result.
type Record struct {
	// ID is the GitHub advisory id; Aliases the advisory's other ids.
	ID      string   `json:"id"`
	Aliases []string `json:"aliases,omitempty"`
	// Ecosystem is "npm" or "PyPI"; Package the registry name.
	Ecosystem string  `json:"ecosystem"`
	Package   string  `json:"package"`
	Outcome   Outcome `json:"outcome"`
	// Reason is the reason table's code; empty for a list.
	Reason string `json:"reason,omitempty"`
	// Imports is the list (OutcomeList only), sorted by attribute.
	Imports []Import `json:"imports,omitempty"`
	// Vulnerable names the changed functions the list was traced from,
	// for provenance; a matcher matches Imports.
	Vulnerable []string `json:"vulnerable,omitempty"`
	Method     Method   `json:"method"`
	// FixCommits are "<repository URL>@<sha>"; LastAffected and
	// FirstFixed the releases compared.
	FixCommits   []string `json:"fix_commits,omitempty"`
	LastAffected string   `json:"last_affected,omitempty"`
	FirstFixed   string   `json:"first_fixed,omitempty"`
	// Reviews is how many independent reviews decided (2, or 3 after a
	// disagreement); 0 when there was nothing to review.
	Reviews int `json:"reviews"`
	// AdvisoryModified is the advisory's modified time the record was
	// made from (RFC3339), so a record older than its advisory shows.
	AdvisoryModified string `json:"advisory_modified"`
	// Sources are the source table's ids the record derives from.
	Sources []string `json:"sources"`
}

// Source is one upstream the feed derives from and credits.
type Source struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	URL        string `json:"url"`
	License    string `json:"license"`
	LicenseURL string `json:"license_url"`
}

// sourceTable is the credited upstreams. Both are CC-BY 4.0: the feed
// credits them, links the licence, says what was changed, and adds no
// term that restricts reuse of the data (a signature is not one).
var sourceTable = []Source{
	{ID: "ghsa", Name: "GitHub Advisory Database", URL: "https://github.com/github/advisory-database", License: "CC-BY-4.0", LicenseURL: "https://creativecommons.org/licenses/by/4.0/"},
	{ID: "pypa", Name: "PyPI Advisory Database", URL: "https://github.com/pypa/advisory-database", License: "CC-BY-4.0", LicenseURL: "https://creativecommons.org/licenses/by/4.0/"},
}

// Sources returns a copy of the source table.
func Sources() []Source {
	out := make([]Source, len(sourceTable))
	copy(out, sourceTable)
	return out
}

// SourcesFor returns the source ids a record with id and aliases derives
// from: GitHub's for a GHSA id, PyPI's when a PYSEC id is among them.
func SourcesFor(id string, aliases []string) []string {
	var out []string
	all := append([]string{id}, aliases...)
	for _, s := range []struct{ prefix, src string }{{"GHSA-", "ghsa"}, {"PYSEC-", "pypa"}} {
		for _, a := range all {
			if strings.HasPrefix(a, s.prefix) {
				out = append(out, s.src)
				break
			}
		}
	}
	return out
}

// Notice is the feed's statement of what it is and how to use it.
const Notice = "Function lists derived by superbased from the credited advisory databases and the packages' published code; " +
	"the advisories' own text is not included, and the lists are changed from the originals. " +
	"A list ranks a finding and never hides one: an app that imports the package and calls none of the listed functions is " +
	"\"imported, no call found\", never \"not affected\"."

// Feed is the artifact.
type Feed struct {
	Schema      string   `json:"schema"`
	GeneratedAt string   `json:"generated_at"`
	Notice      string   `json:"notice"`
	Sources     []Source `json:"sources"`
	Records     []Record `json:"records"`
}

// ErrInvalid wraps every refusal.
var ErrInvalid = errors.New("secaffected: invalid")

var (
	idRE        = regexp.MustCompile(`^(GHSA(-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+)$`)
	attributeRE = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*$`)
	ecosystems  = map[string]bool{"npm": true, "PyPI": true}
	methods     = map[Method]bool{MethodFixCommit: true, MethodReleaseDiff: true, MethodNone: true}
)

// validModule accepts an import path: a Python dotted module or an npm
// specifier (scope, name and subpath), never a path that climbs or is
// absolute.
func validModule(m string) bool {
	if m == "" || len(m) > 256 || strings.HasPrefix(m, "/") || strings.HasPrefix(m, ".") || strings.Contains(m, "..") || strings.ContainsAny(m, " \t\n\\") {
		return false
	}
	return true
}

// ValidateRecord checks one record.
func ValidateRecord(r Record) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: record %s: %s", ErrInvalid, r.ID, fmt.Sprintf(format, a...))
	}
	if !idRE.MatchString(r.ID) {
		return bad("id is not a GHSA or PYSEC id")
	}
	if !ecosystems[r.Ecosystem] {
		return bad("ecosystem %q", r.Ecosystem)
	}
	if r.Package == "" || len(r.Package) > 214 {
		return bad("package name")
	}
	if !methods[r.Method] {
		return bad("method %q", r.Method)
	}
	if r.Reviews < 0 || r.Reviews > 3 {
		return bad("reviews %d", r.Reviews)
	}
	if len(r.Vulnerable) > MaxVulnerable {
		return bad("%d vulnerable functions (max %d)", len(r.Vulnerable), MaxVulnerable)
	}
	if len(r.Sources) == 0 {
		return bad("no source to credit")
	}
	for _, s := range r.Sources {
		if !knownSource(s) {
			return bad("source %q", s)
		}
	}
	switch r.Outcome {
	case OutcomeList:
		if r.Reason != "" {
			return bad("a list has no reason")
		}
		if r.Reviews < 2 {
			return bad("a list needs two agreeing reviews")
		}
		if len(r.Imports) == 0 || len(r.Imports) > MaxImports {
			return bad("%d imports (want 1 to %d)", len(r.Imports), MaxImports)
		}
		seen := map[string]bool{}
		for _, im := range r.Imports {
			if !attributeRE.MatchString(im.Attribute) || seen[im.Attribute] {
				return bad("attribute %q", im.Attribute)
			}
			seen[im.Attribute] = true
			if len(im.Modules) == 0 || len(im.Modules) > MaxModules {
				return bad("attribute %s has %d modules", im.Attribute, len(im.Modules))
			}
			for _, m := range im.Modules {
				if !validModule(m) {
					return bad("module %q", m)
				}
			}
		}
	case OutcomeNoUsefulList, OutcomeCouldNotTell:
		spec, ok := ReasonOf(r.Reason)
		if !ok || spec.Outcome != r.Outcome {
			return bad("reason %q is not one of %s's", r.Reason, r.Outcome)
		}
		if len(r.Imports) != 0 {
			return bad("only a list carries imports")
		}
	default:
		return bad("outcome %q", r.Outcome)
	}
	return nil
}

func knownSource(id string) bool {
	for _, s := range sourceTable {
		if s.ID == id {
			return true
		}
	}
	return false
}

// normalizeRecord sorts a record's lists so equal records encode equally.
func normalizeRecord(r *Record) {
	for i := range r.Imports {
		r.Imports[i].Modules = sortedUnique(r.Imports[i].Modules)
	}
	sort.Slice(r.Imports, func(i, j int) bool { return r.Imports[i].Attribute < r.Imports[j].Attribute })
	r.Aliases = sortedUnique(r.Aliases)
	r.Vulnerable = sortedUnique(r.Vulnerable)
	r.FixCommits = sortedUnique(r.FixCommits)
	r.Sources = sortedUnique(r.Sources)
}

func sortedUnique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	m := map[string]bool{}
	var out []string
	for _, s := range in {
		if !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// Encode validates the records and writes the artifact: records sorted by
// ecosystem, package and id, the source table and the notice included.
func Encode(generatedAt string, records []Record) ([]byte, error) {
	if len(records) == 0 || len(records) > MaxRecords {
		return nil, fmt.Errorf("%w: %d records (want 1 to %d)", ErrInvalid, len(records), MaxRecords)
	}
	out := make([]Record, len(records))
	copy(out, records)
	seen := map[string]bool{}
	for i := range out {
		normalizeRecord(&out[i])
		if err := ValidateRecord(out[i]); err != nil {
			return nil, err
		}
		key := out[i].Ecosystem + "\x00" + out[i].Package + "\x00" + out[i].ID
		if seen[key] {
			return nil, fmt.Errorf("%w: record %s repeats", ErrInvalid, out[i].ID)
		}
		seen[key] = true
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.ID < b.ID
	})
	f := Feed{Schema: Schema, GeneratedAt: generatedAt, Notice: Notice, Sources: Sources(), Records: out}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(f); err != nil {
		return nil, fmt.Errorf("secaffected.Encode: %w", err)
	}
	if buf.Len() > MaxArtifactBytes {
		return nil, fmt.Errorf("%w: artifact is %d bytes (max %d)", ErrInvalid, buf.Len(), MaxArtifactBytes)
	}
	return buf.Bytes(), nil
}

// Decode reads and checks an artifact the way a node will: the schema, the
// source table credited, every record valid, no record repeated.
func Decode(raw []byte) (Feed, error) {
	if len(raw) > MaxArtifactBytes {
		return Feed{}, fmt.Errorf("%w: artifact is %d bytes (max %d)", ErrInvalid, len(raw), MaxArtifactBytes)
	}
	var f Feed
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&f); err != nil {
		return Feed{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if dec.More() {
		return Feed{}, fmt.Errorf("%w: trailing data", ErrInvalid)
	}
	if f.Schema != Schema {
		return Feed{}, fmt.Errorf("%w: schema %q", ErrInvalid, f.Schema)
	}
	if len(f.Records) == 0 || len(f.Records) > MaxRecords {
		return Feed{}, fmt.Errorf("%w: %d records", ErrInvalid, len(f.Records))
	}
	credited := map[string]bool{}
	for _, s := range f.Sources {
		if s.License == "" || s.URL == "" {
			return Feed{}, fmt.Errorf("%w: source %q lacks its licence or link", ErrInvalid, s.ID)
		}
		credited[s.ID] = true
	}
	seen := map[string]bool{}
	for _, r := range f.Records {
		if err := ValidateRecord(r); err != nil {
			return Feed{}, err
		}
		for _, s := range r.Sources {
			if !credited[s] {
				return Feed{}, fmt.Errorf("%w: record %s derives from %s, which the feed does not credit", ErrInvalid, r.ID, s)
			}
		}
		key := r.Ecosystem + "\x00" + r.Package + "\x00" + r.ID
		if seen[key] {
			return Feed{}, fmt.Errorf("%w: record %s repeats", ErrInvalid, r.ID)
		}
		seen[key] = true
	}
	return f, nil
}

// Bar applies the specific-list bar to an agreed list (definitions written
// before the second test, docs/plans/spikes/security-gap-2026-12-15/
// affected-functions-bars.md): at most MaxImports entries, and at most half
// the package's public surface unless that surface is 3 or fewer. A list
// past it becomes "any use of the package" (too_broad). surface 0 means not
// counted, and then only the entry cap applies.
func Bar(n, surface int) bool {
	if n == 0 || n > MaxImports {
		return false
	}
	if surface == 0 || surface <= 3 {
		return true
	}
	return 2*n <= surface
}
