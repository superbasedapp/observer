package sarifimport

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secfinding/sarif"
	"github.com/marmutapp/superbased-observer/internal/secscan"
)

// DriverID is the registry id; the component is "security.scan." + DriverID.
const DriverID = "sarif-import"

// ComponentID is the catalog row that owns the driver.
const ComponentID = "security.scan." + DriverID

// OwnPack is the rule pack of a finding the assessments' own import recorded
// (Input.OwnWords). The Findings tab reads it to say the finding came from an
// Observer assessment rather than from an imported file.
const OwnPack = secfinding.AssessmentPack

// LineageMethod names the lineage inference on each finding.
const LineageMethod = "sarifimport.lineage.v1"

// Tool is one row of the closed producer picker (`--tool`): the id is the
// rule-id prefix of every finding the file carries, so two tools' rules
// never share an id.
type Tool struct {
	ID    string
	Label string
}

// Tools is THE producer picker. A tool not listed imports as "other".
var Tools = []Tool{
	{ID: "codeql", Label: "CodeQL (installed by you)"},
	{ID: "gosec", Label: "gosec"},
	{ID: "bandit", Label: "Bandit"},
	{ID: "semgrep", Label: "Semgrep (your own rules or subscription)"},
	{ID: "claude-security", Label: "Claude Security plugin"},
	{ID: "codex-security", Label: "Codex Security plugin"},
	{ID: "other", Label: "Another tool that writes SARIF"},
}

// KnownTool reports whether id is in the picker.
func KnownTool(id string) bool {
	return slices.ContainsFunc(Tools, func(t Tool) bool { return t.ID == id })
}

// ErrUnknownTool is returned for a tool id outside the picker.
var ErrUnknownTool = errors.New("sarifimport: unknown tool (see the picker)")

// LineageFunc returns the lineage of the latest AI edit of rel (a
// project-relative, slash-separated path) in the project's sessions, and
// whether there is one.
type LineageFunc func(rel string) (secfinding.Lineage, bool)

// ContextFunc returns the second identity of a finding at lines start..end of
// rel (a project-relative, slash-separated path): secfinding.ContextKey over
// the file's lines, or "" when the file cannot be read or the lines are too
// short or common to say where the finding is.
type ContextFunc func(rel string, start, end int) string

// Input is one import.
type Input struct {
	// Data is the SARIF file's bytes (at most sarif.MaxBytes; the decoder
	// refuses more).
	Data []byte
	// Tool is a picker id.
	Tool            string
	ProjectRoot     string
	ProjectRootHash string
	// Lineage may be nil: no lineage is attached.
	Lineage LineageFunc
	// Context may be nil: no second identity is attached. It returns the
	// context key (secfinding.ContextKey) of the flagged lines of one file, or
	// "" when it cannot say (the caller reads the file; the import never does).
	Context ContextFunc
	// KeepAll lifts the result caps (sarif.MaxResults, sarif.MaxRules,
	// sarif.MaxRuns and the sarif-import row's MaxResults): every result of the
	// file is mapped and recorded, and the file stays bounded by sarif.MaxBytes
	// and sarif.MaxDepth. It is set only for a file Observer wrote itself (the
	// box assessment's findings.sarif after PrepareSARIF), never for a file a
	// person or another tool produced: the zero value keeps every cap.
	KeepAll bool
	// OwnWords says the file is one Observer derived itself from a model it checked
	// (the assessments' own import): each result's message is Observer's own
	// words from closed tables, so it is kept as the finding's title and the rule
	// pack says the finding came from an assessment (OwnPack). A file a person
	// uploads or names on the command line never sets it: its message is the
	// producing tool's text and is replaced by the generic line.
	OwnWords bool
}

// rootBaseIDs are the uriBaseId values read as the project root; any other
// is refused (the file's own originalUriBaseIds are never read: they could
// redirect a location anywhere).
var rootBaseIDs = []string{"%SRCROOT%", "SRCROOT", "PROJECTROOT"}

// maxLine bounds a reported line number.
const maxLine = 10_000_000

// maxURI bounds a reported URI.
const maxURI = 1024

// StrictLocation is the import's location rule (the strictest default,
// section 4.5.3): it returns the project-relative path, or the closed
// reason the location was refused.
func StrictLocation(uri, baseID, root string) (string, string) {
	switch {
	case uri == "":
		return "", "empty_uri"
	case len(uri) > maxURI:
		return "", "uri_too_long"
	case strings.ContainsRune(uri, '\\'):
		return "", "backslash"
	case strings.ContainsAny(uri, "?#"):
		return "", "query_or_fragment"
	case strings.IndexFunc(uri, unicode.IsControl) >= 0:
		return "", "control_character"
	}
	file := strings.HasPrefix(strings.ToLower(uri), "file:")
	if baseID != "" && (file || !slices.Contains(rootBaseIDs, baseID)) {
		return "", "foreign_base_id"
	}
	if !file {
		if i := strings.Index(uri, ":"); i > 0 && !strings.Contains(uri[:i], "/") {
			return "", "remote_uri"
		}
		if strings.HasPrefix(uri, "/") {
			return "", "absolute_without_scheme"
		}
	}
	rel, why := secscan.NormalizeLocation(uri, root)
	if why != secscan.LocOK {
		return "", string(why)
	}
	if strings.IndexFunc(rel, unicode.IsControl) >= 0 {
		return "", "control_character"
	}
	return rel, ""
}

// Import maps one SARIF file onto findings (never decides an outcome
// beyond the coverage rules): every finding is flag-only (low confidence,
// unknown baseline), refused results are counted as skips, an empty file
// is unknown and nothing an import reports is ever "clean".
func Import(in Input) (secscan.Result, error) {
	if !KnownTool(in.Tool) {
		return secscan.Result{}, ErrUnknownTool
	}
	if in.ProjectRoot == "" || in.ProjectRootHash == "" {
		return secscan.Result{}, errors.New("sarifimport: no project root")
	}
	log, err := sarif.DecodeWith(in.Data, sarif.Options{KeepAllResults: in.KeepAll})
	if err != nil {
		return secscan.Result{}, fmt.Errorf("sarifimport: %w", err)
	}
	row, _ := secscan.Adapter(DriverID)
	res := secscan.Result{Engine: secscan.EngineIdentity{Name: DriverID, Version: in.Tool}}
	var skipped []secscan.Skip
	truncated := false
	results := 0
	files := map[string]bool{}
	for _, run := range log.Runs {
		results += len(run.Results) + run.Dropped
		kept := sarif.Run{Tool: run.Tool, Dropped: run.Dropped, RulesDropped: run.RulesDropped}
		// The kept results carry the rewritten rule id (tool/id), so the adapter
		// would never find the file's own rule entry by it: keep the rule tags,
		// and nothing else of the rule, under the rewritten id (the CWE tags of a
		// rule reach References.CWE; severity and level stay what they were).
		kept.Tool.Rules = nil
		rules := ruleTags(run.Tool.Rules)
		tagged := map[string]bool{}
		for _, r := range run.Results {
			id, l, why := screenResult(run, r, in)
			if why != "" {
				skipped = append(skipped, secscan.Skip{Reason: why})
				continue
			}
			r.RuleID, r.RuleIndex = in.Tool+"/"+id, -1
			if tags := rules[id]; len(tags) > 0 && !tagged[r.RuleID] {
				tagged[r.RuleID] = true
				kept.Tool.Rules = append(kept.Tool.Rules, sarif.Rule{ID: r.RuleID, Tags: tags})
			}
			r.Locations = []sarif.Location{l}
			kept.Results = append(kept.Results, r)
		}
		fs, cov := secscan.Adapt(row, kept, secscan.AdaptOptions{
			ProjectRoot: in.ProjectRoot, ProjectRootHash: in.ProjectRootHash, Scope: policy.FindingScopeManual,
			Engine: res.Engine, KeepAll: in.KeepAll, ResultMessage: in.OwnWords,
		})
		skipped = append(skipped, cov.Skipped...)
		truncated = truncated || cov.Truncated
		for _, f := range fs {
			if !in.KeepAll && len(res.Findings) >= row.MaxResults {
				truncated = true
				break
			}
			f = importedFinding(f, in)
			files[f.Location.RelPath] = true
			res.Findings = append(res.Findings, secfinding.Normalize(f))
		}
	}
	res.Coverage = secscan.Coverage{Skipped: skipped, Truncated: truncated, FilesScanned: len(files)}
	res.Coverage.Outcome, res.Coverage.Reason = importOutcome(len(res.Findings), results)
	res.Coverage.Notes = []string{"Imported from a SARIF file the developer named; Observer did not run " + in.Tool + ", so an import never shows a project clean and closes no finding."}
	return res, nil
}

// Source returns the bytes of the file one import reads.
type Source func(ctx context.Context) ([]byte, error)

// Driver is the registry driver over one import: Scan reads Source once.
type Driver struct {
	Tool    string
	Source  Source
	Lineage LineageFunc
	// RootHash maps a project root to its hash (secposture.ProjectRootHash).
	RootHash func(root string) string
}

// Row is the registry row (section 4.4).
func (Driver) Row() secscan.DriverRow { return Row() }

// Row is the driver's registry row.
func Row() secscan.DriverRow {
	return secscan.DriverRow{
		ID: DriverID, Kind: secscan.KindSARIFImport, ComponentID: ComponentID,
		Categories:      []secfinding.Category{policy.FindingCodeVuln},
		Triggers:        []secfinding.Scope{policy.FindingScopeManual},
		Offline:         secscan.Offline{NoNetwork: true},
		SemanticAdapter: DriverID,
		Licence:         "the producing tool's licence is the developer's; Observer reads its output file only",
	}
}

// Probe always answers installed: there is no engine, only a file.
func (Driver) Probe(context.Context) secscan.Probe {
	return secscan.Probe{Installed: true, Verified: true, Platform: secscan.SupportSupported}
}

// Scan reads the file and imports it against t.ProjectRoot.
func (d Driver) Scan(ctx context.Context, t secscan.Target) (secscan.Result, error) {
	if d.Source == nil || d.RootHash == nil {
		return secscan.Result{Coverage: secscan.Coverage{Outcome: secscan.OutcomeNotScanned, Reason: "no_file"}}, nil
	}
	data, err := d.Source(ctx)
	if err != nil {
		return secscan.Result{Coverage: secscan.Coverage{Outcome: secscan.OutcomeFailed, Reason: "unreadable_file"}}, err
	}
	return Import(Input{Data: data, Tool: d.Tool, ProjectRoot: t.ProjectRoot, ProjectRootHash: d.RootHash(t.ProjectRoot), Lineage: d.Lineage})
}

// ruleTags maps each rule id of a run to the tags of its first entry that has
// any; a rule with no tags is not in the map.
func ruleTags(rules []sarif.Rule) map[string][]string {
	out := map[string][]string{}
	for _, r := range rules {
		if _, dup := out[r.ID]; dup || len(r.Tags) == 0 {
			continue
		}
		out[r.ID] = r.Tags
	}
	return out
}

// screenResult applies the import's per-result rules: it returns the rule id
// (the result's own, else the one its rule index names), the first location
// with its line range settled, or the closed reason the result is refused.
func screenResult(run sarif.Run, r sarif.Result, in Input) (id string, loc sarif.Location, why string) {
	id = r.RuleID
	if id == "" && r.RuleIndex >= 0 && r.RuleIndex < len(run.Tool.Rules) {
		id = run.Tool.Rules[r.RuleIndex].ID
	}
	if id == "" {
		return "", loc, "bad_rule_id"
	}
	if len(r.Locations) == 0 {
		return "", loc, "no_location"
	}
	l := r.Locations[0]
	if _, why := StrictLocation(l.URI, l.URIBaseID, in.ProjectRoot); why != "" {
		return "", loc, why
	}
	sl, el := l.StartLine, l.EndLine
	if el == 0 {
		el = sl
	}
	if sl < 0 || sl > maxLine || el < sl || el > maxLine {
		return "", loc, "line_out_of_range"
	}
	return id, sarif.Location{URI: l.URI, StartLine: sl, EndLine: el}, ""
}

// importedFinding stamps one adapted finding with the import's pack, message,
// attribution, lineage and context.
func importedFinding(f secfinding.Finding, in Input) secfinding.Finding {
	f.Rule.Pack = DriverID
	if in.OwnWords {
		f.Rule.Pack = OwnPack
	} else {
		f.Message = "Imported from " + in.Tool + " SARIF, rule " + f.Rule.ID
	}
	// The lineage match is by file, not by line: an AI edit of the
	// file says nothing about who wrote the flagged line, so the
	// class stays unknown and the org rollup never counts an import
	// as agent-introduced (audit finding 3). The lineage is attached
	// for the reader to follow.
	f.Attribution = secfinding.InferredAttribution{Class: policy.FindingAttributionUnknown, Method: LineageMethod, Confidence: policy.FindingConfidenceLow}
	if in.Lineage != nil {
		if lin, ok := in.Lineage(f.Location.RelPath); ok {
			f.Lineage = lin
		}
	}
	if in.Context != nil && f.Location.StartLine > 0 {
		f.ContextKey = in.Context(f.Location.RelPath, f.Location.StartLine, f.Location.EndLine)
	}
	return f
}

// importOutcome is the import's coverage outcome and reason: findings, else
// unknown (an import never proves a project clean).
func importOutcome(findings, results int) (secscan.Outcome, string) {
	switch {
	case findings > 0:
		return secscan.OutcomeFindings, ""
	case results == 0:
		// An empty file proves nothing: the tool may not have run, may have
		// scanned nothing, or may have been pointed elsewhere.
		return secscan.OutcomeUnknown, "empty_import"
	default:
		return secscan.OutcomeUnknown, "results_refused"
	}
}
