package secverify

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// engines.go is the engine half of verify (lane S2a): Opengrep and Trivy
// run by the cmd layer on the changed files at the merge base and at the
// head, each from a copy written from git objects (no checkout, no
// filters), and handed in here as plain results. Verify judges them like
// its native detectors: one detector row per engine, its new findings (the
// head's minus the base's, by the engine finding's location-free key), and
// a coverage row that reads "not checked" whenever the engine is missing,
// failed, or saw only part of the change. A required engine that is not
// checked makes the verdict unknown (the verdict table's
// required_incomplete row); nothing an engine did not see is ever clean.

// The engine detector ids, the names the policy uses.
const (
	EngineOpengrep = "opengrep"
	EngineTrivy    = "trivy"
)

// CoverageNotChecked is an engine that did not check the change: no
// engine was supplied, it failed or was refused, the base could not be
// scanned, or it read only part of the change. Never clean.
const CoverageNotChecked CoverageStatus = "not_checked"

// EngineFinding is one engine finding, already mapped by the cmd layer:
// every text field comes from the engine's adapter (the rule pack's
// templates or the engine's closed rule table), never repository text.
type EngineFinding struct {
	RuleID     string
	Path       string
	Line       int
	Category   Category
	Severity   Severity
	Confidence Confidence
	Message    string
	// Key is the finding's location-free identity (the adapter's local
	// key): the same match at the base and the head keys the same, so a
	// line moved by an edit above it is not a new finding.
	Key string
	// Blocking is true when the rule cleared the precision bar for
	// blocking (an Opengrep rule's pack row); Trivy's closed rules are
	// judged by severity alone.
	Blocking bool
}

// EngineRun is one engine's run over the change.
type EngineRun struct {
	// Engine is EngineOpengrep or EngineTrivy.
	Engine string
	// Checked is true only when the engine ran at both the base and the
	// head, passed its self-test, and read every file it was given.
	Checked bool
	// Note is the fixed sentence the coverage row carries (why it is not
	// checked, or how it ran).
	Note string
	// Version is the engine version that ran ("" when none did).
	Version string
	// Files is how many files the head run read.
	Files int
	// PolicySkipped is how many files of the head the engine would have
	// read but the policy's engine_skip_paths left out: shown as skipped
	// by policy, never as checked.
	PolicySkipped int
	// New are the head's findings that are not at the base.
	New []EngineFinding
}

// engineRows are the engine rows of the detector table. They are not in
// the built-in require list: a run with no engines supplied (no
// --driver-dir) must not turn every check unknown. A policy that requires
// them, or a run given --driver-dir under the built-in policy
// (RequireSuppliedEngines), makes a missing engine unknown.
var engineRows = []Detector{
	{
		ID: EngineOpengrep, Category: CategoryCode, Phase: "S2a", Run: engineDetector(EngineOpengrep),
		NotRequired: "it needs the engine fetched into --driver-dir; the policy requires it, or --driver-dir does under the built-in policy",
	},
	{
		ID: EngineTrivy, Category: CategoryIaC, Phase: "S2a", Run: engineDetector(EngineTrivy),
		NotRequired: "it needs the engine fetched into --driver-dir; the policy requires it, or --driver-dir does under the built-in policy",
	},
}

// EngineIDs lists the engine detector ids in table order.
func EngineIDs() []string {
	out := make([]string, 0, len(engineRows))
	for _, r := range engineRows {
		out = append(out, r.ID)
	}
	return out
}

// NotRunNoIsolation opens the note of an engine that needs an empty
// network namespace on a runner that could not give it one.
const NotRunNoIsolation = "not run: no isolation"

// IsEngine reports whether a detector id is an engine row.
func IsEngine(id string) bool {
	for _, r := range engineRows {
		if r.ID == id {
			return true
		}
	}
	return false
}

// RequireSuppliedEngines adds the engines to the require list of a policy
// that named none (the built-in policy, or a file or org policy with no
// require key) when the caller supplied engines (--driver-dir): asking for
// the engines and then passing because one did not run would read a missing
// engine as clean. A policy that names its require list keeps it.
// cannotRun names engines this runner cannot run at all (Trivy with no
// empty network namespace): they are shown "not run" and left out of a
// defaulted require list, so the run rests on the engines that can run; a
// policy that names one in require still makes its absence unknown.
func RequireSuppliedEngines(p Policy, supplied bool, cannotRun ...string) Policy {
	if !supplied || !p.RequireDefaulted {
		return p
	}
	skip := map[string]bool{}
	for _, id := range cannotRun {
		skip[id] = true
	}
	for _, id := range EngineIDs() {
		if p.Detectors[id] == ActionOff || skip[id] {
			continue
		}
		have := false
		for _, r := range p.Require {
			if r == id {
				have = true
			}
		}
		if !have {
			p.Require = append(p.Require, id)
		}
	}
	return p
}

// engineDetector is an engine row's Run: it reads the engine's run from
// the input and never anything else.
func engineDetector(id string) func(context.Context, Input) Result {
	return func(_ context.Context, in Input) Result {
		run, ok := in.Engines[id]
		if !ok {
			return Result{Coverage: Coverage{
				Detector: id, Status: CoverageNotChecked,
				Note: "not checked: no engine was supplied (pass --driver-dir with the fetched engines)",
			}}
		}
		cov := Coverage{Detector: id, Status: CoverageComplete, Files: run.Files, Note: run.Note}
		if !run.Checked {
			cov.Status = CoverageNotChecked
			if !strings.HasPrefix(cov.Note, "not checked") && !strings.HasPrefix(cov.Note, NotRunNoIsolation) {
				cov.Note = "not checked: " + cov.Note
			}
		}
		if run.PolicySkipped > 0 {
			cov.Skipped, cov.SkipReason = run.PolicySkipped, "skipped by policy (engine_skip_paths)"
		}
		if run.Version != "" {
			cov.Note = strings.TrimSpace(cov.Note + " (" + engineTitle(id) + " " + clipSafe(run.Version, 32) + ")")
		}
		out := make([]Finding, 0, len(run.New))
		occ := map[string]int{}
		for _, f := range run.New {
			rule := id + "/" + f.RuleID
			n := occ[rule+"\x00"+f.Path]
			occ[rule+"\x00"+f.Path]++
			// The fingerprint is the rule, the path and the occurrence, like
			// every other detector's: the engine's key is a digest of the
			// matched text and stays here (base and head subtraction).
			out = append(out, Finding{
				RuleID: rule, Detector: id, Category: f.Category, Severity: f.Severity, Confidence: f.Confidence,
				Path: f.Path, Line: f.Line, Message: f.Message, Fingerprint: fingerprint(rule, f.Path, n),
				DefaultAction: engineDefaultAction(id, f),
			})
		}
		return Result{Findings: out, Coverage: cov}
	}
}

// engineDefaultAction is an engine finding's own judgement before the
// policy: Trivy's high and critical misconfigurations deny; an Opengrep
// finding denies only when its rule cleared the precision bar for
// blocking and it is high or critical. Everything else is a flag. A
// policy's detector action overrides it (`opengrep = "deny"`).
func engineDefaultAction(id string, f EngineFinding) Action {
	high := f.Severity == SeverityHigh || f.Severity == SeverityCritical
	switch {
	case id == EngineTrivy && high:
		return ActionDeny
	case id == EngineOpengrep && high && f.Blocking:
		return ActionDeny
	}
	return ActionFlag
}

func engineTitle(id string) string {
	switch id {
	case EngineOpengrep:
		return "Opengrep"
	case EngineTrivy:
		return "Trivy"
	}
	return id
}

// NewEngineFindings returns the head findings that are not at the base:
// each base finding cancels one head finding with the same key, so two
// copies of a pattern where the base had one leave one new finding.
// Findings with no key are compared by rule, path and occurrence.
func NewEngineFindings(head, base []EngineFinding) []EngineFinding {
	left := map[string]int{}
	for _, f := range base {
		left[engineKey(f)]++
	}
	var out []EngineFinding
	for _, f := range head {
		k := engineKey(f)
		if left[k] > 0 {
			left[k]--
			continue
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Line < out[j].Line
	})
	return out
}

func engineKey(f EngineFinding) string {
	if f.Key != "" {
		return "k\x00" + f.Key
	}
	return fmt.Sprintf("r\x00%s\x00%s", f.RuleID, f.Path)
}
