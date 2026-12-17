package secscan

import (
	"fmt"
	"strings"
)

// SkipNotParsed is the skip reason of a file an engine could not parse at
// all: it was not checked.
const SkipNotParsed = "not_parsed"

// ReasonNotParsed is a run's reason when it found nothing but could not
// parse some files, so it is not clean.
const ReasonNotParsed = "files_not_parsed"

// unparsedSkipReasons are the skip reasons that name a file the engine met
// but did not check in full: not parsed (Trivy, KICS), partially parsed
// (Opengrep's errors), lint failed (actionlint).
var unparsedSkipReasons = map[string]bool{SkipNotParsed: true, "partially_parsed": true, "lint_failed": true}

// UnparsedPaths returns the files a run's coverage lists as met but not
// checked in full, each once, in order.
func UnparsedPaths(c Coverage) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range c.Skipped {
		if s.Path != "" && unparsedSkipReasons[s.Reason] && !seen[s.Path] {
			seen[s.Path] = true
			out = append(out, s.Path)
		}
	}
	return out
}

// MarkUnparsed turns a clean outcome into unknown (ReasonNotParsed) when
// the coverage lists an unparsed file: an unchecked file is never clean.
func (c *Coverage) MarkUnparsed() {
	if c.Outcome == OutcomeClean && len(UnparsedPaths(*c)) > 0 {
		c.Outcome, c.Reason = OutcomeUnknown, ReasonNotParsed
	}
}

// UnparsedSummary is one line naming unparsed files (at most three by
// name), "" when there are none.
func UnparsedSummary(ps []string) string {
	if len(ps) == 0 {
		return ""
	}
	shown := ps
	if len(shown) > 3 {
		shown = shown[:3]
	}
	line := fmt.Sprintf("%d file(s) could not be parsed and were not checked: %s", len(ps), strings.Join(shown, ", "))
	if n := len(ps) - len(shown); n > 0 {
		line += fmt.Sprintf(" and %d more", n)
	}
	return line
}

// ReasonWithUnparsed is a run's reason with its unparsed files named:
// reason alone when there are none; the summary alone when reason says no
// more than that; otherwise reason in words, then the summary.
func ReasonWithUnparsed(reason string, unparsed []string) string {
	line := UnparsedSummary(unparsed)
	switch {
	case line == "":
		return reason
	case reason == "", reason == ReasonNotParsed, reason == "results_refused":
		return line
	}
	return strings.ReplaceAll(reason, "_", " ") + "; " + line
}

// WithoutPaths returns ps without the paths in drop.
func WithoutPaths(ps, drop []string) []string {
	if len(drop) == 0 {
		return ps
	}
	skip := map[string]bool{}
	for _, p := range drop {
		skip[p] = true
	}
	out := ps[:0:0]
	for _, p := range ps {
		if !skip[p] {
			out = append(out, p)
		}
	}
	return out
}
