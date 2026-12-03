package admission

import (
	"strconv"
	"strings"
)

// agentversion.go is the admission family's version gate (review R2-2,
// lane W1-DETECT-VOCAB). Every released node decodes an admission body
// strictly (DecodeBody: DisallowUnknownFields), so the first body that names
// a wave-1 field is rejected WHOLE by every node released before wave 1, and
// a new criterion type that an old node does decode (pii, secrets) is
// silently a no-op there. The org server therefore never serves a body to a
// node below the version that understands it: RequiredAgentVersion says
// which version that is, and the serve point
// (internal/orgserver/policyresource) withholds a body from a member whose
// recorded agent version is lower, so the node keeps its last verified
// document (today's refusal path, minus the refusal).
//
// The table has one row per wave-1 field, criterion type and value. A body
// that uses none of them needs no version (""), so every existing policy is
// served to every node exactly as today.

// Wave1AgentVersion is the first agent release that decodes the wave-1
// admission vocabulary: the release that ships wave 1. The W1 merge step
// sets it to that release; 1.44.0 is the last release without it.
const Wave1AgentVersion = "1.45.0"

// agentVersionRow is one row of the version table: a named use of the body
// and the first agent version that decodes it.
type agentVersionRow struct {
	name    string
	version string
	uses    func(BodyV1) bool
}

// anyCriterion reports whether some criterion of b satisfies f.
func anyCriterion(b BodyV1, f func(CriterionBodyV1) bool) bool {
	for _, c := range b.Criteria {
		if f(c) {
			return true
		}
	}
	return false
}

// agentVersionRows is the version table, one row per wave-1 field, type and
// value (TestRequiredAgentVersionHasARowPerWaveOneUse pins the coverage).
var agentVersionRows = []agentVersionRow{
	{"fail_mode", Wave1AgentVersion, func(b BodyV1) bool {
		return anyCriterion(b, func(c CriterionBodyV1) bool { return c.FailMode != "" })
	}},
	{"timeout_ms", Wave1AgentVersion, func(b BodyV1) bool {
		return anyCriterion(b, func(c CriterionBodyV1) bool { return c.TimeoutMillis != 0 })
	}},
	{"normalize", Wave1AgentVersion, func(b BodyV1) bool { return b.Normalize }},
	{"scan_tool_results", Wave1AgentVersion, func(b BodyV1) bool { return b.ScanToolResults }},
	{"applies_to", Wave1AgentVersion, func(b BodyV1) bool { return b.AppliesTo != nil }},
	{"heuristics", Wave1AgentVersion, func(b BodyV1) bool { return b.Heuristics != "" }},
	{"type:pii", Wave1AgentVersion, func(b BodyV1) bool {
		return anyCriterion(b, func(c CriterionBodyV1) bool { return strings.TrimSpace(c.Type) == string(TypePII) })
	}},
	{"type:secrets", Wave1AgentVersion, func(b BodyV1) bool {
		return anyCriterion(b, func(c CriterionBodyV1) bool { return strings.TrimSpace(c.Type) == string(TypeSecrets) })
	}},
	{"categories", Wave1AgentVersion, func(b BodyV1) bool {
		return anyCriterion(b, func(c CriterionBodyV1) bool { return len(c.Categories) > 0 })
	}},
	{"action", Wave1AgentVersion, func(b BodyV1) bool {
		return anyCriterion(b, func(c CriterionBodyV1) bool { return c.Action != "" })
	}},
	// W2-EXTDET own rows (external.go).
	{"type:external", ExternalAgentVersion, usesExternal},
	{"category:mrn", ExtDetAgentVersion, usesMRNCategory},
	{"category:date_of_service", ExtDetAgentVersion, usesDateOfServiceCategory},
}

// Wave2AgentVersion is the first agent release that decodes the wave-2
// admission vocabulary (input: order, chain; output: the guard fields and
// dangerous_actions; lane W2-GUARD-WIRE): the first release after the one in
// npm/observer/package.json (1.44.0) when this lane was built. Wave 1 has
// not shipped either, so it is the same release as Wave1AgentVersion today;
// the W2 merge step sets it to the release that ships wave 2.
// admission.output's gate was family-level only (the org server's
// RequiredAgentVersionFor answers Wave1AgentVersion for every output body);
// its wave-2 fields have rows in outputAgentVersionRows
// (RequiredOutputAgentVersion), which that serve point reads once the merge
// step applies the W2-GUARD-WIRE patch.
const Wave2AgentVersion = "1.45.0"

// wave2AgentVersionRows is the version table's wave-2 part, one row per
// wave-2 admission.input field (TestWave2FieldsHaveAgentVersionRows pins the
// coverage). Kept apart from agentVersionRows so the wave-1 table and its
// coverage test stay as released.
var wave2AgentVersionRows = []agentVersionRow{
	{"order", Wave2AgentVersion, func(b BodyV1) bool { return len(b.Order) > 0 }},
	{"chain", Wave2AgentVersion, func(b BodyV1) bool { return b.Chain }},
}

// allAgentVersionRows is every version-table row, wave 1 first, then wave
// 2, then the apps-seam D1 rows (allowrate.go).
func allAgentVersionRows() []agentVersionRow {
	out := make([]agentVersionRow, 0, len(agentVersionRows)+len(wave2AgentVersionRows)+len(allowlistRateAgentVersionRows))
	out = append(out, agentVersionRows...)
	out = append(out, wave2AgentVersionRows...)
	return append(out, allowlistRateAgentVersionRows...)
}

// RequiredAgentVersion returns the lowest agent version that decodes and
// evaluates every part of b, or "" when b uses nothing newer than the
// released vocabulary (served to every node, as today).
func RequiredAgentVersion(b BodyV1) string {
	out := ""
	for _, r := range allAgentVersionRows() {
		if r.uses(b) && versionLess(out, r.version) {
			out = r.version
		}
	}
	return out
}

// RequiredAgentVersionUses names the table rows b uses, in table order (for
// a lint or a log line).
func RequiredAgentVersionUses(b BodyV1) []string {
	var out []string
	for _, r := range allAgentVersionRows() {
		if r.uses(b) {
			out = append(out, r.name)
		}
	}
	return out
}

// versionLess reports whether a sorts before b as a dotted numeric version
// ("" sorts before everything; an unparsable part compares as 0).
func versionLess(a, b string) bool {
	if a == "" {
		return b != ""
	}
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// versionParts splits "v1.45.0-rc.1" into [1 45 0], dropping a leading v
// and any pre-release or build suffix.
func versionParts(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

// outputAgentVersionRow is one row of the admission.output version table.
type outputAgentVersionRow struct {
	name    string
	version string
	uses    func(OutputBodyV1) bool
}

// anyOutputCriterion reports whether some criterion of b satisfies f.
func anyOutputCriterion(b OutputBodyV1, f func(OutputCriterionBodyV1) bool) bool {
	for _, c := range b.Criteria {
		if f(c) {
			return true
		}
	}
	return false
}

// outputAgentVersionRows are the admission.output fields and types newer
// than the family itself (lane W2-GUARD-WIRE). The family as a whole is new
// in wave 1, so every body needs Wave1AgentVersion at least
// (RequiredOutputAgentVersion); these rows raise that for a body using a
// wave-2 field, so a node that strictly decodes the wave-1 shape keeps its
// previous document instead of refusing the new one whole.
var outputAgentVersionRows = []outputAgentVersionRow{
	{"hold", Wave2AgentVersion, func(b OutputBodyV1) bool { return b.Hold != "" }},
	{"hold_chars", Wave2AgentVersion, func(b OutputBodyV1) bool { return b.HoldChars != 0 }},
	{"check_timeout_ms", Wave2AgentVersion, func(b OutputBodyV1) bool { return b.CheckTimeoutMillis != 0 }},
	{"order", Wave2AgentVersion, func(b OutputBodyV1) bool { return len(b.Order) > 0 }},
	{"chain", Wave2AgentVersion, func(b OutputBodyV1) bool { return b.Chain }},
	{"schema", Wave2AgentVersion, func(b OutputBodyV1) bool { return b.Schema != nil }},
	{"type:dangerous_actions", Wave2AgentVersion, func(b OutputBodyV1) bool {
		return anyOutputCriterion(b, func(c OutputCriterionBodyV1) bool {
			return strings.TrimSpace(c.Type) == string(TypeDangerousActions)
		})
	}},
}

// RequiredOutputAgentVersion returns the lowest agent version that decodes
// and evaluates every part of an admission.output body: Wave1AgentVersion
// (the family is new in wave 1), raised by any wave-2 field it uses.
func RequiredOutputAgentVersion(b OutputBodyV1) string {
	out := Wave1AgentVersion
	for _, r := range outputAgentVersionRows {
		if r.uses(b) && versionLess(out, r.version) {
			out = r.version
		}
	}
	return out
}

// RequiredOutputAgentVersionUses names the output table rows b uses, in
// table order.
func RequiredOutputAgentVersionUses(b OutputBodyV1) []string {
	var out []string
	for _, r := range outputAgentVersionRows {
		if r.uses(b) {
			out = append(out, r.name)
		}
	}
	return out
}
