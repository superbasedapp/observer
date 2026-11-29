package mcprelay

import (
	"context"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
	"github.com/marmutapp/superbased-observer/internal/mcpaccess/resultscan"
	"github.com/marmutapp/superbased-observer/internal/mcprelay/localpdp"
)

// resultscan.go is the relay's half of lane W2-MCPARGS scope 2: the result
// of a node-local tools/call whose matched grant carries a result_scan rule
// (localpdp.Decision.ResultScan) is scanned with the detector library
// (resultscan.Scan, bounded in size and time) before the client sees it:
// taint relays it unchanged, redact relays the rewritten copy, block answers
// a forbidden error naming the detectors, never the matched text. Matches
// and skipped scans taint the session in the relay's taint store, the one
// the local PDP checks (Options.Taints). A skipped scan is never read as
// clean: block withholds, taint / redact relay marked not enforced (W1R-27).
// The scan outcome reaches the completion record as a content-free marker
// (resultScanStatus); the record never holds a withheld result.
//
// A remote call's result is scanned by the org front, whose PDP decided it.

// Result-scan markers (the front's vocabulary, internal/mcpgw/mcpfront).
const (
	ResultScanNone        = "none"
	ResultScanEnforced    = "enforced"
	ResultScanRedacted    = "redacted"     // rendered "redacted:<n>"
	ResultScanNotEnforced = "not_enforced" // rendered "not_enforced:<reason>"
	ResultScanBlocked     = "blocked"
)

// ResultScanStatusPrefix starts the completion result_status of a call
// whose scan changed or qualified what the client received:
// "result_scan:blocked", "result_scan:redacted:<n>",
// "result_scan:not_enforced:<reason>".
const ResultScanStatusPrefix = "result_scan:"

// resultScanMarker renders one scan outcome in the marker vocabulary.
func resultScanMarker(out resultscan.Outcome) string {
	switch {
	case out.Blocked:
		return ResultScanBlocked
	case out.NotEnforced:
		return ResultScanNotEnforced + ":" + out.SkipReason
	case out.Redacted > 0:
		return ResultScanRedacted + ":" + strconv.Itoa(out.Redacted)
	}
	return ResultScanEnforced
}

// resultScanStatus is the completion result_status: a notable marker
// (blocked, redacted, not enforced) replaces "ok" / "error"; a quiet scan
// and every other status keep theirs.
func resultScanStatus(status, marker string) string {
	kind, _, _ := strings.Cut(marker, ":")
	switch kind {
	case ResultScanBlocked, ResultScanRedacted, ResultScanNotEnforced:
	default:
		return status
	}
	switch status {
	case "ok", "error":
		return ResultScanStatusPrefix + marker
	}
	return status
}

// scanResult applies v's result-scan rule to one response frame. It returns
// the frame to relay and the marker ("" when the call carries no rule).
func (r *Relay) scanResult(ctx context.Context, v Verdict, frame []byte) ([]byte, string) {
	rule := v.local.ResultScan
	if rule == nil {
		return frame, ""
	}
	out := resultscan.Scan(ctx, rule, frame, r.o.ResultScanLimits)
	if len(out.Taints) > 0 {
		r.o.Taints.Record(localpdp.TaintOrg, v.local.TaintKey, out.Taints, r.o.Now())
	}
	if out.SkipReason != "" {
		r.log().Warn("mcprelay: result scan skipped", "reason", out.SkipReason, "action", string(rule.Action),
			"released", !out.Blocked, "call_id", v.CallID)
	}
	if out.Blocked {
		var id []byte
		if v.Msg != nil {
			id = v.Msg.ID
		}
		return ErrorFrame(id, CodeForbidden, withheldMessage(rule, out)), ResultScanBlocked
	}
	return out.Body, resultScanMarker(out)
}

// scanStray scans a frame that completes no pending call (it did not parse,
// or its id matches none) under the strictest rule of the calls still
// pending, recording any taints on each of their sessions. release=false
// withholds the frame. With no pending scanned call it is relayed as is.
func (s *session) scanStray(ctx context.Context, frame []byte) (out []byte, release bool) {
	s.pmu.Lock()
	var scanned []Verdict
	for _, v := range s.pending {
		if v.local.ResultScan != nil {
			scanned = append(scanned, v)
		}
	}
	s.pmu.Unlock()
	if len(scanned) == 0 {
		return frame, true
	}
	strictest := scanned[0]
	for _, v := range scanned[1:] {
		if actionRank(v.local.ResultScan.Action) > actionRank(strictest.local.ResultScan.Action) {
			strictest = v
		}
	}
	res := resultscan.Scan(ctx, strictest.local.ResultScan, frame, s.r.o.ResultScanLimits)
	if len(res.Taints) > 0 {
		for _, v := range scanned {
			s.r.o.Taints.Record(localpdp.TaintOrg, v.local.TaintKey, res.Taints, s.r.o.Now())
		}
	}
	if res.Blocked {
		s.r.log().Warn("mcprelay: an unmatched upstream frame was withheld by a result scan", "reason", res.SkipReason, "call_id", strictest.CallID)
		return nil, false
	}
	return res.Body, true
}

// actionRank orders result actions by strictness.
func actionRank(a mcpaccess.ResultAction) int {
	switch a {
	case mcpaccess.ResultBlock:
		return 2
	case mcpaccess.ResultRedact:
		return 1
	}
	return 0
}

// withheldMessage is the block answer's text: the detectors that matched
// (or the rule's detectors when the scan was skipped), never matched text.
func withheldMessage(rule *mcpaccess.ResultScan, out resultscan.Outcome) string {
	names := out.Matched
	if len(names) == 0 {
		names = rule.Detectors
	}
	if len(names) == 0 {
		names = []string{mcpaccess.DetectorFamilyPII, mcpaccess.DetectorFamilySecrets}
	}
	msg := "result withheld by policy: " + strings.Join(names, ", ")
	if out.SkipReason != "" {
		msg += " (scan not completed: " + out.SkipReason + ")"
	}
	return msg
}
