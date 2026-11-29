package resultscan

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/mcpaccess"
	"github.com/marmutapp/superbased-observer/internal/scrub"
)

// Limits bound one scan.
type Limits struct {
	// MaxBytes is the largest result scanned; a larger one is skipped.
	MaxBytes int
	// Timeout bounds the scan's wall time; past it the scan is skipped.
	Timeout time.Duration
}

// DefaultLimits are the bounds a front or relay uses unless configured:
// the scrub library's own PII bound and 50 ms.
var DefaultLimits = Limits{MaxBytes: scrub.MaxRawInputBytes, Timeout: 50 * time.Millisecond}

// Skip reasons (Outcome.SkipReason).
const (
	SkipOversize   = "oversize"
	SkipTimeout    = "timeout"
	SkipIncomplete = "incomplete"
	SkipRedaction  = "redaction_unsafe"
)

// RedactionMarkerPrefix starts each redacted span's replacement:
// "[REDACTED:<detector>]". It holds no quote or backslash, so it is safe
// inside a JSON string.
const RedactionMarkerPrefix = "[REDACTED:"

// Outcome is one scan's result. Body is the result to release (the input,
// or its redacted copy), nil when Blocked. Matched are the taint names the
// session takes: each matched detector and its family, sorted. NotEnforced
// marks a released result the rule could not be applied to in full.
type Outcome struct {
	Body        []byte
	Matched     []string
	Taints      []string
	Action      mcpaccess.ResultAction
	Blocked     bool
	Redacted    int
	NotEnforced bool
	SkipReason  string
}

// skipRule is one row of skipTable: what a skipped scan does for an action.
// A skip is never read as clean: the session is tainted conservatively with
// the rule's detectors, and a release is marked NotEnforced.
type skipRule struct {
	action  mcpaccess.ResultAction
	block   bool
	release bool
}

var skipTable = []skipRule{
	{action: mcpaccess.ResultTaint, release: true},
	{action: mcpaccess.ResultRedact, release: true},
	{action: mcpaccess.ResultBlock, block: true},
}

type scanResult struct {
	pii        []scrub.PIIMatch
	secrets    []scrub.SecretMatch
	incomplete bool
}

// detectorSets splits the rule's detectors into the PII categories and
// secret types to scan (nil = the whole family; skip = the family is off).
func detectorSets(names []string) (pii []string, piiOn bool, secrets []string, secretsOn bool) {
	if len(names) == 0 {
		return nil, true, nil, true
	}
	allPII, allSec := false, false
	for _, n := range names {
		fam, member, dotted := strings.Cut(n, ".")
		switch fam {
		case mcpaccess.DetectorFamilyPII:
			piiOn = true
			if !dotted {
				allPII = true
			} else if scrub.IsPIICategory(member) {
				pii = append(pii, member)
			}
		case mcpaccess.DetectorFamilySecrets:
			secretsOn = true
			if !dotted {
				allSec = true
			} else if scrub.IsSecretType(member) {
				secrets = append(secrets, member)
			}
		}
	}
	if allPII {
		pii = nil
	}
	if allSec {
		secrets = nil
	}
	if piiOn && !allPII && len(pii) == 0 {
		piiOn = false
	}
	if secretsOn && !allSec && len(secrets) == 0 {
		secretsOn = false
	}
	return pii, piiOn, secrets, secretsOn
}

// Scan applies rule to body. A nil rule releases body unchanged. ctx
// cancellation counts as a timeout.
func Scan(ctx context.Context, rule *mcpaccess.ResultScan, body []byte, lim Limits) Outcome {
	if rule == nil {
		return Outcome{Body: body}
	}
	if lim.MaxBytes <= 0 {
		lim.MaxBytes = DefaultLimits.MaxBytes
	}
	if lim.Timeout <= 0 {
		lim.Timeout = DefaultLimits.Timeout
	}
	out := Outcome{Action: rule.Action}
	if len(body) > lim.MaxBytes {
		return skipped(rule, body, SkipOversize)
	}
	piiCats, piiOn, secTypes, secOn := detectorSets(rule.Detectors)
	text := string(body)
	done := make(chan scanResult, 1)
	go func() {
		var r scanResult
		if piiOn {
			var complete bool
			r.pii, complete = scrub.FindPIIScan(text, piiCats)
			r.incomplete = !complete
		}
		if secOn {
			r.secrets = scrub.FindSecrets(text, secTypes)
		}
		done <- r
	}()
	tctx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()
	var r scanResult
	select {
	case r = <-done:
	case <-tctx.Done():
		return skipped(rule, body, SkipTimeout)
	}
	if r.incomplete {
		return skipped(rule, body, SkipIncomplete)
	}
	spans := make([]span, 0, len(r.pii)+len(r.secrets))
	for _, m := range r.pii {
		spans = append(spans, span{start: m.Start, end: m.End, name: mcpaccess.DetectorFamilyPII + "." + m.Category})
	}
	for _, m := range r.secrets {
		spans = append(spans, span{start: m.Start, end: m.End, name: mcpaccess.DetectorFamilySecrets + "." + m.Type})
	}
	if len(spans) == 0 {
		out.Body = body
		return out
	}
	out.Matched = taintsOf(spans)
	out.Taints = out.Matched
	switch rule.Action {
	case mcpaccess.ResultBlock:
		out.Blocked = true
	case mcpaccess.ResultRedact:
		red, n := redact(body, spans)
		if !json.Valid(red) && json.Valid(body) {
			// A rewrite that would break the JSON-RPC body is never
			// released: the result is withheld instead (fail closed).
			out.Blocked, out.SkipReason = true, SkipRedaction
			return out
		}
		out.Body, out.Redacted = red, n
	default:
		out.Body = body
	}
	return out
}

func skipped(rule *mcpaccess.ResultScan, body []byte, reason string) Outcome {
	out := Outcome{Action: rule.Action, SkipReason: reason, Taints: conservativeTaints(rule.Detectors)}
	for _, r := range skipTable {
		if r.action != rule.Action {
			continue
		}
		if r.block {
			out.Blocked = true
			return out
		}
		out.Body, out.NotEnforced = body, true
		return out
	}
	// An action outside the table (lint refuses one) withholds.
	out.Blocked = true
	return out
}

// conservativeTaints is what an unscanned result taints the session with:
// the rule's detectors and their families, or both families when the rule
// names none - "may hold a match", never clean.
func conservativeTaints(detectors []string) []string {
	if len(detectors) == 0 {
		return []string{mcpaccess.DetectorFamilyPII, mcpaccess.DetectorFamilySecrets}
	}
	set := map[string]bool{}
	for _, d := range detectors {
		if mcpaccess.IsTaintName(d) {
			set[d] = true
			set[mcpaccess.TaintFamily(d)] = true
		}
	}
	return sortedKeys(set)
}

type span struct {
	start, end int
	name       string
}

func taintsOf(spans []span) []string {
	set := map[string]bool{}
	for _, s := range spans {
		set[s.name] = true
		set[mcpaccess.TaintFamily(s.name)] = true
	}
	return sortedKeys(set)
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// redact rewrites each span (earliest first; an overlapping later span is
// dropped) to "[REDACTED:<detector>]".
func redact(body []byte, spans []span) ([]byte, int) {
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var b strings.Builder
	b.Grow(len(body))
	last, n := 0, 0
	for _, s := range spans {
		if s.start < last || s.start < 0 || s.end > len(body) || s.end <= s.start {
			continue
		}
		b.Write(body[last:s.start])
		b.WriteString(RedactionMarkerPrefix + s.name + "]")
		last = s.end
		n++
	}
	b.Write(body[last:])
	return []byte(b.String()), n
}
