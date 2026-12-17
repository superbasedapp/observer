package scrub

// redact_pii.go is the storage-side PII redactor: it rewrites every PII value
// FindPIIScan locates to "[REDACTED:<category>]", the marker the admission
// redact action writes for the same categories (internal/obs/admission
// replacementFor), so a value redacted on the AI Apps plane reads the same
// wherever it was removed. It adds no detector: the spans come from the shared
// typed detection table and the PHI rules, with their validators and
// false-positive controls (export_admission.go). Its first caller is the
// org gateway's log-body pipeline at the capture levels that keep a body
// (internal/orgserver/gateway/classify, plan
// docs/plans/sdk-on-demand-logs-and-apm-plan-2026-12-14.md S2).

// maxRedactPIIRounds bounds how many detect-and-rewrite passes RedactPII makes.
// One pass finds at most maxPIIFindings accepted values per detector, so a text
// with more values of one kind needs another pass over the rewritten text; the
// bound keeps a pathological input finite, and running out of rounds fails
// closed (ok false), never returns a partly redacted text as clean.
const maxRedactPIIRounds = 8

// RedactPIIMarker is the marker a redacted PII value of category becomes.
func RedactPIIMarker(category string) string {
	return "[REDACTED:" + category + "]"
}

// RedactPII rewrites every PII value of the named categories in text to
// RedactPIIMarker(category) and returns the result. categories follows
// FindPII: empty or nil means every category except the ones that match only
// when named (mrn, date_of_service).
//
// ok is false when the text could not be examined in full: it is over
// MaxRawInputBytes, a candidate budget ran out (FindPIIScan's complete), or a
// detector was still at its per-scan cap after maxRedactPIIRounds passes. The
// returned text is then empty, and a caller that stores text must not fall back
// to the unredacted input: "too big to scan" is never "clean".
//
// FindPIIScan resolves overlaps itself (the earlier span wins); should two
// spans still overlap, they are joined into one redaction, so no byte of
// either value survives.
func RedactPII(text string, categories []string) (string, bool) {
	for range maxRedactPIIRounds {
		matches, complete := FindPIIScan(text, categories)
		if !complete {
			return "", false
		}
		if len(matches) == 0 {
			return text, true
		}
		text = applyPIIRedactions(text, matches)
		if !piiScanAtCap(matches) {
			// Every detector found fewer values than its cap, so the pass
			// saw them all.
			return text, true
		}
	}
	return "", false
}

// applyPIIRedactions rewrites matches (span-ordered, as FindPIIScan returns
// them) in text. A span that overlaps the previous one extends it; the joined
// span keeps the first match's category.
func applyPIIRedactions(text string, matches []PIIMatch) string {
	type span struct {
		start, end int
		category   string
	}
	var joined []span
	for _, m := range matches {
		if m.Start < 0 || m.End > len(text) || m.Start >= m.End {
			continue
		}
		if n := len(joined); n > 0 && m.Start < joined[n-1].end {
			if m.End > joined[n-1].end {
				joined[n-1].end = m.End
			}
			continue
		}
		joined = append(joined, span{m.Start, m.End, m.Category})
	}
	out := make([]byte, 0, len(text))
	last := 0
	for _, s := range joined {
		out = append(out, text[last:s.start]...)
		out = append(out, RedactPIIMarker(s.category)...)
		last = s.end
	}
	out = append(out, text[last:]...)
	return string(out)
}

// piiScanAtCap reports whether one pass may have stopped at a detector's
// per-scan cap (maxPIIFindings accepted values). It counts per category, which
// is conservative: a category served by two detectors (phone) reaching the cap
// between them asks for one more pass than strictly needed.
func piiScanAtCap(matches []PIIMatch) bool {
	if len(matches) < maxPIIFindings {
		return false
	}
	perCategory := map[string]int{}
	for _, m := range matches {
		perCategory[m.Category]++
		if perCategory[m.Category] >= maxPIIFindings {
			return true
		}
	}
	return false
}
