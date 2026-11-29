package scrub

import (
	"regexp"
	"sort"
)

// export_admission.go is the smallest exported surface the admission
// detector library (internal/obs/admission's pii and secrets criterion
// types, lane W1-DETECT-VOCAB) needs from this package's typed detection
// table: WHERE each PII value or typed secret sits in a piece of text, by an
// admission category name, so the caller can deny on it or build a masked
// replacement for exactly that span.
//
// It adds no detector and changes none: every match comes from the same
// table rows, validators (Luhn + IIN, ISO 13616 mod 97, SSN structure,
// Verhoeff, NINO prefixes, PAN entity codes) and false-positive controls
// (published test values, context words, the per-detector 64-finding cap,
// the 1 MiB PII bound) that DetectPromptFindings uses. pii.go and detect.go
// are untouched. MaskSecrets still excludes PII by design; this file is the
// one place a caller asks for PII spans by category.
//
// Two differences from the prompt-submit defaults, both deliberate:
//
//   - Code-context suppression is OFF. The prompt-submit path suppresses a
//     PII value inside a fenced block or a comment line because a developer
//     pasting a fixture is not leaking a customer's card. An end-user
//     message to an AI app has no such convention: a card number inside
//     backticks is still a card number.
//   - Spans are offsets into the text the caller passed, not into the
//     shielded form detection runs on (encrypted_content values are
//     shielded first, as everywhere else in this package). A match that
//     falls inside a shielded value is dropped: it was never in the
//     caller's own text.

// PII categories: the admission vocabulary for the pii criterion type.
// Each names one or more rows of the typed detection table (piiCategories).
const (
	PIICategoryCard    = "card"
	PIICategoryIBAN    = "iban"
	PIICategorySSN     = "ssn"
	PIICategoryAadhaar = "aadhaar"
	PIICategoryPhone   = "phone"
	PIICategoryEmail   = "email"
	PIICategoryNINO    = "nino"
	PIICategoryPAN     = "pan"

	// PHI categories (protected health information) with a structural
	// check, matched by phiRules rather than the shared detection table.
	PIICategoryNPI = "npi"
	PIICategoryDEA = "dea"

	// PHI categories without a checksum (M40, lane W2-EXTDET): a
	// validated shape plus a REQUIRED context word (phi_mrn.go,
	// phi_dos.go).
	PIICategoryMRN           = "mrn"
	PIICategoryDateOfService = "date_of_service"
)

// piiCategories is the category -> detector table, in a stable order. A
// category maps to every table row that detects it (phone is both the NANP
// and the E.164 shape).
var piiCategories = []struct {
	category  string
	detectors []string
}{
	{PIICategoryCard, []string{"credit_card"}},
	{PIICategoryIBAN, []string{"iban"}},
	{PIICategorySSN, []string{"us_ssn"}},
	{PIICategoryAadhaar, []string{"in_aadhaar"}},
	{PIICategoryPhone, []string{"phone_nanp", "phone_e164"}},
	{PIICategoryEmail, []string{"email"}},
	{PIICategoryNINO, []string{"uk_nino"}},
	{PIICategoryPAN, []string{"in_pan"}},
}

// phiRule is one PHI detector: a shape, a validator and the context words
// one of which must appear within phiContextRadius bytes. No row is a bare
// shape (the contract the shared table's PII rows keep): the NPI and DEA
// rows are checksum-backed, and the MRN and date-of-service rows (M40),
// which have no checksum, are a validated shape (MRN: no placeholder digit
// run; date: a real calendar date, years 1900-2100) plus a REQUIRED
// clinical context word. contextWords match as substrings (hasContextWord);
// contextTokens match only as whole words (hasContextToken), for short
// abbreviations like "dos" and "mrn" that sit inside other words. Every
// candidate is validated, test values suppressed and context checked
// BEFORE the per-rule accepted cap counts it (review W1R-4). PHI the rules
// cannot cover (names, diagnoses) needs a model-tier detector (W2-EXTDET's
// external adapters).
type phiRule struct {
	category      string
	re            *regexp.Regexp
	validate      func(string) bool
	contextWords  []string
	contextTokens []string
	// onlyWhenNamed: the rule runs only when the caller names its category;
	// an empty category list ("every category") leaves it out. Lead ruling
	// L-226 (tracker W2M-32): the M40 rules (mrn, date_of_service) were
	// added after empty-means-every was set, and an existing policy must
	// not silently widen across a mixed fleet, so empty keeps the set it
	// had before them.
	onlyWhenNamed bool
}

// phiContextRadius is the context-word window, the shared table's radius.
const phiContextRadius = 60

// phiRules is the PHI rule table, walked in order.
var phiRules = []phiRule{
	{
		// US National Provider Identifier: 10 digits starting 1 or 2, whose
		// last digit is the Luhn check digit over "80840" + the first nine.
		category:     PIICategoryNPI,
		re:           regexp.MustCompile(`\b[12]\d{9}\b`),
		validate:     npiValid,
		contextWords: []string{"npi", "national provider"},
	},
	{
		// US DEA registration number: a registrant-type letter, a second
		// letter (or 9), and seven digits whose last is a checksum.
		category:     PIICategoryDEA,
		re:           regexp.MustCompile(`\b[ABCDEFGHJKLMPRSTUX][A-Z9]\d{7}\b`),
		validate:     deaValid,
		contextWords: []string{"dea"},
	},
	{
		// Medical record number (M40): an optional 1-3 letter prefix and
		// hyphen, then 6-10 digits; no placeholder run; a record-number
		// context word required (phi_mrn.go).
		category:      PIICategoryMRN,
		re:            mrnRE,
		validate:      mrnValid,
		contextWords:  mrnContextWords,
		contextTokens: mrnContextTokens,
		onlyWhenNamed: true,
	},
	{
		// Date of service (M40): MM/DD/YYYY, M/D/YY, YYYY-MM-DD or a
		// month-name date that is a real calendar date, with an encounter
		// context word required (phi_dos.go).
		category:      PIICategoryDateOfService,
		re:            dosRE,
		validate:      dosValid,
		contextWords:  dosContextWords,
		contextTokens: dosContextTokens,
		onlyWhenNamed: true,
	},
}

// npiValid checks an NPI's check digit (CMS: Luhn over the card-issuer
// prefix 80840 followed by the ten digits).
func npiValid(v string) bool {
	return len(v) == 10 && luhnValid("80840"+v)
}

// deaValid checks a DEA number's checksum: (d1+d3+d5) + 2*(d2+d4+d6) ends in
// d7.
func deaValid(v string) bool {
	if len(v) != 9 {
		return false
	}
	d := make([]int, 7)
	for i := 0; i < 7; i++ {
		c := v[2+i]
		if c < '0' || c > '9' {
			return false
		}
		d[i] = int(c - '0')
	}
	sum := d[0] + d[2] + d[4] + 2*(d[1]+d[3]+d[5])
	return sum%10 == d[6]
}

// PIIMatch is one located PII value: its admission category and its byte
// span [Start, End) in the text passed to FindPII. It carries no value; the
// caller slices its own text when it needs one, and never persists it.
type PIIMatch struct {
	Category   string
	Start, End int
}

// SecretMatch is one located typed secret: its detector type (a
// DetectorNames entry, e.g. "github_pat") and its byte span [Start, End) in
// the text passed to FindSecrets. The span is the detector's value group,
// so "Bearer <token>" spans the token only.
type SecretMatch struct {
	Type       string
	Start, End int
}

// PIICategories returns every admission PII category, in table order.
func PIICategories() []string {
	out := make([]string, 0, len(piiCategories)+len(phiRules))
	for _, c := range piiCategories {
		out = append(out, c.category)
	}
	for _, r := range phiRules {
		out = append(out, r.category)
	}
	return out
}

// IsPIICategory reports whether category is one of PIICategories.
func IsPIICategory(category string) bool {
	for _, c := range PIICategories() {
		if c == category {
			return true
		}
	}
	return false
}

// SecretTypes returns the typed secret detectors a secrets criterion may
// name: every class-secret row of the detection table, in table order. The
// context-gated "entropy" heuristic is not one of them: it is the only
// detector that is not pattern-certain, and an admission criterion that
// denies or rewrites a user's text acts only on certain findings.
func SecretTypes() []string {
	var out []string
	for _, d := range typedDetectors {
		if d.class == classSecret {
			out = append(out, d.name)
		}
	}
	return out
}

// IsSecretType reports whether name is one of SecretTypes.
func IsSecretType(name string) bool {
	for _, d := range typedDetectors {
		if d.class == classSecret && d.name == name {
			return true
		}
	}
	return false
}

// admissionNumericRunBudget is the numeric-run pre-pass budget of an
// admission pii scan: eight times the hot path's maxNumericRuns, so long
// ordinary input (order numbers, timestamps, phone lists) cannot crowd a
// real card, SSN, Aadhaar or phone number out of the scan (review W1R-4).
// A text with more numeric runs than this is reported incomplete.
const admissionNumericRunBudget = 8 * maxNumericRuns

// maxPHICandidates is the raw-candidate budget of one PHI rule: how many
// shape matches it validates before it stops and reports the scan
// incomplete. Every candidate is validated (checksum, test value, context
// word) before the maxPIIFindings cap counts it, so decoys never use up the
// cap (review W1R-4).
const maxPHICandidates = 1 << 15

// FindPII locates the PII values of the named categories in text, in span
// order with overlaps resolved the way the detection table resolves them
// (the earlier span wins). The PHI categories (npi, dea, mrn,
// date_of_service) come from phiRules, the rest from the shared detection
// table. Empty or nil categories means every category except the rules
// marked onlyWhenNamed (mrn and date_of_service match only when named; lead
// ruling L-226); an unknown category name is ignored (the policy lint
// refuses one before it reaches here). Text over MaxRawInputBytes yields no PII
// match at all, exactly as the detection table bounds its PII half; a caller
// that must not treat "too big to scan" as "clean" uses FindPIIScan.
func FindPII(text string, categories []string) []PIIMatch {
	matches, _ := FindPIIScan(text, categories)
	return matches
}

// FindPIIScan is FindPII that also reports whether the scan examined every
// candidate: complete is false when the text is over MaxRawInputBytes, or
// when a candidate budget (admissionNumericRunBudget, maxPHICandidates) ran
// out before the text did. Candidates are validated as they are scanned and
// only accepted ones count toward the per-detector cap, so any number of
// decoys before a real id is examined in full or reported incomplete,
// never silently dropped (review W1R-4). A caller enforcing a criterion
// must treat incomplete as "may hold a match", never as clean.
func FindPIIScan(text string, categories []string) ([]PIIMatch, bool) {
	active := map[string]bool{}
	categoryOf := map[string]string{}
	for _, c := range piiCategories {
		if len(categories) > 0 && !containsString(categories, c.category) {
			continue
		}
		for _, d := range c.detectors {
			active[d] = true
			categoryOf[d] = c.category
		}
	}
	var out []PIIMatch
	complete := true
	if len(active) > 0 {
		matches, ok := findUnshieldedScan(text, detectOptions{maxFindings: maxPIIFindings, active: active, numericRunBudget: admissionNumericRunBudget})
		complete = ok
		for _, m := range matches {
			out = append(out, PIIMatch{Category: categoryOf[m.finding.Type], Start: m.start, End: m.end})
		}
	}
	phi, ok := findPHI(text, categories)
	complete = complete && ok
	if len(phi) == 0 {
		return out, complete
	}
	return mergeMatches(out, phi), complete
}

// findPHI runs the PHI rule table over text with the same bounds the shared
// table's PII half has: nothing over MaxRawInputBytes, published test values
// suppressed, a context word required, and spans mapped off the shielded
// form. Each rule validates every shape match as it goes and stops at
// maxPIIFindings ACCEPTED ones; before, it took the first 64 raw matches and
// validated only those, so 64 decoys hid a real NPI or DEA number (review
// W1R-4). complete is false when the text is over MaxRawInputBytes, or when
// a rule met more than maxPHICandidates shape matches before its accepted
// cap.
func findPHI(text string, categories []string) ([]PIIMatch, bool) {
	var rules []*phiRule
	for i := range phiRules {
		if phiRuleActive(&phiRules[i], categories) {
			rules = append(rules, &phiRules[i])
		}
	}
	if len(rules) == 0 {
		return nil, true
	}
	shielded, restorations := shieldFernetEncryptedContent(text)
	if len(shielded) > MaxRawInputBytes {
		return nil, false
	}
	var regions []shieldRegion
	if len(restorations) > 0 {
		regions = shieldRegions(text)
	}
	lower := asciiLower(shielded)
	var out []PIIMatch
	complete := true
	for _, r := range rules {
		candidates := r.re.FindAllStringIndex(shielded, maxPHICandidates+1)
		truncated := len(candidates) > maxPHICandidates
		if truncated {
			candidates = candidates[:maxPHICandidates]
		}
		accepted := 0
		for _, idx := range candidates {
			if accepted == maxPIIFindings {
				// The accepted cap: the rule has its findings, and what
				// follows cannot change a decision.
				truncated = false
				break
			}
			v := shielded[idx[0]:idx[1]]
			if !r.validate(v) || isTestValue(v) || !r.hasContext(lower, idx[0], idx[1]) {
				continue
			}
			start, end, ok := unshieldSpan(regions, idx[0], idx[1])
			if !ok {
				continue
			}
			out = append(out, PIIMatch{Category: r.category, Start: start, End: end})
			accepted++
		}
		if truncated {
			complete = false
		}
	}
	return out, complete
}

// phiRuleActive reports whether r runs for categories: when it is named, or
// when categories is empty and r is not onlyWhenNamed.
func phiRuleActive(r *phiRule, categories []string) bool {
	if len(categories) == 0 {
		return !r.onlyWhenNamed
	}
	return containsString(categories, r.category)
}

// mergeMatches merges two span-ordered match lists into one, in span order,
// dropping a match that overlaps an earlier one (the shared table's rule:
// the earlier span wins; on a tie, the table match).
func mergeMatches(a, b []PIIMatch) []PIIMatch {
	all := append(append([]PIIMatch(nil), a...), b...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].Start < all[j].Start })
	out := all[:0]
	lastEnd := -1
	for _, m := range all {
		if m.Start < lastEnd {
			continue
		}
		out = append(out, m)
		lastEnd = m.End
	}
	return out
}

// FindSecrets locates the typed secrets of the named detector types in
// text, in span order. Empty or nil types means every SecretTypes entry; an
// unknown or non-secret name is ignored. Secrets are never size-bounded and
// never suppressed in code, as everywhere in this package.
func FindSecrets(text string, types []string) []SecretMatch {
	active := map[string]bool{}
	for _, d := range typedDetectors {
		if d.class != classSecret {
			continue
		}
		if len(types) > 0 && !containsString(types, d.name) {
			continue
		}
		active[d.name] = true
	}
	if len(active) == 0 {
		return nil
	}
	var out []SecretMatch
	for _, m := range findUnshielded(text, detectOptions{maxFindings: maxPIIFindings, active: active}) {
		out = append(out, SecretMatch{Type: m.finding.Type, Start: m.start, End: m.end})
	}
	return out
}

// findUnshielded shields text, runs the detection table with opts, and maps
// every match's span back onto the caller's own text, dropping a match that
// overlaps a shielded value.
func findUnshielded(text string, opts detectOptions) []typedMatch {
	matches, _ := findUnshieldedScan(text, opts)
	return matches
}

// findUnshieldedScan is findUnshielded that also reports whether the
// table's PII half examined every candidate (scanTypedShielded).
func findUnshieldedScan(text string, opts detectOptions) ([]typedMatch, bool) {
	shielded, restorations := shieldFernetEncryptedContent(text)
	matches, complete := scanTypedShielded(shielded, opts)
	if len(restorations) == 0 {
		return matches, complete
	}
	regions := shieldRegions(text)
	out := matches[:0]
	for _, m := range matches {
		start, end, ok := unshieldSpan(regions, m.start, m.end)
		if !ok {
			continue
		}
		m.start, m.end = start, end
		m.finding.Start, m.finding.End = start, end
		out = append(out, m)
	}
	return out, complete
}

// shieldRegion is one shielded value: its span in the original text and the
// length of the placeholder that replaced it in the shielded text.
type shieldRegion struct {
	origStart, origEnd int
	placeholderLen     int
}

// shieldRegions recomputes, from the same pattern shieldFernetEncryptedContent
// uses, where each shielded value sat in the original text.
func shieldRegions(text string) []shieldRegion {
	var out []shieldRegion
	for i, m := range fernetEncryptedContentRE.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, shieldRegion{
			origStart:      m[2],
			origEnd:        m[3],
			placeholderLen: len("OBSERVERSHIELD" + paddedIdx(i) + "ENDSHIELD"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].origStart < out[j].origStart })
	return out
}

// unshieldSpan maps a span on the shielded text back onto the original. It
// reports false for a span that touches a placeholder.
func unshieldSpan(regions []shieldRegion, start, end int) (int, int, bool) {
	delta := 0 // original offset minus shielded offset, for text before the next region
	for _, r := range regions {
		phStart := r.origStart - delta
		phEnd := phStart + r.placeholderLen
		if end <= phStart {
			break
		}
		if start < phEnd {
			return 0, 0, false
		}
		delta += (r.origEnd - r.origStart) - r.placeholderLen
	}
	return start + delta, end + delta, true
}

// containsString reports whether xs holds s.
func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
