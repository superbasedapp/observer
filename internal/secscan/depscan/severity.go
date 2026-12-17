package depscan

import "strings"

// SeverityScore is one entry of an OSV record's severity list: its type
// ("CVSS_V3", "CVSS_V4", "Ubuntu") and its score (a vector, or Ubuntu's
// priority word).
type SeverityScore struct {
	Type  string
	Score string
}

// severityRule is one row of the one severity rule: scored marks a row
// whose answer is a rating of a CVSS score rather than a label the
// advisory's publisher wrote.
type severityRule struct {
	scored bool
	answer func(label string, scores []SeverityScore) string
}

// recordSeverityRules is the one severity rule every engine applies to an
// advisory record (CLAUDE.md rule 5), walked top-down, the first row with
// an answer deciding:
//   - the record's own label (database_specific.severity, GHSA's LOW,
//     MODERATE, HIGH, CRITICAL);
//   - else the priority of its severity entry of type Ubuntu (negligible,
//     low, medium, high, critical), the one label an Ubuntu record carries;
//   - else the rating of its own CVSS base score (v3.0, v3.1 or v4; the
//     higher when it carries more than one; cvss.go), so a RUSTSEC or PYSEC
//     record scored 9.8 reads critical;
//   - else nothing: the group's default.
//
// A label wins over a score: GHSA labels CVE-2024-56326 MODERATE while its
// CVSS v3 score is 7.8, and it reads medium. A group takes the strongest
// label among its records and only when none carries a label the
// strongest score rating (GroupByAliases), so an unlabelled alias record
// never lifts a labelled advisory. osv-scanner's max_severity (the group's
// highest CVSS score) is not read: both engines rate the same records with
// this table, so the order the engines ran in never changes a severity.
var recordSeverityRules = []severityRule{
	{answer: func(label string, _ []SeverityScore) string { return strings.TrimSpace(label) }},
	{answer: func(_ string, scores []SeverityScore) string {
		for _, s := range scores {
			if strings.EqualFold(s.Type, "Ubuntu") {
				return strings.TrimSpace(s.Score)
			}
		}
		return ""
	}},
	{scored: true, answer: func(_ string, scores []SeverityScore) string { return cvssRecordRating(scores) }},
}

// RecordSeverity is one advisory record's severity under the one rule
// (recordSeverityRules): label is the record's database_specific.severity,
// scores its severity list. scored reports that the answer is a CVSS
// rating, not a label. "" when the record carries neither.
func RecordSeverity(label string, scores []SeverityScore) (severity string, scored bool) {
	for _, r := range recordSeverityRules {
		if s := r.answer(label, scores); s != "" {
			if _, ok := severityLabels[strings.ToLower(s)]; ok {
				return s, r.scored
			}
		}
	}
	return "", false
}

// SeverityLabelRank orders an advisory severity label (any case, as
// RecordSeverity returns it), weakest first; a label the vocabulary does
// not know ranks below every known one. Surfaces that list advisories sort
// by it so the strongest comes first without a copy of the label table.
func SeverityLabelRank(label string) int {
	s, ok := severityLabels[strings.ToLower(strings.TrimSpace(label))]
	if !ok {
		return -1
	}
	return severityRank(s)
}
