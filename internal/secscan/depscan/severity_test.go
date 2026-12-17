package depscan

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestCVSS3Base scores published CVSS v3 vectors to their published base
// scores, and refuses what the specification does not define.
func TestCVSS3Base(t *testing.T) {
	for _, c := range []struct {
		vector string
		want   float64
		ok     bool
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, true},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", 5.4, true},
		{"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2, true},
		{"CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8, true},
		// Changed scope: the classic reflected XSS, and PR's scope-changed row.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, true},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, true},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true},
		// Temporal metrics leave the base score alone.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C", 9.8, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", 0, false},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X", 0, false},
		{"CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 0, false},
		{"AV:N/AC:L/Au:N/C:P/I:P/A:P", 0, false},
	} {
		got, ok := cvss3Base(c.vector)
		if ok != c.ok || got != c.want {
			t.Errorf("%s: %v %v, want %v %v", c.vector, got, ok, c.want, c.ok)
		}
	}
}

// TestRecordSeverity walks the one rule row by row: a label first, then
// the Ubuntu priority, then the higher rating of the record's CVSS scores.
func TestRecordSeverity(t *testing.T) {
	v3 := func(v string) SeverityScore { return SeverityScore{Type: "CVSS_V3", Score: v} }
	v4 := func(v string) SeverityScore { return SeverityScore{Type: "CVSS_V4", Score: v} }
	const (
		v3crit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"                    // 9.8
		v3high = "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"                    // 7.8
		v3med  = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"                    // 5.3
		v4crit = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" // 9.3
	)
	for _, c := range []struct {
		name   string
		label  string
		scores []SeverityScore
		want   string
		scored bool
	}{
		{"the label wins over a higher score", "MODERATE", []SeverityScore{v3(v3high)}, "MODERATE", false},
		{"Ubuntu priority wins over a score", "", []SeverityScore{{Type: "Ubuntu", Score: "medium"}, v3(v3crit)}, "medium", false},
		{"no label: the CVSS v3 rating", "", []SeverityScore{v3(v3crit)}, "critical", true},
		{"no label: the CVSS v4 rating", "", []SeverityScore{v4(v4crit)}, "critical", true},
		{"v4 threat metrics are left out of the base score", "", []SeverityScore{v4(v4crit + "/E:U")}, "critical", true},
		{"v3 and v4: the higher rating", "", []SeverityScore{v3(v3med), v4(v4crit)}, "critical", true},
		{"a 0.0 score rates nothing", "", []SeverityScore{v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")}, "", false},
		{"an unreadable vector rates nothing", "", []SeverityScore{v3("CVSS:3.1/AV:N")}, "", false},
		{"CVSS v2 is not read", "", []SeverityScore{{Type: "CVSS_V2", Score: "AV:N/AC:L/Au:N/C:C/I:C/A:C"}}, "", false},
		{"nothing at all", "", nil, "", false},
	} {
		got, scored := RecordSeverity(c.label, c.scores)
		if got != c.want || scored != c.scored {
			t.Errorf("%s: %q %v, want %q %v", c.name, got, scored, c.want, c.scored)
		}
	}
}

// TestGroupPrefersLabels: a group takes the strongest label among its
// records, never an unlabelled alias record's higher score, in either
// order; a group with no label takes the strongest score rating.
func TestGroupPrefersLabels(t *testing.T) {
	ghsa := Advisory{ID: "GHSA-q2x7-8rv6-6q7h", Aliases: []string{"CVE-2024-56326"}, Severity: "MODERATE"}
	pysec := Advisory{ID: "PYSEC-2024-1", Aliases: []string{"CVE-2024-56326"}, Severity: "high", SeverityScored: true}
	for _, c := range []struct {
		name string
		advs []Advisory
		want string
	}{
		{"label then score", []Advisory{ghsa, pysec}, string(policy.FindingSeverityMedium)},
		{"score then label", []Advisory{pysec, ghsa}, string(policy.FindingSeverityMedium)},
		{"scores only", []Advisory{pysec, {ID: "PYSEC-2024-2", Aliases: []string{"CVE-2024-56326"}, Severity: "critical", SeverityScored: true}}, string(policy.FindingSeverityCritical)},
	} {
		g := GroupByAliases(c.advs, policy.FindingSeverityLow)
		if len(g) != 1 || string(g[0].Severity) != c.want {
			t.Errorf("%s: %+v, want one group of %s", c.name, g, c.want)
		}
	}
}
