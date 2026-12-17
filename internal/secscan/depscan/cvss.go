package depscan

import (
	"math"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secassess/cvss4"
)

// cvss.go rates an OSV record's own CVSS base score, the third row of the
// one severity rule (recordSeverityRules): a record with no label but a
// CVSS vector (most RUSTSEC and PYSEC records) is rated by its score, so a
// 9.8 reads critical rather than the default medium.
//
// CVSS v3.0 and v3.1 are scored here from the base metrics, with the
// formula of the FIRST specification (section 7.1 of v3.1; v3.0 differs
// only in its round-up). CVSS v4 is scored by internal/secassess/cvss4,
// imported as it is. Temporal and environmental metrics are left out: the
// rating is of the base score. A vector that cannot be scored rates
// nothing, and the record falls through to the group's default.

// cvss3Weights are the base metric values of CVSS v3.x. PR has two rows,
// one per scope.
var cvss3Weights = map[string]map[string]float64{
	"AV":  {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC":  {"L": 0.77, "H": 0.44},
	"PR":  {"N": 0.85, "L": 0.62, "H": 0.27},
	"PRC": {"N": 0.85, "L": 0.68, "H": 0.5},
	"UI":  {"N": 0.85, "R": 0.62},
	"S":   {"U": 0, "C": 0},
	"C":   {"H": 0.56, "L": 0.22, "N": 0},
	"I":   {"H": 0.56, "L": 0.22, "N": 0},
	"A":   {"H": 0.56, "L": 0.22, "N": 0},
}

// cvss3BaseKeys are the eight base metrics every v3 vector must carry.
var cvss3BaseKeys = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

// cvss3Base scores a CVSS v3.0 or v3.1 vector's base metrics. ok is false
// for any other version, a missing or repeated base metric, or a value the
// specification does not define.
func cvss3Base(vector string) (float64, bool) {
	parts := strings.Split(strings.TrimSpace(vector), "/")
	if len(parts) < 2 {
		return 0, false
	}
	var roundUp func(float64) float64
	switch parts[0] {
	case "CVSS:3.1":
		roundUp = roundUp31
	case "CVSS:3.0":
		roundUp = func(x float64) float64 { return math.Ceil(x*10) / 10 }
	default:
		return 0, false
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, found := strings.Cut(p, ":")
		if !found {
			return 0, false
		}
		if _, base := cvss3Weights[k]; !base || k == "PRC" {
			continue // a temporal or environmental metric
		}
		if _, dup := m[k]; dup {
			return 0, false
		}
		if _, known := cvss3Weights[k][v]; !known {
			return 0, false
		}
		m[k] = v
	}
	for _, k := range cvss3BaseKeys {
		if _, ok := m[k]; !ok {
			return 0, false
		}
	}
	changed := m["S"] == "C"
	pr := cvss3Weights["PR"][m["PR"]]
	if changed {
		pr = cvss3Weights["PRC"][m["PR"]]
	}
	w := func(k string) float64 { return cvss3Weights[k][m[k]] }
	iss := 1 - (1-w("C"))*(1-w("I"))*(1-w("A"))
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	expl := 8.22 * w("AV") * w("AC") * pr * w("UI")
	if changed {
		return roundUp(math.Min(1.08*(impact+expl), 10)), true
	}
	return roundUp(math.Min(impact+expl, 10)), true
}

// roundUp31 is CVSS v3.1's Roundup (Appendix A): the smallest number with
// one decimal equal to or above x, computed on integers so a float error
// such as 4.000000000000001 does not round to 4.1.
func roundUp31(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

// cvss4Base scores a CVSS v4.0 vector's base metrics through cvss4,
// leaving out the threat, environmental and supplemental metrics a record
// may carry (cvss4 refuses a vector that holds them).
func cvss4Base(vector string) (float64, bool) {
	parts := strings.Split(strings.TrimSpace(vector), "/")
	if len(parts) < 2 || parts[0] != "CVSS:4.0" {
		return 0, false
	}
	base := map[string]bool{}
	for _, k := range cvss4.BaseMetricKeys() {
		base[k] = true
	}
	kept := []string{parts[0]}
	for _, p := range parts[1:] {
		if k, _, _ := strings.Cut(p, ":"); base[k] {
			kept = append(kept, p)
		}
	}
	r, err := cvss4.Compute(strings.Join(kept, "/"))
	if err != nil {
		return 0, false
	}
	return r.Score, true
}

// cvssRating is the qualitative rating of a base score (the same scale in
// v3.x and v4): "" for 0.0, which rates nothing.
func cvssRating(score float64) string {
	switch {
	case !(score > 0):
		return ""
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	case score < 9.0:
		return "high"
	default:
		return "critical"
	}
}

// cvssRecordRating is the higher rating of a record's CVSS v3 and v4 base
// scores, "" when it carries neither or neither can be scored. CVSS v2 is
// not read: OSV records that carry it carry a v3 score as well.
func cvssRecordRating(scores []SeverityScore) string {
	best := ""
	for _, s := range scores {
		var score float64
		var ok bool
		switch strings.ToUpper(strings.TrimSpace(s.Type)) {
		case "CVSS_V3":
			score, ok = cvss3Base(s.Score)
		case "CVSS_V4":
			score, ok = cvss4Base(s.Score)
		}
		if r := cvssRating(score); ok && r != "" && (best == "" || severityRank(severityLabels[r]) > severityRank(severityLabels[best])) {
			best = r
		}
	}
	return best
}
