package detectors

import "strings"

// CategoryBlocked is the finding category of a verdict the detector blocked
// as a whole without naming a category (an intervention with no assessment,
// a moderation "flagged" with no category set).
const CategoryBlocked = "blocked"

// hitRule is one row of the verdict rule: given the adapter, the threshold
// and a finding that passed the category filter, decide whether the finding
// counts. The first row whose when matches decides.
type hitRule struct {
	name string
	when func(a Adapter, f Finding) bool
	hit  func(f Finding, threshold float64) bool
}

// hitRules is the verdict rule table, walked top-down (TestHitRules has one
// case per row).
var hitRules = []hitRule{
	// The detector blocked this finding itself: it counts, whatever its
	// score (the vendor's own policy decided).
	{"vendor_blocked", func(_ Adapter, f Finding) bool { return f.Blocked }, func(Finding, float64) bool { return true }},
	// A scored finding counts at or above the threshold.
	{"scored", func(a Adapter, f Finding) bool { return a.Caps.Scores && f.Score >= 0 }, func(f Finding, t float64) bool { return f.Score >= t }},
	// A finding with no score (an entity found, a label returned) counts:
	// the detector reported it.
	{"unscored", func(Adapter, Finding) bool { return true }, func(Finding, float64) bool { return true }},
}

// Hits returns the findings of v that count under c: those in c.Categories
// (all when it is empty) that the rule table accepts. A verdict the detector
// blocked as a whole with no finding of its own yields one CategoryBlocked
// finding per segment the request covered (segment 0 when none is known),
// unless c.Categories narrows it away.
func Hits(a Adapter, c Config, v Verdict, segments []int) []Finding {
	threshold := EffectiveThreshold(a, c)
	var out []Finding
	for _, f := range v.Findings {
		if !categoryWanted(c.Categories, f.Category) {
			continue
		}
		for _, r := range hitRules {
			if r.when(a, f) {
				if r.hit(f, threshold) {
					out = append(out, f)
				}
				break
			}
		}
	}
	if len(out) == 0 && v.Blocked && !hasBlockedFinding(v.Findings) && categoryWanted(c.Categories, CategoryBlocked) {
		if len(segments) == 0 {
			segments = []int{0}
		}
		for _, s := range segments {
			out = append(out, Finding{Segment: s, Category: CategoryBlocked, Score: -1, Blocked: true})
		}
	}
	return out
}

// hasBlockedFinding reports whether some finding carries the vendor's block.
func hasBlockedFinding(fs []Finding) bool {
	for _, f := range fs {
		if f.Blocked {
			return true
		}
	}
	return false
}

// categoryWanted reports whether category passes the filter. A filter entry
// ending in ":" or "/" is a prefix ("phi:" matches every PHI entity).
func categoryWanted(filter []string, category string) bool {
	if len(filter) == 0 {
		return true
	}
	category = strings.ToLower(category)
	for _, f := range filter {
		if f == category {
			return true
		}
		if strings.HasSuffix(f, ":") || strings.HasSuffix(f, "/") {
			if strings.HasPrefix(category, f) {
				return true
			}
		}
	}
	return false
}
