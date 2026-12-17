package secupgrade

import (
	"strings"

	"golang.org/x/mod/semver"
)

// affected.go decides whether a version is one the advisories name (lane
// S6): a direct package's new version helps only if the version it brings
// in is in none of the advisories' affected ranges. Only npm and Go
// versions are compared here; a Python version is "could not tell" (the
// Python lookup is not built yet).

// Range is one affected interval of an advisory: introduced (inclusive) up
// to fixed (exclusive) or last affected (inclusive); an empty introduced is
// the first version.
type Range struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// versionCmp orders two versions of an ecosystem; ok is false when either
// does not parse.
type versionCmp func(a, b string) (int, bool)

// versionCmps are the ecosystems whose versions this package compares.
var versionCmps = map[string]versionCmp{
	"npm": func(a, b string) (int, bool) {
		va, ok1 := parseNPMVersion(a)
		vb, ok2 := parseNPMVersion(b)
		if !ok1 || !ok2 {
			return 0, false
		}
		return compareNPM(va, vb), true
	},
	"Go": func(a, b string) (int, bool) {
		ga, gb := goVersion(a), goVersion(b)
		if !semver.IsValid(ga) || !semver.IsValid(gb) {
			return 0, false
		}
		return semver.Compare(ga, gb), true
	},
}

// goVersion is a Go module version with its "v" ("0.3.7" -> "v0.3.7").
func goVersion(s string) string {
	s = strings.TrimSpace(s)
	if s != "" && !strings.HasPrefix(s, "v") {
		s = "v" + s
	}
	return s
}

// Affected reports whether version is affected: in any of the ranges, or,
// when there are no ranges, below the suggested fixed version. known is
// false when a version does not compare.
func Affected(eco, version, suggested string, ranges []Range) (affected, known bool) {
	cmp, ok := versionCmps[eco]
	if !ok {
		return false, false
	}
	if len(ranges) == 0 {
		if suggested == "" {
			return false, false
		}
		d, ok := cmp(version, suggested)
		return d < 0, ok
	}
	for _, r := range ranges {
		in, ok := inRange(cmp, version, r)
		if !ok {
			return false, false
		}
		if in {
			return true, true
		}
	}
	return false, true
}

// inRange reports whether version is in one range.
func inRange(cmp versionCmp, version string, r Range) (bool, bool) {
	if r.Introduced != "" && r.Introduced != "0" {
		d, ok := cmp(version, r.Introduced)
		if !ok {
			return false, false
		}
		if d < 0 {
			return false, true
		}
	}
	switch {
	case r.Fixed != "":
		d, ok := cmp(version, r.Fixed)
		return d < 0, ok
	case r.LastAffected != "":
		d, ok := cmp(version, r.LastAffected)
		return d <= 0, ok
	}
	return true, true
}
