package secupgrade

import (
	"strconv"
	"strings"
)

// npmrange.go reads npm versions and dependency ranges the way npm's own
// semver does (lane S6, indirect packages): caret, tilde, x-ranges, hyphen
// ranges, comparators and "||", with npm's prerelease rule (a prerelease
// satisfies a range only when a comparator of the same set names a
// prerelease of the same major.minor.patch). Anything else a package.json
// may hold (a dist-tag, an alias, a URL, a path, git) does not parse, and
// the caller says "could not tell".

// npmVersion is one parsed npm version.
type npmVersion struct {
	major, minor, patch int
	pre                 []string
}

// parseNPMVersion parses a full version ("1.2.3", "v1.2.3", "=1.2.3",
// with a prerelease and a build that is dropped).
func parseNPMVersion(s string) (npmVersion, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimLeft(s, "=v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return npmVersion{}, false
	}
	var v npmVersion
	for i, p := range parts {
		n, ok := npmNumber(p)
		if !ok {
			return npmVersion{}, false
		}
		switch i {
		case 0:
			v.major = n
		case 1:
			v.minor = n
		default:
			v.patch = n
		}
	}
	if hasPre {
		if pre == "" {
			return npmVersion{}, false
		}
		v.pre = strings.Split(pre, ".")
		for _, id := range v.pre {
			if id == "" {
				return npmVersion{}, false
			}
		}
	}
	return v, true
}

// npmNumber is a version number: digits only, at most 9 of them.
func npmNumber(p string) (int, bool) {
	if p == "" || len(p) > 9 {
		return 0, false
	}
	for _, r := range p {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(p)
	return n, err == nil
}

// compareNPM orders two versions the semver way.
func compareNPM(a, b npmVersion) int {
	for _, d := range []int{a.major - b.major, a.minor - b.minor, a.patch - b.patch} {
		if d != 0 {
			if d < 0 {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		if c := comparePreID(a.pre[i], b.pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a.pre) < len(b.pre):
		return -1
	case len(a.pre) > len(b.pre):
		return 1
	}
	return 0
}

// comparePreID orders two prerelease identifiers: numbers before words,
// numbers by value, words by bytes.
func comparePreID(a, b string) int {
	an, aNum := npmNumber(a)
	bn, bNum := npmNumber(b)
	switch {
	case aNum && bNum:
		return cmpInt(an, bn)
	case aNum:
		return -1
	case bNum:
		return 1
	}
	return strings.Compare(a, b)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// npmComparator is one "op version" test; op "" is "=".
type npmComparator struct {
	op string
	v  npmVersion
}

func (c npmComparator) test(v npmVersion) bool {
	d := compareNPM(v, c.v)
	switch c.op {
	case "<":
		return d < 0
	case "<=":
		return d <= 0
	case ">":
		return d > 0
	case ">=":
		return d >= 0
	}
	return d == 0
}

// npmRange is a parsed range: any of the sets, each all of its comparators.
type npmRange [][]npmComparator

// parseNPMRange parses a dependency range; false for anything npm would
// not read as a semver range.
func parseNPMRange(s string) (npmRange, bool) {
	s = strings.TrimSpace(s)
	if len(s) > 256 {
		return nil, false
	}
	var out npmRange
	for _, part := range strings.Split(s, "||") {
		set, ok := parseNPMSet(strings.TrimSpace(part))
		if !ok {
			return nil, false
		}
		out = append(out, set)
	}
	return out, len(out) > 0
}

// parseNPMSet parses one space-separated set or a hyphen range.
func parseNPMSet(s string) ([]npmComparator, bool) {
	if s == "" {
		return []npmComparator{{op: ">=", v: npmVersion{}}}, true
	}
	if lo, hi, ok := strings.Cut(s, " - "); ok {
		from, ok1 := parsePartial(strings.TrimSpace(lo))
		to, ok2 := parsePartial(strings.TrimSpace(hi))
		if !ok1 || !ok2 {
			return nil, false
		}
		set := []npmComparator{{op: ">=", v: from.floor()}}
		if !to.any() {
			if to.full() {
				set = append(set, npmComparator{op: "<=", v: to.floor()})
			} else {
				set = append(set, npmComparator{op: "<", v: to.bump()})
			}
		}
		return set, true
	}
	// An operator may be followed by spaces: join it to its version.
	fields := strings.Fields(s)
	var words []string
	for i := 0; i < len(fields); i++ {
		w := fields[i]
		if strings.Trim(w, "<>=~^") == "" && i+1 < len(fields) {
			w += fields[i+1]
			i++
		}
		words = append(words, w)
	}
	var set []npmComparator
	for _, w := range words {
		cs, ok := parseNPMWord(w)
		if !ok {
			return nil, false
		}
		set = append(set, cs...)
	}
	return set, true
}

// partial is a version with possibly missing or wildcard parts (-1).
type partial struct {
	major, minor, patch int
	pre                 []string
}

func (p partial) any() bool  { return p.major < 0 }
func (p partial) full() bool { return p.patch >= 0 }

// floor is the smallest version the partial names.
func (p partial) floor() npmVersion {
	v := npmVersion{major: max(p.major, 0), minor: max(p.minor, 0), patch: max(p.patch, 0)}
	if p.full() {
		v.pre = p.pre
	}
	return v
}

// bump is the first version past a partial ("1.2" -> 1.3.0-0), as an upper
// bound that also leaves out the next one's prereleases.
func (p partial) bump() npmVersion {
	zero := []string{"0"}
	switch {
	case p.minor < 0:
		return npmVersion{major: p.major + 1, pre: zero}
	case p.patch < 0:
		return npmVersion{major: p.major, minor: p.minor + 1, pre: zero}
	}
	return npmVersion{major: p.major, minor: p.minor, patch: p.patch + 1, pre: zero}
}

// parsePartial parses "1", "1.2", "1.x", "*", "1.2.3-beta".
func parsePartial(s string) (partial, bool) {
	s = strings.TrimLeft(s, "=v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	p := partial{major: -1, minor: -1, patch: -1}
	if s == "" || s == "*" || s == "x" || s == "X" {
		return p, true
	}
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) > 3 {
		return partial{}, false
	}
	nums := []*int{&p.major, &p.minor, &p.patch}
	for i, part := range parts {
		if part == "x" || part == "X" || part == "*" {
			break
		}
		n, ok := npmNumber(part)
		if !ok {
			return partial{}, false
		}
		*nums[i] = n
	}
	if hasPre {
		if !p.full() || pre == "" {
			return partial{}, false
		}
		p.pre = strings.Split(pre, ".")
	}
	return p, true
}

// parseNPMWord desugars one word (an operator and a partial, a caret, a
// tilde or an x-range) into comparators.
func parseNPMWord(w string) ([]npmComparator, bool) {
	var op string
	for _, o := range []string{">=", "<=", ">", "<", "=", "^", "~>", "~"} {
		if strings.HasPrefix(w, o) {
			op, w = o, w[len(o):]
			break
		}
	}
	p, ok := parsePartial(w)
	if !ok {
		return nil, false
	}
	lowAndBump := func(hi npmVersion) []npmComparator {
		return []npmComparator{{op: ">=", v: p.floor()}, {op: "<", v: hi}}
	}
	switch op {
	case "^":
		switch {
		case p.any():
			return []npmComparator{{op: ">=", v: npmVersion{}}}, true
		case p.major > 0 || p.minor < 0:
			return lowAndBump(npmVersion{major: p.major + 1, pre: []string{"0"}}), true
		case p.minor > 0 || p.patch < 0:
			return lowAndBump(npmVersion{major: 0, minor: p.minor + 1, pre: []string{"0"}}), true
		}
		return lowAndBump(npmVersion{minor: p.minor, patch: p.patch + 1, pre: []string{"0"}}), true
	case "~", "~>":
		switch {
		case p.any():
			return []npmComparator{{op: ">=", v: npmVersion{}}}, true
		case p.minor < 0:
			return lowAndBump(npmVersion{major: p.major + 1, pre: []string{"0"}}), true
		}
		return lowAndBump(npmVersion{major: p.major, minor: p.minor + 1, pre: []string{"0"}}), true
	case "", "=":
		switch {
		case p.any():
			return []npmComparator{{op: ">=", v: npmVersion{}}}, true
		case p.full():
			return []npmComparator{{op: "", v: p.floor()}}, true
		}
		return lowAndBump(p.bump()), true
	case ">=":
		return []npmComparator{{op: ">=", v: p.floor()}}, true
	case "<":
		if p.any() {
			return []npmComparator{{op: "<", v: npmVersion{pre: []string{"0"}}}}, true
		}
		if p.full() {
			return []npmComparator{{op: "<", v: p.floor()}}, true
		}
		return []npmComparator{{op: "<", v: npmVersion{major: p.major, minor: max(p.minor, 0), pre: []string{"0"}}}}, true
	case ">":
		if p.any() {
			return []npmComparator{{op: "<", v: npmVersion{pre: []string{"0"}}}}, true
		}
		if p.full() {
			return []npmComparator{{op: ">", v: p.floor()}}, true
		}
		return []npmComparator{{op: ">=", v: p.bump().release()}}, true
	case "<=":
		if p.any() || p.full() {
			if p.any() {
				return []npmComparator{{op: ">=", v: npmVersion{}}}, true
			}
			return []npmComparator{{op: "<=", v: p.floor()}}, true
		}
		return []npmComparator{{op: "<", v: p.bump()}}, true
	}
	return nil, false
}

// release drops the prerelease.
func (v npmVersion) release() npmVersion { v.pre = nil; return v }

// satisfies reports whether v is in the range, with npm's prerelease rule.
func (r npmRange) satisfies(v npmVersion) bool {
	for _, set := range r {
		if setSatisfies(set, v) {
			return true
		}
	}
	return false
}

func setSatisfies(set []npmComparator, v npmVersion) bool {
	for _, c := range set {
		if !c.test(v) {
			return false
		}
	}
	if len(v.pre) == 0 {
		return true
	}
	for _, c := range set {
		if len(c.v.pre) > 0 && c.v.major == v.major && c.v.minor == v.minor && c.v.patch == v.patch {
			return true
		}
	}
	return false
}

// maxSatisfying is the highest of versions in the range ("" when none).
func (r npmRange) maxSatisfying(versions []string) string {
	best, bestV := "", npmVersion{}
	for _, s := range versions {
		v, ok := parseNPMVersion(s)
		if !ok || !r.satisfies(v) {
			continue
		}
		if best == "" || compareNPM(v, bestV) > 0 {
			best, bestV = s, v
		}
	}
	return best
}
