package secdepdetail

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// packagefix.go picks the upgrade that clears every known advisory of a
// package, not only the finding's own (Try this upgrade lane, 2026-12-15):
// ejs 2.7.4 has two open findings, CVE-2022-29078 fixed in 3.1.7 and
// CVE-2024-33883 fixed in 3.1.10, so 3.1.7 leaves a finding open and 3.1.10
// is the version to suggest. The known advisories are the package's records
// in the local database (LookupPackage) and the advisories of the other
// open findings of the same package and version.

// MaxPackageAdvisories caps the package records read for one pick or one
// version check. A package with more (an old tensorflow has several
// hundred) is read as far as the cap and reported not checked (Capped,
// ErrTooManyAdvisories), never clean: the ids come sorted by name, so the
// cut leaves whole id families unread.
const MaxPackageAdvisories = 100

// OtherFinding is another open finding of the same package and version in
// the same project.
type OtherFinding struct {
	ID string
	// AdvisoryIDs are the advisory ids it names (AdvisoryIDs of its rule
	// and message).
	AdvisoryIDs []string
}

// PackageFix is the version that clears every known advisory of the
// package, and what it leaves.
type PackageFix struct {
	// Version is the smallest version above the current one that clears
	// this finding and every other known advisory of the package (the
	// smallest is in the current major whenever one there clears them).
	// When none clears them all, it is the smallest that clears this
	// finding and the most of the others. "" when no version clears this
	// finding.
	Version string
	// ThisOnly is the smallest version that clears this finding alone
	// (SuggestFix), set only when it is not Version.
	ThisOnly string
	// ThisOnlyClears counts the other findings ThisOnly clears too.
	ThisOnlyClears int
	// Clears are the other open findings Version clears.
	Clears []string
	// Stays are the advisories Version is still affected by, each "ID"
	// with its finding's id when it has one ("GHSA-... (finding f12)").
	Stays []string
	// Ranges are every known advisory's affected ranges, this finding's
	// included: a version is fixed when it is in none of them.
	Ranges []Range
	// Checked says the local database was read for every advisory of the
	// package.
	Checked bool
	// Capped says the local database holds more advisories of the package
	// than one pick reads (MaxPackageAdvisories): the pick is from the
	// first ones only, so it is not Checked, and Words never says it clears
	// every known advisory; it says why and what to do.
	Capped bool
	// Words is the pick in plain words ("" when there is nothing to say
	// beyond the suggested version).
	Words string
}

// knownAdvisory is one advisory and the open finding that names it.
type knownAdvisory struct {
	adv     Advisory
	finding string
	ivs     []interval
}

// intervalsOf parses an advisory's ranges.
func intervalsOf(a Advisory) []interval {
	var out []interval
	for _, r := range a.Ranges {
		iv := interval{lo: r.Introduced}
		switch {
		case r.Fixed != "":
			iv.hi = r.Fixed
		case r.LastAffected != "":
			iv.hi, iv.hiIncl = r.LastAffected, true
		default:
			iv.open = true
		}
		out = append(out, iv)
	}
	return out
}

// affectedBy reports whether v is in any interval; ok false when a bound
// or v does not parse.
func affectedBy(cmp Comparator, ivs []interval, v string) (hit, ok bool) {
	for _, iv := range ivs {
		in, good := iv.contains(cmp, v)
		if !good {
			return false, false
		}
		if in {
			return true, true
		}
	}
	return false, true
}

// packageAdvisories reads the package's records from the local database
// and the other findings' advisories, deduplicated by alias group against
// this finding's own and each other. checked says the database was read
// for every advisory of the package; capped says it holds more than one
// pick reads (the lookup's cut or MaxPackageAdvisories), so only the first
// were read and checked is false.
func packageAdvisories(in Input, pkg Package, this []Advisory, others []OtherFinding) ([]knownAdvisory, bool, bool) {
	covered := map[string]bool{}
	for _, a := range this {
		for k := range a.aliasSet() {
			covered[k] = true
		}
	}
	var out []knownAdvisory
	add := func(raw []byte) *knownAdvisory {
		a, err := ParseAdvisory(raw, pkg)
		if err != nil || !a.MatchesPackage {
			return nil
		}
		set := a.aliasSet()
		for k := range set {
			if covered[k] {
				return nil
			}
		}
		for k := range set {
			covered[k] = true
		}
		out = append(out, knownAdvisory{adv: a, ivs: intervalsOf(a)})
		return &out[len(out)-1]
	}
	checked, capped := false, false
	if in.LookupPackage != nil && in.LookupRecord != nil {
		ids, err := in.LookupPackage(pkg.Ecosystem, pkg.Name)
		capped = errors.Is(err, ErrTooManyAdvisories)
		if err == nil || capped {
			if len(ids) > MaxPackageAdvisories {
				ids, capped = ids[:MaxPackageAdvisories], true
			}
			checked = !capped
			for _, id := range ids {
				if covered[id] {
					continue
				}
				raw, err := in.LookupRecord(pkg.Ecosystem, id)
				if err != nil {
					continue
				}
				add(raw)
			}
		}
	}
	// The other findings: name each advisory's finding, reading a record
	// the package lookup did not return.
	for _, of := range others {
		claimOther(in, pkg, of, &out, covered, add)
	}
	return out, checked, capped
}

// claimOther names the advisory of one other finding: the first of its ids
// already known (or this finding's own), else the first record read.
func claimOther(in Input, pkg Package, of OtherFinding, out *[]knownAdvisory, covered map[string]bool, add func([]byte) *knownAdvisory) {
	for _, id := range lookupOrder(of.AdvisoryIDs) {
		for i := range *out {
			if (*out)[i].adv.aliasSet()[id] {
				if (*out)[i].finding == "" {
					(*out)[i].finding = of.ID
				}
				return
			}
		}
		if covered[id] {
			return // this finding's own advisory
		}
		if in.LookupRecord == nil {
			return
		}
		raw, err := in.LookupRecord(pkg.Ecosystem, id)
		if errors.Is(err, ErrDatabaseNotInstalled) {
			return
		}
		if err != nil {
			continue
		}
		if k := add(raw); k != nil {
			k.finding = of.ID
			return
		}
	}
}

// pickPackageFix picks the version that clears every known advisory of the
// package (see PackageFix). this are the finding's own advisories.
func pickPackageFix(eco, current string, this []Advisory, known []knownAdvisory, checked, capped bool, pkgName string) PackageFix {
	cmp := ComparatorFor(eco)
	pf := PackageFix{Checked: checked && !capped, Capped: capped}
	thisIvs := []interval{}
	for _, a := range this {
		thisIvs = append(thisIvs, intervalsOf(a)...)
		pf.Ranges = append(pf.Ranges, a.Ranges...)
	}
	for _, k := range known {
		pf.Ranges = append(pf.Ranges, k.adv.Ranges...)
	}
	thisOnly := SuggestFix(eco, current, this).Suggested
	if thisOnly == "" {
		return pf
	}
	// A version that does not compare: this finding's fix alone, with no
	// claim about the others (and the cut said, when there was one).
	thisFixOnly := func() PackageFix {
		out := PackageFix{Version: thisOnly, Ranges: pf.Ranges, Checked: pf.Checked, Capped: capped}
		out.Words = packageFixWords(out, pkgName)
		return out
	}
	// Candidates: every fixed version any known advisory names, above the
	// current version, ascending.
	seen := map[string]bool{}
	var cands []string
	for _, r := range pf.Ranges {
		if r.Fixed == "" || seen[r.Fixed] {
			continue
		}
		seen[r.Fixed] = true
		c, ok := cmp(r.Fixed, current)
		if !ok {
			return thisFixOnly()
		}
		if c > 0 {
			cands = append(cands, r.Fixed)
		}
	}
	sortVersions(cands, cmp)
	best, bestStays := "", -1
	for _, c := range cands {
		hit, ok := affectedBy(cmp, thisIvs, c)
		if !ok {
			return thisFixOnly()
		}
		if hit {
			continue
		}
		stays := 0
		for _, k := range known {
			h, ok := affectedBy(cmp, k.ivs, c)
			if !ok || h {
				stays++
			}
		}
		if bestStays < 0 || stays < bestStays {
			best, bestStays = c, stays
		}
		if stays == 0 {
			break
		}
	}
	if best == "" {
		best = thisOnly
	}
	pf.Version = best
	if thisOnly != best {
		pf.ThisOnly = thisOnly
	}
	for _, k := range known {
		h, ok := affectedBy(cmp, k.ivs, best)
		if ok && !h {
			if k.finding != "" {
				pf.Clears = append(pf.Clears, k.finding)
				if pf.ThisOnly != "" {
					if h2, ok2 := affectedBy(cmp, k.ivs, pf.ThisOnly); ok2 && !h2 {
						pf.ThisOnlyClears++
					}
				}
			}
			continue
		}
		s := k.adv.ID
		if k.finding != "" {
			s += " (finding " + k.finding + ")"
		}
		pf.Stays = append(pf.Stays, s)
	}
	sort.Strings(pf.Clears)
	sort.Strings(pf.Stays)
	pf.Words = packageFixWords(pf, pkgName)
	return pf
}

// packageFixWords says the pick: "3.1.10 fixes this and 1 other finding in
// ejs. 3.1.7 fixes only this one."
func packageFixWords(pf PackageFix, name string) string {
	if pf.Version == "" || (!pf.Capped && len(pf.Clears) == 0 && pf.ThisOnly == "" && len(pf.Stays) == 0) {
		return ""
	}
	var b strings.Builder
	switch n := len(pf.Clears); {
	case n == 0 && pf.ThisOnly != "" && len(pf.Stays) == 0 && pf.Capped:
		fmt.Fprintf(&b, "%s fixes this and every other advisory of %s that was read.", pf.Version, name)
	case n == 0 && pf.ThisOnly != "" && len(pf.Stays) == 0:
		fmt.Fprintf(&b, "%s fixes this and every other known advisory of %s.", pf.Version, name)
	case n == 0:
		fmt.Fprintf(&b, "%s fixes this finding.", pf.Version)
	default:
		fmt.Fprintf(&b, "%s fixes this and %d other %s in %s.", pf.Version, n, plural(n, "finding", "findings"), name)
	}
	if pf.ThisOnly != "" {
		if pf.ThisOnlyClears == 0 {
			fmt.Fprintf(&b, " %s fixes only this one.", pf.ThisOnly)
		} else {
			fmt.Fprintf(&b, " %s fixes this and only %d other.", pf.ThisOnly, pf.ThisOnlyClears)
		}
	}
	if len(pf.Stays) > 0 {
		fmt.Fprintf(&b, " No version clears every known advisory of %s: %s still has %s.", name, pf.Version, strings.Join(pf.Stays, ", "))
	}
	if pf.Capped {
		fmt.Fprintf(&b, " Not checked against every known advisory of %s: the local advisory database holds more than %d for it, and only the first %d were read. After the upgrade, scan the project again: the dependency scan checks every advisory.", name, MaxPackageAdvisories, MaxPackageAdvisories)
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// VersionAdvisories returns the ids of the local database's advisories of
// a package that cover version (what an upgrade brings in is checked this
// way; malicious-package records are not indexed: a scan flags those).
// err is the package lookup's (ErrDatabaseNotInstalled when the
// ecosystem's database is not installed), and unknown lists advisories
// whose ranges do not compare with the version. err is
// ErrTooManyAdvisories, with ids and unknown from the first
// MaxPackageAdvisories records only, when the database holds more of the
// package than one check reads: no ids is then not a clean answer.
func VersionAdvisories(eco, name, version string, lookupPackage func(ecosystem, name string) ([]string, error), lookupRecord func(ecosystem, id string) ([]byte, error)) (ids, unknown []string, err error) {
	if lookupPackage == nil || lookupRecord == nil {
		return nil, nil, ErrDatabaseNotInstalled
	}
	found, err := lookupPackage(eco, name)
	capped := errors.Is(err, ErrTooManyAdvisories)
	if err != nil && !capped {
		return nil, nil, err
	}
	if len(found) > MaxPackageAdvisories {
		found, capped = found[:MaxPackageAdvisories], true
	}
	cmp := ComparatorFor(eco)
	pkg := Package{Ecosystem: eco, Name: name, Version: version}
	seen := map[string]bool{}
	for _, id := range found {
		if seen[id] {
			continue
		}
		raw, err := lookupRecord(eco, id)
		if err != nil {
			continue
		}
		a, err := ParseAdvisory(raw, pkg)
		if err != nil || !a.MatchesPackage {
			continue
		}
		for k := range a.aliasSet() {
			seen[k] = true
		}
		hit, ok := affectedBy(cmp, intervalsOf(a), version)
		switch {
		case !ok:
			unknown = append(unknown, a.ID)
		case hit:
			ids = append(ids, a.ID)
		}
	}
	sort.Strings(ids)
	sort.Strings(unknown)
	if capped {
		return ids, unknown, ErrTooManyAdvisories
	}
	return ids, unknown, nil
}
