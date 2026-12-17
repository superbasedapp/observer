//go:build !sbo_omit_security_scan_scalibr

package scalibrfacade

import (
	"slices"
	"sort"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/semantic"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/marmutapp/superbased-observer/internal/pkgname"
)

// nofix.go decides whether an advisory names a fix for the installed
// version of the package it matched ("no fix available yet" otherwise):
// the record's own ranges, ordered with the same version comparator the
// matcher uses (osv-scalibr's semantic package), never a guess.

// noFixYet reports that every range of the advisory holding pkg's version,
// in an affected entry naming the package, is open or ends at a last
// affected version: the record names no version that fixes it. A version
// or event the comparator cannot read, or no range holding the version
// (the matcher matched a listed version), reports false: a fix is then not
// ruled out.
func noFixYet(v *osvpb.Vulnerability, pkg *extractor.Package) bool {
	names := matchNames(pkg)
	held := false
	for _, a := range v.GetAffected() {
		if !nameMatches(a.GetPackage().GetName(), names) {
			continue
		}
		eco := a.GetPackage().GetEcosystem()
		for _, r := range a.GetRanges() {
			if r.GetType() != osvpb.Range_ECOSYSTEM && r.GetType() != osvpb.Range_SEMVER {
				continue
			}
			in, fixed, ok := rangeHolds(r, pkg.Version, eco)
			if !ok {
				return false
			}
			if in && fixed {
				return false
			}
			held = held || in
		}
		if len(a.GetRanges()) == 0 && slices.Contains(a.GetVersions(), pkg.Version) {
			// A listed version with no ranges: the record names no fix.
			held = true
		}
	}
	return held
}

// rangeHolds walks one range's events in version order (introduced "0"
// first, as the matcher does) and reports whether it holds version and,
// if so, whether the segment holding it ends in a fixed version.
func rangeHolds(r *osvpb.Range, version, eco string) (in, fixed, ok bool) {
	vp, err := semantic.Parse(version, eco)
	if err != nil {
		return false, false, false
	}
	type ev struct {
		kind, ver string
	}
	var evs []ev
	for _, e := range r.GetEvents() {
		switch {
		case e.GetIntroduced() != "":
			evs = append(evs, ev{"introduced", e.GetIntroduced()})
		case e.GetFixed() != "":
			evs = append(evs, ev{"fixed", e.GetFixed()})
		case e.GetLastAffected() != "":
			evs = append(evs, ev{"last_affected", e.GetLastAffected()})
		}
	}
	bad := false
	sort.SliceStable(evs, func(i, j int) bool {
		if evs[i].ver == "0" && evs[i].kind == "introduced" {
			return evs[j].ver != "0" || evs[j].kind != "introduced"
		}
		if evs[j].ver == "0" && evs[j].kind == "introduced" {
			return false
		}
		a, err := semantic.Parse(evs[i].ver, eco)
		if err != nil {
			bad = true
			return false
		}
		c, err := a.CompareStr(evs[j].ver)
		if err != nil {
			bad = true
			return false
		}
		return c < 0
	})
	if bad {
		return false, false, false
	}
	affected := false
	for _, e := range evs {
		switch e.kind {
		case "introduced":
			if affected {
				continue
			}
			if e.ver == "0" {
				affected = true
				continue
			}
			c, err := vp.CompareStr(e.ver)
			if err != nil {
				return false, false, false
			}
			affected = c >= 0
		case "fixed":
			if !affected {
				continue
			}
			c, err := vp.CompareStr(e.ver)
			if err != nil {
				return false, false, false
			}
			if c < 0 {
				return true, true, true
			}
			affected = false
		case "last_affected":
			if !affected {
				continue
			}
			c, err := vp.CompareStr(e.ver)
			if err != nil {
				return false, false, false
			}
			if c <= 0 {
				return true, false, true
			}
			affected = false
		}
	}
	return affected, false, true
}

// matchNames are the names an advisory can name the package by: its own
// name and, for an OS package, the source (dpkg) or origin (apk) name the
// matcher uses (osSourceName).
func matchNames(pkg *extractor.Package) []string {
	names := []string{pkg.Name}
	if s := osSourceName(pkg); s != "" && s != pkg.Name {
		names = append(names, s)
	}
	return names
}

// nameMatches compares an advisory's package name with the package's,
// case-insensitively and with PyPI's separators folded.
func nameMatches(name string, names []string) bool {
	if name == "" {
		return false
	}
	for _, n := range names {
		if strings.EqualFold(name, n) || pkgname.PEP503(name) == pkgname.PEP503(n) {
			return true
		}
	}
	return false
}
