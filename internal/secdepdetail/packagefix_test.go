package secdepdetail

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// cutWords is what a pick says when the package has more advisories than
// one pick reads.
var cutWords = fmt.Sprintf("Not checked against every known advisory of ejs: the local advisory database holds more than %d for it, and only the first %d were read. After the upgrade, scan the project again: the dependency scan checks every advisory.", MaxPackageAdvisories, MaxPackageAdvisories)

// TestPickPackageFix is the version that clears every known advisory of a
// package, one case per row; ejs's are its real advisories.
func TestPickPackageFix(t *testing.T) {
	rec := func(id, alias, intro, fixed, last string) []byte {
		ev := fmt.Sprintf(`{"introduced":%q}`, intro)
		if fixed != "" {
			ev += fmt.Sprintf(`,{"fixed":%q}`, fixed)
		}
		if last != "" {
			ev += fmt.Sprintf(`,{"last_affected":%q}`, last)
		}
		return []byte(fmt.Sprintf(`{"id":%q,"aliases":[%q],"affected":[{"package":{"ecosystem":"npm","name":"ejs"},"ranges":[{"type":"SEMVER","events":[%s]}]}]}`, id, alias, ev))
	}
	ejs := map[string][]byte{
		"GHSA-3w5v-p54c-f74x": rec("GHSA-3w5v-p54c-f74x", "CVE-2017-1000228", "0", "2.5.5", ""),
		"GHSA-ghr5-ch3p-vcr6": rec("GHSA-ghr5-ch3p-vcr6", "CVE-2024-33883", "0", "3.1.10", ""),
		"GHSA-phwq-j96m-2c2q": rec("GHSA-phwq-j96m-2c2q", "CVE-2022-29078", "0", "3.1.7", ""),
	}
	nofix := rec("GHSA-zzzz-zzzz-zzzz", "CVE-2099-0001", "3.0.0", "", "")
	for _, tc := range []struct {
		name     string
		db       map[string][]byte
		others   []OtherFinding
		version  string
		words    string
		stays    int
		indexErr error
		extraIDs int
	}{
		{
			name: "the other finding needs a later version", db: ejs,
			others:  []OtherFinding{{ID: "f2", AdvisoryIDs: []string{"CVE-2024-33883"}}},
			version: "3.1.10",
			words:   "3.1.10 fixes this and 1 other finding in ejs. 3.1.7 fixes only this one.",
		},
		{
			name: "an advisory with no open finding still counts", db: ejs,
			version: "3.1.10",
			words:   "3.1.10 fixes this and every other known advisory of ejs. 3.1.7 fixes only this one.",
		},
		{
			name: "no version clears them all", db: map[string][]byte{
				"GHSA-phwq-j96m-2c2q": ejs["GHSA-phwq-j96m-2c2q"], "GHSA-zzzz-zzzz-zzzz": nofix,
			},
			version: "3.1.7", stays: 1,
			words: "3.1.7 fixes this finding. No version clears every known advisory of ejs: 3.1.7 still has GHSA-zzzz-zzzz-zzzz.",
		},
		{
			name: "no database: the other finding alone", db: ejs, indexErr: ErrDatabaseNotInstalled,
			others:  []OtherFinding{{ID: "f2", AdvisoryIDs: []string{"GHSA-ghr5-ch3p-vcr6"}}},
			version: "3.1.10",
			words:   "3.1.10 fixes this and 1 other finding in ejs. 3.1.7 fixes only this one.",
		},
		{
			name: "the lookup cut its list: not checked, never every advisory", db: ejs, indexErr: ErrTooManyAdvisories,
			version: "3.1.10",
			words:   "3.1.10 fixes this and every other advisory of ejs that was read. 3.1.7 fixes only this one. " + cutWords,
		},
		{
			name: "more ids than one pick reads: not checked", db: ejs, extraIDs: MaxPackageAdvisories,
			version: "3.1.10",
			words:   "3.1.10 fixes this and every other advisory of ejs that was read. 3.1.7 fixes only this one. " + cutWords,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ids []string
			for id := range tc.db {
				ids = append(ids, id)
			}
			for i := 0; i < tc.extraIDs; i++ {
				ids = append(ids, fmt.Sprintf("PYSEC-2099-%04d", i)) // sorts after GHSA-: never read
			}
			sort.Strings(ids)
			d, ok := Build(Input{
				Category: "vulnerable_dependency", Evidence: "npm ejs@2.7.4", RuleID: "CVE-2022-29078",
				LookupRecord: func(_, id string) ([]byte, error) {
					if b, ok := tc.db[id]; ok {
						return b, nil
					}
					for _, b := range tc.db {
						if strings.Contains(string(b), `"`+id+`"`) {
							return b, nil
						}
					}
					return nil, ErrRecordNotFound
				},
				LookupPackage: func(_, _ string) ([]string, error) { return ids, tc.indexErr },
				OtherFindings: tc.others,
			})
			if !ok || d.PackageFix == nil {
				t.Fatalf("no detail: %+v", d)
			}
			if d.SuggestedVersion != tc.version || d.PackageFix.Words != tc.words || len(d.PackageFix.Stays) != tc.stays {
				t.Fatalf("got %q / %q / stays %v, want %q / %q / %d", d.SuggestedVersion, d.PackageFix.Words, d.PackageFix.Stays, tc.version, tc.words, tc.stays)
			}
			cut := errors.Is(tc.indexErr, ErrTooManyAdvisories) || tc.extraIDs > 0
			if d.PackageFix.Capped != cut || d.PackageFix.Checked != (tc.indexErr == nil && !cut) {
				t.Fatalf("capped %v checked %v, want capped %v", d.PackageFix.Capped, d.PackageFix.Checked, cut)
			}
		})
	}
}

// TestVersionAdvisories: a version inside an advisory's range is listed,
// one past its fix is not, and a missing database is an error.
func TestVersionAdvisories(t *testing.T) {
	rec := []byte(`{"id":"GHSA-ghr5-ch3p-vcr6","aliases":["CVE-2024-33883"],"affected":[{"package":{"ecosystem":"npm","name":"ejs"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"3.1.10"}]}]}]}`)
	pkgs := func(string, string) ([]string, error) { return []string{"GHSA-ghr5-ch3p-vcr6"}, nil }
	recs := func(string, string) ([]byte, error) { return rec, nil }
	if ids, _, err := VersionAdvisories("npm", "ejs", "3.1.7", pkgs, recs); err != nil || len(ids) != 1 || ids[0] != "GHSA-ghr5-ch3p-vcr6" {
		t.Errorf("3.1.7: %v %v", ids, err)
	}
	if ids, _, err := VersionAdvisories("npm", "ejs", "3.1.10", pkgs, recs); err != nil || len(ids) != 0 {
		t.Errorf("3.1.10: %v %v", ids, err)
	}
	none := func(string, string) ([]string, error) { return nil, ErrDatabaseNotInstalled }
	if _, _, err := VersionAdvisories("npm", "ejs", "3.1.10", none, recs); !errors.Is(err, ErrDatabaseNotInstalled) {
		t.Errorf("no database: %v", err)
	}
	// A cut list: what was read is still listed, and no hit is not clean.
	cut := func(string, string) ([]string, error) { return []string{"GHSA-ghr5-ch3p-vcr6"}, ErrTooManyAdvisories }
	if ids, _, err := VersionAdvisories("npm", "ejs", "3.1.7", cut, recs); !errors.Is(err, ErrTooManyAdvisories) || len(ids) != 1 {
		t.Errorf("cut, 3.1.7: %v %v", ids, err)
	}
	if ids, _, err := VersionAdvisories("npm", "ejs", "3.1.10", cut, recs); !errors.Is(err, ErrTooManyAdvisories) || len(ids) != 0 {
		t.Errorf("cut, 3.1.10: %v %v", ids, err)
	}
}
