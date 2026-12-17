package secfeed

import "testing"

// hijackedRecords are advisories in the shape OSV serves them: GHSA
// records naming CWE-506 with enumerated versions (ua-parser-js,
// event-stream, eslint-scope, coa, rc), one with ranges only, one
// withdrawn, one ordinary vulnerability and one MAL- report (both left
// out: they are not this list's).
var hijackedRecords = []string{
	`{"id":"GHSA-pjwm-rvh2-c87w","database_specific":{"cwe_ids":["CWE-829","CWE-506"]},"affected":[{"package":{"ecosystem":"npm","name":"ua-parser-js"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0.7.29"},{"fixed":"0.7.30"}]}],"versions":["0.7.29"]},{"package":{"ecosystem":"npm","name":"ua-parser-js"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0.8.0"},{"fixed":"0.8.1"}]}],"versions":["0.8.0"]},{"package":{"ecosystem":"npm","name":"ua-parser-js"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"1.0.1"}]}],"versions":["1.0.0"]}]}`,
	`{"id":"GHSA-mh6f-8j2x-4483","database_specific":{"cwe_ids":["CWE-506"]},"affected":[{"package":{"ecosystem":"npm","name":"event-stream"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"3.3.6"},{"fixed":"4.0.0"}]}],"versions":["3.3.6"]}]}`,
	`{"id":"GHSA-hxxf-q3w9-4xgw","database_specific":{"cwe_ids":["CWE-506"]},"affected":[{"package":{"ecosystem":"npm","name":"eslint-scope"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"3.7.2"},{"fixed":"3.7.3"}]}],"versions":["3.7.2"]}]}`,
	`{"id":"GHSA-73qr-pfmq-6rp8","database_specific":{"cwe_ids":["CWE-506"]},"affected":[{"package":{"ecosystem":"npm","name":"coa"},"versions":["2.0.3","2.0.4","2.1.1","2.1.3","3.0.1","3.1.3"]}]}`,
	`{"id":"GHSA-g2q5-5433-rhrf","database_specific":{"cwe_ids":["CWE-506"]},"affected":[{"package":{"ecosystem":"npm","name":"rc"},"versions":["1.2.9","1.3.9","2.3.9"]}]}`,
	// Ranges only: 2.0.0 up to (not including) 2.0.4, and 3.1.0 to 3.1.2.
	`{"id":"GHSA-aaaa-bbbb-cccc","database_specific":{"cwe_ids":["CWE-506"]},"affected":[{"package":{"ecosystem":"crates.io","name":"Ranged_Crate"},"ranges":[{"type":"SEMVER","events":[{"fixed":"2.0.4"},{"introduced":"2.0.0"}]},{"type":"SEMVER","events":[{"introduced":"3.1.0"},{"last_affected":"3.1.2"}]}]}]}`,
	// Ranges only, in an ecosystem without SemVer order: some versions.
	`{"id":"GHSA-pypi-rang-edxx","database_specific":{"cwe_ids":["CWE-506"]},"affected":[{"package":{"ecosystem":"PyPI","name":"ranged-py"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"1.1"}]}]}]}`,
	`{"id":"GHSA-wdrn-wdrn-wdrn","withdrawn":"2024-01-01T00:00:00Z","database_specific":{"cwe_ids":["CWE-506"]},"affected":[{"package":{"ecosystem":"npm","name":"withdrawn-pkg"},"versions":["1.0.0"]}]}`,
	`{"id":"GHSA-vuln-vuln-vuln","database_specific":{"cwe_ids":["CWE-79"]},"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"versions":["4.17.15"]}]}`,
	`{"id":"MAL-2025-1","database_specific":{"cwe_ids":["CWE-506"]},"affected":[{"package":{"ecosystem":"npm","name":"mal-only"}}]}`,
}

func TestHijackedList(t *testing.T) {
	b := NewHijackedBuilder()
	for _, r := range hijackedRecords {
		b.Add([]byte(r))
	}
	entries, st := b.Entries()
	if st.Kept != 7 || st.Withdrawn != 1 || st.NotMaliciousCode != 1 || st.MAL != 1 {
		t.Fatalf("stats = %+v", st)
	}
	data := EncodeHijacked(entries)
	if err := ValidateHijacked(data); err != nil {
		t.Fatalf("ValidateHijacked: %v\n%s", err, data)
	}
	// A released agent's parser refuses the file (wrong header), which is
	// why it is its own kind that released agents never ask for.
	if _, err := ParseIndex(data, nil); err == nil {
		t.Fatal("the malicious parser read the hijacked file")
	}
	mal := EncodeMalicious([]MaliciousEntry{{Eco: EcoNpm, Name: "flatmap-stream", IDs: []string{"MAL-2018-1"}}})
	for _, verified := range []bool{false, true} {
		ix, err := ParseIndex(mal, nil)
		if verified {
			ix, err = ParseIndexVerified(mal, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := ix.WithHijacked(data, verified); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			eco          Ecosystem
			name, ver    string
			mal, someVer bool
		}{
			{EcoNpm, "ua-parser-js", "0.7.29", true, false},
			{EcoNpm, "ua-parser-js", "1.0.0", true, false},
			{EcoNpm, "ua-parser-js", "0.7.28", false, false},
			{EcoNpm, "ua-parser-js", "", false, true},
			{EcoNpm, "event-stream", "3.3.6", true, false},
			{EcoNpm, "event-stream", "3.3.5", false, false},
			{EcoNpm, "eslint-scope", "3.7.2", true, false},
			{EcoNpm, "coa", "2.1.3", true, false},
			{EcoNpm, "rc", "1.2.9", true, false},
			{EcoNpm, "rc", "1.2.8", false, false},
			{EcoCargo, "ranged-crate", "2.0.3", true, false},
			{EcoCargo, "ranged-crate", "2.0.4", false, false},
			{EcoCargo, "ranged-crate", "3.1.2", true, false},
			{EcoCargo, "ranged-crate", "3.1.3", false, false},
			{EcoCargo, "ranged-crate", "1.9.9", false, false},
			{EcoPyPI, "ranged-py", "1.0", false, true},
			{EcoNpm, "withdrawn-pkg", "1.0.0", false, false},
			{EcoNpm, "lodash", "4.17.15", false, false},
			{EcoNpm, "flatmap-stream", "0.1.1", true, false},
		} {
			a := ix.Lookup(tc.eco, tc.name, tc.ver)
			if a.Malicious != tc.mal || a.ListedVersions != tc.someVer {
				t.Errorf("verified=%v %s %s@%s: malicious=%v some=%v, want %v %v (ids %v)", verified, tc.eco, tc.name, tc.ver, a.Malicious, a.ListedVersions, tc.mal, tc.someVer, a.IDs)
			}
		}
	}
	all, ok := MaliciousCodeRecord([]byte(hijackedRecords[1]), "GHSA-mh6f-8j2x-4483", EcoNpm, "event-stream")
	if !ok || all {
		t.Errorf("online record read: all=%v ok=%v", all, ok)
	}
	if _, ok := MaliciousCodeRecord([]byte(hijackedRecords[8]), "GHSA-vuln-vuln-vuln", EcoNpm, "lodash"); ok {
		t.Error("an ordinary vulnerability read as malicious code")
	}
}
