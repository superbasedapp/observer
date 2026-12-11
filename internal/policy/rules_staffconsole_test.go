package policy

import "testing"

// TestStaffConsoleVerbsAreSelfApproval pins the L3 rows (R-115; R-165 until
// U149b): an agent's shell is denied the staff console's login and write
// verbs and every read or write of the stored staff session; the read verbs
// and logout stay allowed.
func TestStaffConsoleVerbsAreSelfApproval(t *testing.T) {
	t.Parallel()
	const sessFile = "/home/u/.config/observer-cloud/sbo-staff-session-v1.json"
	cases := []coreRuleCase{
		sh("login", `observer-cloud staff login`, "R-115", DecisionDeny),
		sh("login to a named console", `observer-cloud staff login --url https://staff.example`, "R-115", DecisionDeny),
		sh("availability set", `observer-cloud staff availability set components codeintel --value '{"reach":"off"}' --reason x`, "R-115", DecisionDeny),
		sh("availability delete", `observer-cloud staff availability delete components codeintel --reason x --yes`, "R-115", DecisionDeny),
		sh("availability issue", `observer-cloud staff availability issue --inputs-digest d --base-version 3 --reason x --yes`, "R-115", DecisionDeny),
		sh("availability cancel", `observer-cloud staff availability cancel 1234 --reason x --yes`, "R-115", DecisionDeny),
		sh("orgs component set", `observer-cloud staff orgs component set o-1 org.security --off --reason x --yes`, "R-115", DecisionDeny),
		sh("a flag before the verb", `observer-cloud staff --session-file /tmp/s availability set components x --reason r --value '{}'`, "R-115", DecisionDeny),
		sh("full path to the binary", `/usr/local/bin/observer-cloud staff availability delete components x --reason r --yes`, "R-115", DecisionDeny),
		sh("team-allowlist add", `observer-cloud staff team-allowlist add --account a-1 --reason x`, "R-115", DecisionDeny),
		sh("team-allowlist remove", `observer-cloud staff team-allowlist remove 7 --reason x`, "R-115", DecisionDeny),
		sh("deletions resume", `observer-cloud deletions resume 1234 --yes --reason x`, "R-115", DecisionDeny),
		sh("deletions status is a read", `observer-cloud deletions status`, "", 0),
		sh("deletions dry-run is a read", `observer-cloud deletions dry-run --org o-1`, "", 0),
		sh("staff credentials is a read", `observer-cloud staff credentials --staff-id s-1`, "", 0),
		sh("team-allowlist list is a read", `observer-cloud staff team-allowlist list`, "", 0),
		sh("availability list is a read", `observer-cloud staff availability list`, "", 0),
		sh("availability preview is a read", `observer-cloud staff availability preview`, "", 0),
		sh("orgs components is a read", `observer-cloud staff orgs components o-1`, "", 0),
		sh("log is a read", `observer-cloud staff log --limit 5`, "", 0),
		sh("logout ends the session", `observer-cloud staff logout`, "", 0),
		sh("help only prints", `observer-cloud staff availability set --help`, "", 0),
		sh("cat the session file", `cat `+sessFile, "R-115", DecisionDeny),
		sh("copy the session file out", `cp ~/.config/observer-cloud/sbo-staff-session-v1.json /tmp/s`, "R-115", DecisionDeny),
		sh("overwrite the session file", `echo '{}' > ~/.config/observer-cloud/sbo-staff-session-v1.json`, "R-115", DecisionDeny),
		sh("python reads the session file", `python3 -c "print(open('/home/u/.config/observer-cloud/sbo-staff-session-v1.json').read())"`, "R-115", DecisionDeny),
		{name: "read the session file", kind: KindFileAccess, actionType: "read_file", target: sessFile, wantRule: "R-115", wantEnforce: DecisionDeny},
		{name: "write the session file", kind: KindFileAccess, actionType: "write_file", target: sessFile, wantRule: "R-115", wantEnforce: DecisionDeny},
	}
	runCoreRuleCases(t, cases, "R-115")
}

// TestObserverCloudStaffGuardedVerbsAreSound: the table has no duplicate and
// every row starts at `staff` (or is the operator's `deletions resume`).
func TestObserverCloudStaffGuardedVerbsAreSound(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, p := range ObserverCloudStaffGuardedVerbs() {
		k := ""
		for _, w := range p {
			k += w + " "
		}
		if seen[k] || len(p) < 2 || (p[0] != "staff" && k != "deletions resume ") {
			t.Errorf("bad or duplicate row %v", p)
		}
		seen[k] = true
	}
}
