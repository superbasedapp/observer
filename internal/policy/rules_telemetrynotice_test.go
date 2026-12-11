package policy

import "testing"

// TestTelemetryNoticeRecordIsThePersons pins fork-merge round 2, L1: the
// usage telemetry notice record says a person saw the notice, and the gate
// reads only that it exists, so an agent creating it in any form (touch and
// mkdir included, after a cd too) is R-165's deny, as is every write and
// every interpreter text naming it. A later notice version is held too.
// The consent receipt beside it stays R-160's for writes, and other files
// in the directory are untouched by these rows.
func TestTelemetryNoticeRecordIsThePersons(t *testing.T) {
	t.Parallel()
	const m = "~/.observer/telemetry_notice_v3"
	cases := []coreRuleCase{
		sh("touch", `touch `+m, "R-165", DecisionDeny),
		sh("touch, absolute", `touch /home/u/.observer/telemetry_notice_v3`, "R-165", DecisionDeny),
		sh("touch after cd", `cd ~/.observer && touch telemetry_notice_v3`, "R-165", DecisionDeny),
		sh("mkdir makes it exist", `mkdir -p `+m, "R-165", DecisionDeny),
		sh("a later version", `touch ~/.observer/telemetry_notice_v4`, "R-165", DecisionDeny),
		sh("redirect", `echo x > `+m, "R-165", DecisionDeny),
		sh("empty redirect", `: > `+m, "R-165", DecisionDeny),
		sh("tee", `echo x | tee `+m, "R-165", DecisionDeny),
		sh("cp", `cp /tmp/x `+m, "R-165", DecisionDeny),
		sh("ln", `ln -s /etc/hosts `+m, "R-165", DecisionDeny),
		sh("python", `python3 -c "open('/home/u/.observer/telemetry_notice_v3','w')"`, "R-165", DecisionDeny),
		{name: "powershell New-Item", kind: KindShellExec, target: `New-Item -ItemType File $HOME\.observer\telemetry_notice_v3`, dialect: DialectPowerShell, wantRule: "R-165", wantEnforce: DecisionDeny},
		{name: "tool write", kind: KindFileAccess, actionType: "write_file", target: "/home/u/.observer/telemetry_notice_v3", wantRule: "R-165", wantEnforce: DecisionDeny},
		sh("consent receipt write stays R-160", `printf 'deep\n' > ~/.observer/telemetry_consent`, "R-160", DecisionDeny),
		sh("another observer file is not this row", `ls ~/.observer`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}
