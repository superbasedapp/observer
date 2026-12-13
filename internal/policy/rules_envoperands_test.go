package policy

import "testing"

// TestWrapperAssignmentOperandsNameTheirText pins NODE-F12 follow-up 4
// (v1.49.2 lane GUARD): env(1) and sudo put an operand's text before `=` in
// the environment as the variable's name, so `env HOME+=/x` sets `HOME+`
// and `env HOME[0]=/x` sets `HOME[0]`, and HOME is unchanged; R-116 no
// longer denies them. A plain operand, a bash prefix and the bash keyword
// time's pipeline prefix (found by lane GUARD: `time X=1 cmd` hid cmd) still
// name the variable, and the command after every form is still read.
func TestWrapperAssignmentOperandsNameTheirText(t *testing.T) {
	t.Parallel()
	cases := []coreRuleCase{
		sh("env plain HOME", `env HOME=/x observer org-console members get`, "R-116", DecisionDeny),
		sh("sudo plain HOME after -u", `sudo -u root HOME=/x observer org-console members get`, "R-116", DecisionDeny),
		sh("env -u then a plain proxy", `env -u FOO HTTPS_PROXY=http://127.0.0.1:9 observer org-console members get`, "R-116", DecisionDeny),
		sh("bash prefix append before env", `HOME+=/x env observer org-console members get`, "R-116", DecisionDeny),
		sh("bash prefix append", `HOME+=/x observer org-console members get`, "R-116", DecisionDeny),
		sh("time keyword prefix", `time HOME=/x observer org-console members get`, "R-116", DecisionDeny),
		sh("time keyword prefix append", `time -p SSL_CERT_FILE+=/tmp/ca.pem observer org-console members get`, "R-116", DecisionDeny),
		sh("time keyword hides no command", `time X=1 observer guard disable`, "R-165", DecisionDeny),
		sh("time -- keyword hides no command", `time -p -- X=1 rm -rf ~`, "R-101", DecisionDeny),
		sh("env append operand still runs the command", `env X+=1 observer guard disable`, "R-165", DecisionDeny),
		sh("sudo subscript operand still runs the command", `sudo X[0]=1 rm -rf ~`, "R-101", DecisionDeny),
		// Negative: the operand names a variable no client reads.
		sh("env HOME+=", `env HOME+=/x observer org-console members get`, "", 0),
		sh("env HOME[0]=", `env HOME[0]=/x observer org-console members get`, "", 0),
		sh("sudo HTTPS_PROXY+=", `sudo HTTPS_PROXY+=http://127.0.0.1:9 observer org-console members get`, "", 0),
		sh("env SSL_CERT_FILE[1]=", `env SSL_CERT_FILE[1]=/tmp/ca.pem observer org-console members get`, "", 0),
		sh("nice then env HOME+=", `nice -n 5 env HOME+=/x observer org-console members get`, "", 0),
		sh("time with no assignment", `time observer org-console members get`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-101", "R-116", "R-165")
}
