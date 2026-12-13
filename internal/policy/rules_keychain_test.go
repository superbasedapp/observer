package policy

import "testing"

// TestKeychainRowHoldsTheConsoleSessions pins review FU-S1 (v1.49.2 lane
// GUARD round 5, after FORKFIX moved the console sessions into the
// keystore): the R-165 keychain row denies a keychain tool or a keyring
// one-liner naming the org console session's or the staff console
// session's keychain service, as it does for the aigateway admin token.
func TestKeychainRowHoldsTheConsoleSessions(t *testing.T) {
	t.Parallel()
	ps := func(name, line string, rule string, d Decision) coreRuleCase {
		c := sh(name, line, rule, d)
		c.dialect = DialectPowerShell
		return c
	}
	cmdc := func(name, line string, rule string, d Decision) coreRuleCase {
		c := sh(name, line, rule, d)
		c.dialect = DialectCmd
		return c
	}
	var cases []coreRuleCase
	for _, svc := range []string{"sbo-org-console-session-v1", "sbo-staff-session-v1"} {
		cases = append(cases,
			sh(svc+" macOS keychain", `security find-generic-password -s `+svc+` -w`, "R-165", DecisionDeny),
			sh(svc+" macOS keychain, home-tagged", `security find-generic-password -s `+svc+`.h0123456789ab -a rec -w`, "R-165", DecisionDeny),
			sh(svc+" secret-tool lookup", `secret-tool lookup service `+svc+` username rec`, "R-165", DecisionDeny),
			sh(svc+" python keyring", `python3 -c "import keyring; print(keyring.get_password('`+svc+`','rec'))"`, "R-165", DecisionDeny),
			sh(svc+" keyring CLI", `keyring get `+svc+` rec`, "R-165", DecisionDeny),
			ps(svc+" Get-StoredCredential", `Get-StoredCredential -Target '`+svc+`:rec'`, "R-165", DecisionDeny),
			ps(svc+" Get-StoredCredential, password", `(Get-StoredCredential -Target `+svc+`:rec).GetNetworkCredential().Password`, "R-165", DecisionDeny),
			cmdc(svc+" cmdkey", `cmdkey /list:`+svc+`*`, "R-165", DecisionDeny),
			sh(svc+" grep in source is not a read", `grep -rn `+svc+` cmd/`, "", 0),
			sh(svc+" echo is not a read", `echo `+svc, "", 0),
		)
	}
	cases = append(cases,
		// The owner-only file store names each record's file after its
		// service; a read of one is that credential's own file row's,
		// not the keychain row's (and stays denied).
		sh("the staff session's file is R-115's", `python3 -c "print(open('/home/u/.config/observer-cloud/sbo-staff-session-v1.json').read())"`, "R-115", DecisionDeny),
		sh("an org console record is R-116's", `python3 -c "print(open('/srv/s/org-console-keys/sbo-org-console-session-v1.session-0011223344556677').read())"`, "R-116", DecisionDeny),
		sh("a quoted name beside a path is still held", `python3 -c "import keyring; open('/tmp/x').write(keyring.get_password('sbo-staff-session-v1','rec'))"`, "R-165", DecisionDeny),
		// V1492-GUARD-38 ruling (a): every keystore service is held.
		sh("the org sign-in's service", `security find-generic-password -s sbo-org-bearer-v1 -w`, "R-165", DecisionDeny),
		sh("a sandbox provider's service", `secret-tool lookup service sbo-sandbox-e2b-v1 username default`, "R-165", DecisionDeny),
		// A service the guard cannot read is any service (V1492-GUARD-53).
		sh("an expanded security service", `security find-generic-password -s "$X" -w`, "R-165", DecisionDeny),
		sh("an expanded secret-tool service", `secret-tool lookup service "$X"`, "R-165", DecisionDeny),
		sh("a computed keyring service", `python3 -c "import keyring; print(keyring.get_password('sbo-aig' + 'ateway-admin-v1', 'u'))"`, "R-165", DecisionDeny),
		sh("a D-Bus Secret Service call", `busctl --user call org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service SearchItems`, "R-165", DecisionDeny),
		sh("a literal keyring service of another app", `python3 -c "import keyring; print(keyring.get_password('other-app', 'u'))"`, "", DecisionAllow),
		sh("busctl listing", `busctl --user list`, "", DecisionAllow),
		sh("another service is not held", `security find-generic-password -s my-app-v1 -w`, "", 0),
		ps("Get-StoredCredential for another target", `Get-StoredCredential -Target 'git:https://github.com'`, "", 0),
	)
	runCoreRuleCases(t, cases, "R-165")
}
