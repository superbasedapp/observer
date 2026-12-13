package policy

import "testing"

// TestKeychainRowReadsByRecordAndInBulk pins review R5-M2 and R5-S3
// (v1.49.2 lane GUARD round 6): the R-165 keychain row holds a read of an
// Observer keychain record named by its account (a console session's
// "session-<16 hex>" or the aigateway admin token's "org-api-token"), a
// read that names no service at all (a bulk dump or a target-less
// lookup, which returns every record the person keeps, Observer's
// included), and the keyring CLI run through a package runner, while a
// read naming another application's service, a metadata-only listing and
// a mere mention of a record name stay allowed.
func TestKeychainRowReadsByRecordAndInBulk(t *testing.T) {
	t.Parallel()
	ps := func(name, line string, rule string, d Decision) coreRuleCase {
		c := sh(name, line, rule, d)
		c.dialect = DialectPowerShell
		return c
	}
	const rec = "session-0123456789abcdef"
	cases := []coreRuleCase{
		// R5-M2: by account name.
		sh("macOS keychain by a session account", `security find-generic-password -a `+rec+` -w`, "R-165", DecisionDeny),
		sh("macOS keychain by a session account and kind", `security find-generic-password -a `+rec+` -D "application password" -w`, "R-165", DecisionDeny),
		sh("macOS keychain by the token account", `security find-generic-password -a org-api-token -w`, "R-165", DecisionDeny),
		sh("macOS keychain, an account beside another service", `security find-generic-password -s other-v1 -a `+rec+` -w`, "R-165", DecisionDeny),
		sh("secret-tool lookup by a session username", `secret-tool lookup username `+rec, "R-165", DecisionDeny),
		sh("secret-tool lookup by the token username", `secret-tool lookup username org-api-token`, "R-165", DecisionDeny),
		sh("secret-tool search by a session username", `secret-tool search --all --unlock username `+rec, "R-165", DecisionDeny),
		ps("Get-StoredCredential by a session target", `Get-StoredCredential -Target '`+rec+`'`, "R-165", DecisionDeny),
		// R5-S3: reads naming no service.
		sh("macOS keychain with no service", `security find-generic-password -w`, "R-165", DecisionDeny),
		sh("a keychain dump with secrets", `security dump-keychain -d`, "R-165", DecisionDeny),
		sh("a keychain dump with secrets, one keychain", `security dump-keychain -d login.keychain`, "R-165", DecisionDeny),
		sh("a keychain dump with secrets, flags together", `security dump-keychain -ad`, "R-165", DecisionDeny),
		sh("secret-tool search every item", `secret-tool search --all --unlock xdg:schema org.freedesktop.Secret.Generic`, "R-165", DecisionDeny),
		sh("secret-tool lookup with no service", `secret-tool lookup application observer`, "R-165", DecisionDeny),
		ps("Get-StoredCredential with no target", `Get-StoredCredential -AsCredentialObject`, "R-165", DecisionDeny),
		ps("bare Get-StoredCredential", `Get-StoredCredential`, "R-165", DecisionDeny),
		// R5-S3: the keyring CLI through a package runner.
		sh("uvx keyring", `uvx keyring get sbo-staff-session-v1 `+rec, "R-165", DecisionDeny),
		sh("pipx run keyring", `pipx run keyring get sbo-org-console-session-v1 x`, "R-165", DecisionDeny),
		sh("uv tool run keyring", `uv tool run keyring get sbo-aigateway-admin-v1 org-api-token`, "R-165", DecisionDeny),
		sh("a runner with a session record of another service", `uvx keyring get other-v1 `+rec, "R-165", DecisionDeny),

		// Allowed.
		sh("another service by name", `security find-generic-password -s com.example.app -w`, "", 0),
		sh("another service and account", `security find-generic-password -s other-v1 -a alice -w`, "", 0),
		sh("secret-tool lookup of another service", `secret-tool lookup service other-v1 username alice`, "", 0),
		sh("secret-tool search of another service", `secret-tool search service other-v1`, "", 0),
		sh("a keychain dump without secrets", `security dump-keychain`, "", 0),
		sh("listing keychains", `security list-keychains`, "", 0),
		sh("storing another service's secret", `secret-tool store --label x service other-v1 username a`, "", 0),
		ps("Get-StoredCredential of another target", `Get-StoredCredential -Target 'git:https://github.com'`, "", 0),
		sh("python keyring of another service", `python3 -c "import keyring; print(keyring.get_password('other-v1','alice'))"`, "", 0),
		sh("uvx keyring of another service", `uvx keyring get other-v1 alice`, "", 0),
		sh("grep for a record name", `grep -rn `+rec+` cmd/`, "", 0),
		sh("echo of a record name", `echo `+rec, "", 0),
		sh("a record name as part of a longer word", `security find-generic-password -s other-v1 -a my-session-0123456789abcdef0 -w`, "", 0),
		// A read of a record's own file stays its file row's.
		sh("the staff session file is R-115's", `cat /home/u/.observer/sbo-staff-session-v1.`+rec, "R-115", DecisionDeny),
	}
	runCoreRuleCases(t, cases, "R-165")
}
