package policy

import "testing"

// TestKeychainOptionsReadGetoptStyle pins review R6-M1 and R6-S4 (v1.49.2
// lane GUARD round 7). security(1) and kwallet-query take an option's
// value attached to its letter, so `-asession-<hex>`, `-gasession-<hex>`
// and `-rsession-<hex>` name the record as the spaced forms do;
// security's options are read the way its getopt reads them, so the s of
// `session` is not -s, a prompt before the subcommand is skipped, and an
// -s after an operand is not read. `security -i` and security with no
// command read their commands from input, so they are judged as reads
// that name no service. Another application's item still passes.
func TestKeychainOptionsReadGetoptStyle(t *testing.T) {
	t.Parallel()
	const rec = "session-0011223344556677"
	sh := func(name, line, rule string, d Decision) stmtCase {
		return stmtCase{name, DialectPosix, line, rule, d}
	}
	deny, allow := DecisionDeny, DecisionAllow
	runStmtCases(t, []stmtCase{
		// R6-M1: the record attached to its option.
		sh("-a attached", `security find-generic-password -a`+rec+` -w`, "R-165", deny),
		sh("-a ending a cluster", `security find-generic-password -ga`+rec, "R-165", deny),
		sh("-a attached after -w", `security find-generic-password -w -a`+rec, "R-165", deny),
		sh("-a attached, double quoted", `security find-generic-password -a"`+rec+`" -w`, "R-165", deny),
		sh("-a attached, single quoted", `security find-generic-password -a'`+rec+`' -w`, "R-165", deny),
		sh("-a attached beside a service", `security find-generic-password -s x -a`+rec, "R-165", deny),
		sh("internet password, -a attached", `security find-internet-password -a`+rec, "R-165", deny),
		sh("admin token record attached", `security find-generic-password -aorg-api-token -w`, "R-165", deny),
		sh("admin token record beside a service", `security find-generic-password -s x -aorg-api-token -w`, "R-165", deny),
		sh("kwallet -r attached", `kwallet-query -r`+rec+` kdewallet`, "R-165", deny),
		sh("kwallet -r attached after -f", `kwallet-query -f Passwords -r`+rec+` kdewallet`, "R-165", deny),
		sh("kwallet long option", `kwallet-query --read-password=`+rec+` kdewallet`, "R-165", deny),
		sh("kwallet -r after the wallet", `kwallet-query kdewallet -r `+rec, "R-165", deny),
		sh("spaced, as before", `security find-generic-password -a `+rec+` -w`, "R-165", deny),
		// getopt: the subcommand follows the prompt; an option after an
		// operand is not an option.
		sh("prompt before the subcommand", `security -p x find-generic-password -a me -w`, "R-165", deny),
		sh("-s after an operand", `security find-generic-password login.keychain -s other -w`, "R-165", deny),
		sh("empty service", `security find-generic-password -s '' -a me -w`, "R-165", deny),
		// R6-S4: commands from input.
		sh("-i from a pipe", `echo 'find-generic-password -s sbo-staff-session-v1 -w' | security -i`, "R-165", deny),
		sh("-i dump from a pipe", `printf 'dump-keychain -d\n' | security -i`, "R-165", deny),
		sh("-i from a file", `security -i < cmds.txt`, "R-165", deny),
		sh("no command", `security`, "R-165", deny),
		sh("no command, quiet", `security -q`, "R-165", deny),
		sh("-i in a cluster of globals", `security -v -i`, "R-165", deny),
		sh("dump with secrets", `security dump-keychain -d`, "R-165", deny),
		sh("dump with secrets, two flags", `security dump-keychain -r -d`, "R-165", deny),
		// Another application's items, and words that only look alike.
		sh("another service", `security find-generic-password -s other-app -a me -w`, "", allow),
		sh("another service attached", `security find-generic-password -sother-app -w`, "", allow),
		sh("-a's value is the next word", `security find-generic-password -ga me -s other-app`, "", allow),
		// The internet-password commands' -j (comment) takes a value too.
		sh("internet password -j takes a value", `security find-internet-password -jasession-x -s other-app`, "", allow),
		sh("-s ending a cluster", `security find-generic-password -gs other-app`, "", allow),
		sh("prompt, then another service", `security -p prompt find-generic-password -s other-app -w`, "", allow),
		sh("not a record", `security find-generic-password -s other -asession-x -w`, "", allow),
		sh("not a record, spaced", `security find-generic-password -s other -a sessions -w`, "", allow),
		sh("longer than a record", `security find-generic-password -s other -asessions-0011223344556677 -w`, "", allow),
		sh("list keychains", `security list-keychains`, "", allow),
		sh("help flag", `security -h`, "", allow),
		sh("help command", `security help`, "", allow),
		sh("dump without secrets", `security dump-keychain`, "", allow),
		sh("dump of access lists", `security dump-keychain -a`, "", allow),
		sh("kwallet, another entry", `kwallet-query -r other-entry kdewallet`, "", allow),
		sh("kwallet list", `kwallet-query -l kdewallet`, "", allow),
		sh("kwallet list a folder", `kwallet-query -f Passwords -l kdewallet`, "", allow),
		sh("not a keychain CLI", `grep -r -a`+rec+` .`, "", allow),
	})
}
