//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import "time"

// terminal_sandbox_hosted_killgrace_linux.go gives a hosted run's terminal
// the kill grace its helper's teardown needs. A hosted helper (`observer
// sandbox-hosted-host`) is the terminal's launcher, so it runs in the
// process group the terminal's close signals: termsession's default 2 s
// between SIGTERM and SIGKILL would cut its teardown (the transcript and
// staged-diff pulls, the in-box database export, then the box's delete)
// short and leave the box billed until the vendor's own timeout. Every
// other terminal keeps the default.
//
// The teardown runs in that helper process itself (and a re-adoption's in
// `observer sandbox hosted adopt`, likewise the terminal's leader), never in
// a process of its own, so it has finished once the terminal's Wait
// returns: a Close after that signals only what is left of the group
// (termsession's orphan rule, round 3), never the teardown. The box's PTY
// keeper runs in the box, in its own session (guestKeeperProcAttr).

// hostedKillGraceSlack is the time the grace adds to the teardown's own
// deadlines (the record writes and the ledger settle around them).
const hostedKillGraceSlack = 30 * time.Second

func init() { sandboxKillGraces = append(sandboxKillGraces, hostedKillGrace) }

// hostedKillGrace is the kill grace of a hosted helper's wrap argv, or of a
// re-adoption's terminal (`observer sandbox hosted adopt <run>`, which runs
// the same teardown when its terminal closes): the sum of the teardown's
// bounded steps plus slack (termsession caps it at its MaxKillGrace). Any
// other argv is not the hosted driver's.
func hostedKillGrace(argv []string) (time.Duration, bool) {
	helper := len(argv) >= 2 && argv[1] == hostedHostVerb
	adopt := len(argv) >= 4 && argv[1] == "sandbox" && argv[2] == "hosted" && argv[3] == "adopt"
	if !helper && !adopt {
		return 0, false
	}
	return hostedTeardownPullTimeout + hostedTeardownExportTimeout + hostedTeardownDeleteTimeout + hostedKillGraceSlack, true
}
