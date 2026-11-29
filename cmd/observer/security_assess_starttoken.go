//go:build !sbo_omit_security && !sbo_omit_terminals

package main

import "github.com/marmutapp/superbased-observer/internal/peerproc"

// llmrtStartToken names this start of process pid (its start time), so the LLM
// red team's run record can tell a live owner from a dead one or a recycled
// process id (lane W3-SECASSESS-LLMRT, fix item 5). It is the one place the
// module reaches internal/peerproc, which belongs to the terminals component: a
// build without terminals uses security_assess_starttoken_omit.go instead, and
// the record then takes another process's run for gone.
func llmrtStartToken(pid int) (string, bool) { return peerproc.StartToken(pid) }
