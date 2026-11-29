//go:build !sbo_omit_security && sbo_omit_terminals

package main

// llmrtStartToken is the stand-in of a build without the terminals component,
// whose caller-identity packages are not linked: there is no process start token,
// so the LLM red team's run record cannot tell another process's live run from a
// dead one and reads it as gone (one run per process still holds).
func llmrtStartToken(int) (string, bool) { return "", false }
