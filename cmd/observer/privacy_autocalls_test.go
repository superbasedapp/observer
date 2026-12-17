package main

import (
	"fmt"
	"strings"
	"testing"
)

// privacyAllCallsHelp and privacyAllCallsClosing are the help's consent
// paragraph and the closing paragraph with all four automatic calls in the
// build, byte for byte as they were before the count followed the build.
const (
	privacyAllCallsHelp = `Your session content (prompts, code, responses, file contents) never leaves
this machine on this product's behalf without your explicit consent. Four
automatic background requests run on a default install. Three carry none of
your data: the pricing feed fetch of the public model price table (once at
daemon start, then daily; not where an organization supplies the prices - see
the "pricing feed" row), the package list download while package checks are
on (every 6 hours; see "Package list downloads" under "Every network lane")
and the TLS pre-warm HEAD requests the proxy fires at startup against
[proxy].prewarm_targets (see the "TLS pre-warm" row). The fourth is usage
telemetry at the content-free baseline tier, on by default on a machine not
signed in to SuperBased Cloud, after a one-time notice: event names, counts,
sizes and timings about every 15 minutes, never prompt or output text, code,
file paths or commands (see the "usage telemetry" row; 'observer telemetry
consent off' turns it off).`
	privacyAllCallsClosing = `Four automatic calls run by default, none carrying session content: the
pricing feed fetch, the package list download, the TLS pre-warm HEAD
requests and content-free usage telemetry above (on a machine not signed
in to SuperBased Cloud, after a one-time notice; 'observer telemetry
consent off' turns it off). Everything else needs an explicit opt-in or
your own tool's request.
`
)

// TestPrivacyAutomaticCallsEveryBuild plays every build the four automatic
// calls can make (each compiled in or out): the help and the closing
// paragraph count and name only the calls the build has, say plainly when
// it has no usage telemetry and then name no `observer telemetry` command,
// keep each paragraph within its width, and keep today's words byte for byte
// when all four are in.
func TestPrivacyAutomaticCallsEveryBuild(t *testing.T) {
	counts := []string{"No", "One", "Two", "Three", "Four"}
	if len(privacyAutomaticCalls) >= len(counts) || len(privacyAutomaticCalls) >= len(privacyCountWords) {
		t.Fatalf("%d automatic calls: add their count words", len(privacyAutomaticCalls))
	}
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	for mask := 0; mask < 1<<len(privacyAutomaticCalls); mask++ {
		calls := append([]privacyAutomaticCall(nil), privacyAutomaticCalls...)
		n, usageIn := 0, false
		for i := range calls {
			in := mask&(1<<i) != 0
			calls[i].inBuild = func() bool { return in }
			if in {
				n++
				usageIn = usageIn || calls[i].usage
			}
		}
		t.Run(fmt.Sprintf("%0*b", len(calls), mask), func(t *testing.T) {
			help, closing := privacyConsentParagraph(calls), privacyAutomaticClosing(calls)
			fh, fc := flat(help), flat(closing)
			if !strings.HasPrefix(fh, flat(privacyConsentPromise)+" "+counts[n]+" automatic background request") {
				t.Errorf("help does not count %d: %q", n, fh)
			}
			if !strings.HasPrefix(fc, counts[n]+" automatic call") {
				t.Errorf("closing does not count %d: %q", n, fc)
			}
			for i, c := range calls {
				in := mask&(1<<i) != 0
				if strings.Contains(fh, flat(c.long)) != in {
					t.Errorf("help names %q = %v, want %v: %q", c.short, !in, in, fh)
				}
				if strings.Contains(fc, c.short) != in {
					t.Errorf("closing names %q = %v, want %v: %q", c.short, !in, in, fc)
				}
			}
			if strings.Contains(fh, flat(privacyNoTelemetryHelp)) == usageIn || strings.Contains(fc, privacyNoTelemetryClosing) == usageIn {
				t.Errorf("says it has no usage telemetry = %v, want %v:\n%s\n%s", usageIn, !usageIn, help, closing)
			}
			if !usageIn && (strings.Contains(help, "observer telemetry") || strings.Contains(closing, "observer telemetry")) {
				t.Errorf("a build without telemetry names an `observer telemetry` command:\n%s\n%s", help, closing)
			}
			for _, p := range []struct {
				text  string
				width int
			}{{help, privacyHelpWidth}, {closing, privacyClosingWidth}} {
				for _, line := range strings.Split(strings.TrimSuffix(p.text, "\n"), "\n") {
					if len(line) > p.width {
						t.Errorf("line over %d columns: %q", p.width, line)
					}
				}
			}
			lower := strings.ToLower(help + " " + closing)
			for _, banned := range []string{"no telemetry", "no automatic phone-home", "the one automatic call"} {
				if strings.Contains(lower, banned) {
					t.Errorf("carries the retired claim %q", banned)
				}
			}
			if n == len(calls) {
				if help != privacyAllCallsHelp {
					t.Errorf("help with every call changed:\n%s\nwant:\n%s", help, privacyAllCallsHelp)
				}
				if closing != privacyAllCallsClosing {
					t.Errorf("closing with every call changed:\n%s\nwant:\n%s", closing, privacyAllCallsClosing)
				}
			}
		})
	}
}
