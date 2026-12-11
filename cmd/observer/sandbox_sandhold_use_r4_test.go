//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"os"
	"strings"
	"testing"
)

// TestSandholdUseUndoKeepsACommentedHeader (round 4, NIT 1): a comment the
// person adds on the [terminal.sandbox] line Use SandHold wrote makes the
// header theirs: Stop using SandHold takes its keys back out and leaves
// the header and its comment. A header line left as written still goes
// (TestSandholdUseUndoByteForByte). The line Use SandHold wrote is kept
// across a second Use, so a comment added before it is still honoured.
func TestSandholdUseUndoKeepsACommentedHeader(t *testing.T) {
	const orig = "[observer]\nlog_level = \"warn\"\n"
	for _, reuse := range []bool{false, true} {
		name := "one use"
		if reuse {
			name = "a second use after the comment"
		}
		t.Run(name, func(t *testing.T) {
			cfgPath, obs, _ := sandholdUseEnv(t)
			sandholdUseWrite(t, cfgPath, orig)
			io := sandholdUseTestIO(cfgPath, nil)
			sandholdUseRun(t, cfgPath, obs, io)
			mid, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			edited := strings.Replace(string(mid), "[terminal.sandbox]\n", "[terminal.sandbox] # I keep this\n", 1)
			if edited == string(mid) {
				t.Fatalf("no [terminal.sandbox] line to comment:\n%s", mid)
			}
			if reuse {
				// The person also turns sandboxed launches off by hand, so
				// the second Use has a key to write and refreshes the record.
				edited = strings.Replace(edited, "enabled = true", "enabled = false", 1)
			}
			sandholdUseWrite(t, cfgPath, edited)
			if reuse {
				sandholdUseRun(t, cfgPath, obs, io)
			}
			if v := sandholdUseStop(t, cfgPath, obs, io); v.CanUndo {
				t.Fatalf("after undo: %+v", v)
			}
			got, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			want := orig + "\n[terminal.sandbox] # I keep this\n"
			if reuse {
				// enabled was the person's before the second Use: its own
				// line comes back.
				want = orig + "\n[terminal.sandbox] # I keep this\nenabled = false\n"
			}
			if string(got) != want {
				t.Fatalf("undo:\nwant %q\ngot  %q", want, got)
			}
		})
	}
}
