package e2b

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// TestProcessStreamEndWithoutEndEvent (reattach review round 2, item 6): a
// stream that ends cleanly with no process end event is an error, never a
// zero exit, so a re-adoption cannot read it as the agent's end; a process
// whose end event came still reports its own exit code.
func TestProcessStreamEndWithoutEndEvent(t *testing.T) {
	f := newFakeE2B(t)
	c := f.client(t)
	ctx := context.Background()
	info, err := c.Create(ctx, sandboxremote.BoxSpec{RunID: "r", TimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd     string
		code    int
		wantErr bool
	}{
		{"noend", -1, true},
		{"true", 0, false},
	} {
		p, err := c.Exec(ctx, info.ID, sandboxremote.ExecSpec{Argv: []string{tc.cmd}})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(p)
		code, err := p.Wait(ctx)
		_ = p.Close()
		if code != tc.code || (err != nil) != tc.wantErr {
			t.Fatalf("%s: code %d err %v", tc.cmd, code, err)
		}
		if tc.wantErr && !strings.Contains(err.Error(), "without the process's end event") {
			t.Fatalf("%s: %v", tc.cmd, err)
		}
	}
}
