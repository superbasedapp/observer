package boxexec_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/boxexec"
	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestLiveExecutor runs the executor against a real SandHold node. It is skipped
// unless SANDHOLD_LIVE_URL and SANDHOLD_LIVE_KEY are set (a test key on a
// development node; never a person's own key). SANDHOLD_LIVE_PROFILE names the
// profile the box starts from (default assess-scan).
//
//	SANDHOLD_LIVE_URL=https://node:48000 SANDHOLD_LIVE_KEY=... \
//	  go test ./internal/boxexec -run TestLiveExecutor -v
func TestLiveExecutor(t *testing.T) {
	node, key := os.Getenv("SANDHOLD_LIVE_URL"), os.Getenv("SANDHOLD_LIVE_KEY")
	if node == "" || key == "" {
		t.Skip("set SANDHOLD_LIVE_URL and SANDHOLD_LIVE_KEY to run against a live node")
	}
	profile := os.Getenv("SANDHOLD_LIVE_PROFILE")
	if profile == "" {
		profile = "assess-scan"
	}
	b, err := sandhold.NewBox(node, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	run := fmt.Sprintf("live-boxexec-%d", time.Now().Unix())
	info, err := b.Create(ctx, sandboxremote.BoxSpec{
		RunID: run, Labels: map[string]string{sandboxremote.LabelKey: run}, Template: profile,
		TimeoutSeconds: 600, Tier: vocab.TierNone, Isolation: vocab.ClassHWVM,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	t.Logf("box %s: %s", info.ID, info.Described)
	defer func() {
		dctx, dcancel := context.WithTimeout(context.Background(), time.Minute)
		defer dcancel()
		if err := b.Delete(dctx, info.ID); err != nil {
			t.Errorf("delete: %v", err)
		}
	}()
	ex := &boxexec.Executor{Box: b, ID: info.ID}

	t.Run("layout", func(t *testing.T) {
		out, code, err := ex.Output(ctx, []string{"/bin/sh", "-c", "id; pwd; echo HOME=$HOME; df -h / /tmp $HOME 2>&1 | head -8; free -m | head -2; nproc; ls -la / | head -30; which git tar sha256sum python3 node; git --version; ls -ld /workspace /home/* 2>&1 | head; cat /etc/os-release | head -2; echo $SHELL; ls -la /bin/sh"}, 8192)
		t.Logf("exit=%d err=%v\n%s", code, err, out)
	})
	t.Run("env_is_exactly_the_plan", func(t *testing.T) {
		f := ex.Exec(ctx, extrun.Plan{Path: "/usr/bin/env", Env: []string{"A=1", "PATH=/usr/bin"}, Dir: "/tmp", Limits: limits()})
		if f.StartErr != "" || f.ExitCode != 0 {
			t.Fatalf("%+v", f)
		}
		got := strings.Fields(string(f.Stdout))
		t.Logf("env: %v", got)
		for _, kv := range got {
			if !strings.HasPrefix(kv, "A=") && !strings.HasPrefix(kv, "PATH=") && !strings.HasPrefix(kv, boxexec.MarkerEnv+"=") {
				t.Errorf("unexpected variable in the program's environment: %s", kv)
			}
		}
	})
	t.Run("make_dirs_caps_and_exit_code", func(t *testing.T) {
		l := limits()
		l.MemoryBytes, l.FileBytes, l.CPU = 1<<30, 1<<20, 30*time.Second
		f := ex.Exec(ctx, extrun.Plan{Path: "/bin/sh", Args: []string{"-c", "ulimit -S -d; ulimit -S -f; ulimit -S -t; pwd; exit 3"}, Dir: "/tmp", MakeDirs: []string{"/tmp/w2/a b/c"}, Limits: l, Env: []string{"PATH=/usr/bin:/bin"}})
		t.Logf("%q %q exit=%d start=%q", f.Stdout, f.Stderr, f.ExitCode, f.StartErr)
		if f.StartErr != "" || f.ExitCode != 3 {
			t.Fatalf("%+v", f)
		}
		if !strings.Contains(string(f.Stdout), "1048576") {
			t.Errorf("the memory cap (1 GiB, in KiB) is not in force: %q", f.Stdout)
		}
	})
	t.Run("stdout_cap_kills", func(t *testing.T) {
		l := limits()
		l.StdoutBytes = 1 << 16
		f := ex.Exec(ctx, extrun.Plan{Path: "/usr/bin/yes", Dir: "/tmp", Limits: l, Env: []string{"PATH=/usr/bin:/bin"}})
		if f.KillReason != extrun.KillOutputCap || !f.StdoutTruncated {
			t.Fatalf("%+v", f.KillReason)
		}
		// The run was swept: nothing carrying yes is left.
		out, _, _ := ex.Output(ctx, []string{"/bin/sh", "-c", "pgrep -x yes | wc -l"}, 64)
		if n := strings.TrimSpace(string(out)); n != "0" {
			t.Errorf("%s yes processes left after the sweep", n)
		}
	})
	t.Run("wall_timeout_kills", func(t *testing.T) {
		l := limits()
		l.Wall = 4 * time.Second
		start := time.Now()
		f := ex.Exec(ctx, extrun.Plan{Path: "/bin/sleep", Args: []string{"120"}, Dir: "/tmp", Limits: l, Env: []string{"PATH=/usr/bin:/bin"}})
		if f.KillReason != extrun.KillTimeout {
			t.Fatalf("kill reason %q", f.KillReason)
		}
		if d := time.Since(start); d > 40*time.Second {
			t.Errorf("took %s", d)
		}
		out, _, _ := ex.Output(ctx, []string{"/bin/sh", "-c", "pgrep -x sleep | wc -l"}, 64)
		if n := strings.TrimSpace(string(out)); n != "0" {
			t.Errorf("%s sleep processes left after the sweep", n)
		}
	})
	t.Run("stdin", func(t *testing.T) {
		f := ex.Exec(ctx, extrun.Plan{Path: "/bin/cat", Dir: "/tmp", Stdin: []byte("hello\x00\xffworld"), Limits: limits(), Env: []string{"PATH=/usr/bin:/bin"}})
		if f.StartErr != "" || !bytes.Equal(f.Stdout, []byte("hello\x00\xffworld")) {
			t.Fatalf("%+v %q", f.StartErr, f.Stdout)
		}
	})
	t.Run("upload_and_hash", func(t *testing.T) {
		body := bytes.Repeat([]byte("0123456789abcdef"), 1024)
		sum := sha256hex(body)
		err := boxexec.Upload(ctx, ex, []boxexec.Tool{{BoxPath: "/tmp/w2/tool", Digest: sum, Size: int64(len(body)), Mode: 0o755, Open: opener(body)}})
		if err != nil {
			t.Fatal(err)
		}
		err = boxexec.Upload(ctx, ex, []boxexec.Tool{{BoxPath: "/tmp/w2/tool2", Digest: strings.Repeat("0", 64), Size: int64(len(body)), Mode: 0o755, Open: opener(body)}})
		if err == nil {
			t.Fatal("a wrong digest was not refused")
		}
	})
}

func limits() extrun.Limits { return extrun.Limits{Wall: time.Minute} }
