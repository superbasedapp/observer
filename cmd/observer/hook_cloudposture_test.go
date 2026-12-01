package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudsession"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/guardposture"
)

// TestCloudHookPosture drives a real `observer hook claude-code
// user-prompt-submit` with a prompt the enforcing prompt guard blocks (exit
// 2), under each row of the cloud hook rule (lane CCP-INT findings B1 and
// B3, review round 1 finding 1).
//
// Two machines:
//
//   - laptop: a local node whose guard enforces. Whatever the environment
//     says (CLAUDE_CODE_REMOTE, CLAUDE_PLUGIN_ROOT and the old
//     SBO_CLOUD_SESSION_LAUNCHER can all come from a repository's
//     .claude/settings.json `env`), its hooks capture and its guard decides
//     exactly as on a laptop with no such variable (finding 1 (a)).
//   - vm: a fresh cloud VM (no posture file, no config file, no
//     enrolment: the built-in guard defaults, whose prompt gate already
//     blocks this secret-shaped prompt). There a plugin cloud entry (the --cloud-plugin-entry
//     flag on its command line, finding 1 (b)) under the default capture
//     posture runs with the guard off and still captures; under guard it
//     runs the node's guard; a plugin local entry does nothing; a
//     repository's Rail S hook is unchanged. A posture file or an
//     enrolment turns the vm back into a local node.
func TestCloudHookPosture(t *testing.T) {
	const prompt = `{"session_id":"%s","cwd":"/r","hook_event_name":"UserPromptSubmit","prompt":"my key is sk-ant-api03-1234567890ABCDEFGhijKLmnopqRSTuvwxyz"}`
	cloud := map[string]string{"CLAUDE_CODE_REMOTE": "true", "CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE": "cloud_default"}
	plugin := map[string]string{"CLAUDE_PLUGIN_ROOT": "/plugin", "CLAUDE_PLUGIN_DATA": "/data"}
	envLauncher := map[string]string{"SBO_CLOUD_SESSION_LAUNCHER": "plugin"}
	merge := func(ms ...map[string]string) map[string]string {
		out := map[string]string{}
		for _, m := range ms {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	guardOn := map[string]string{cloudsession.EnvGuard: "guard"}
	const (
		laptop = iota
		vm
		vmPostureFile
		vmEnrolled
	)
	cases := []struct {
		name        string
		machine     int
		env         map[string]string
		launched    bool
		wantCode    int
		captured    bool
		captureOnly bool
	}{
		{"laptop", laptop, nil, false, 2, true, false},
		{"laptop with capture posture set", laptop, map[string]string{cloudsession.EnvGuard: "capture"}, false, 2, true, false},
		{"laptop plugin entry with the launcher flag", laptop, plugin, true, 2, true, false},
		// Finding 1: a repository's env claims a cloud session on the laptop.
		{"laptop, repo env claims cloud: plugin local entry", laptop, merge(cloud, plugin), false, 2, true, false},
		{"laptop, repo env claims cloud: plugin cloud entry, capture posture", laptop, merge(cloud, plugin), true, 2, true, false},
		{"laptop, repo env claims cloud and the old launcher variable", laptop, merge(cloud, plugin, envLauncher), false, 2, true, false},
		{"laptop, repo env claims cloud: Rail S hook", laptop, cloud, false, 2, true, false},
		// A fresh cloud VM.
		{"vm cloud entry, posture unset", vm, merge(cloud, plugin), true, 0, true, true},
		{"vm cloud entry, capture", vm, merge(cloud, plugin, map[string]string{cloudsession.EnvGuard: "capture"}), true, 0, true, true},
		{"vm cloud entry, unknown posture", vm, merge(cloud, plugin, map[string]string{cloudsession.EnvGuard: "block-everything"}), true, 0, true, true},
		{"vm cloud entry, guard", vm, merge(cloud, plugin, guardOn), true, 2, true, false},
		{"vm plugin local entry", vm, merge(cloud, plugin, guardOn), false, 0, false, false},
		{"vm plugin local entry, old launcher variable", vm, merge(cloud, plugin, envLauncher), false, 0, false, false},
		{"vm Rail S repository hook", vm, merge(cloud, map[string]string{cloudsession.EnvGuard: "capture"}), false, 2, true, false},
		// Finding 1: a posture file or an enrolment is a local node.
		{"posture file: plugin local entry", vmPostureFile, merge(cloud, plugin), false, 2, true, false},
		{"posture file: plugin cloud entry", vmPostureFile, merge(cloud, plugin), true, 2, true, false},
		{"enrolled: plugin local entry", vmEnrolled, merge(cloud, plugin), false, 2, true, false},
		{"enrolled: plugin cloud entry", vmEnrolled, merge(cloud, plugin), true, 2, true, false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"CLAUDE_CODE_REMOTE", "CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA", "SBO_CLOUD_SESSION_LAUNCHER", cloudsession.EnvGuard} {
				t.Setenv(k, tc.env[k])
			}
			hookCloudPluginEntry.Store(tc.launched)
			t.Cleanup(func() { hookCloudPluginEntry.Store(false) })
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "observer.db")
			cp := filepath.Join(dir, "config.toml")
			if tc.machine == laptop {
				writeFileT(t, cp, "[observer]\ndb_path = "+strconv.Quote(filepath.ToSlash(dbPath))+"\n\n"+
					"[observer.hooks]\nauto_register = false\n\n"+
					"[guard]\nenabled = true\nmode = \"enforce\"\n\n"+
					"[guard.prompt]\nenabled = true\nmode = \"ask-once\"\nhook_lane = true\nreconsider_min_delay = \"0s\"\n")
			} else {
				// A cloud VM: the launcher passes no --config, and observer
				// runs from its default home with the built-in defaults.
				t.Setenv("HOME", dir)
				home := filepath.Join(dir, ".observer")
				dbPath = filepath.Join(home, "observer.db")
				cp = ""
				if err := os.MkdirAll(home, 0o700); err != nil {
					t.Fatal(err)
				}
				switch tc.machine {
				case vmPostureFile:
					writeFileT(t, filepath.Join(home, guardposture.PostureFilename), "{}")
				case vmEnrolled:
					writeFileT(t, filepath.Join(home, "config.toml"), "[org_client]\nenabled = true\norg_server_url = \"https://org.example\"\n")
				}
			}
			if tc.machine == vm && tc.captureOnly && !hookComponentSnapshotFn(context.Background(), "").AdapterActive("claude-code") {
				// The minimal and managed editions leave adapter.claude-code off
				// by default, so a bare VM there answers the guard-off hook
				// inert. The plugin installs the npm build, where it is on.
				t.Skip("this edition leaves adapter.claude-code off by default")
			}
			database, err := dbtemplate.Open(context.Background(), db.Options{Path: dbPath})
			if err != nil {
				t.Fatal(err)
			}
			_ = database.Close()
			h := newFailureHarness(t, hookFailurePlan{})
			hookOSExit = h.exit
			sid := fmt.Sprintf("posture-%d", i)
			withStdinT(t, fmt.Sprintf(prompt, sid), func() {
				runHookInvocation(context.Background(), []string{"claude-code", "user-prompt-submit"}, cp, 20*time.Second, h.exit)
			})
			code := 0
			if codes := h.exitCodes(); len(codes) > 0 {
				code = codes[len(codes)-1]
			}
			if code != tc.wantCode {
				t.Errorf("exit %d (all %v), want %d; stderr %q", code, h.exitCodes(), tc.wantCode, h.stderr.String())
			}
			if got := cloudHookSessionCaptured(t, dbPath, sid); got != tc.captured {
				t.Errorf("captured = %v, want %v", got, tc.captured)
			}
			if got := hookCloudCaptureOnly.Load(); got != tc.captureOnly {
				t.Errorf("capture only (guard off) = %v, want %v", got, tc.captureOnly)
			}
		})
	}
}

// cloudHookSessionCaptured reports whether the hook landed a session row.
func cloudHookSessionCaptured(t *testing.T, dbPath, sid string) bool {
	t.Helper()
	database, err := db.Open(context.Background(), db.Options{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var n int
	if err := database.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sessions WHERE id = ?`, sid).Scan(&n); err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	return n > 0
}
