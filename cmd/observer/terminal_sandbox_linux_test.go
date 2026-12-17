//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/termsvc"
)

// bwrapUsableForTest reports whether bwrap resolves AND its user-namespace
// canary passes on this host — the same gate the runtime's Probe applies. The
// integration test t.Skip's unless both hold, so it never fails on a CI box
// without unprivileged user namespaces.
func bwrapUsableForTest(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap not on PATH - skipping sandbox integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, path,
		"--ro-bind", "/", "/", "--tmpfs", "/tmp", "--die-with-parent", "--", "true").Run(); err != nil {
		t.Skipf("bwrap user-namespace canary failed (%v) - skipping sandbox integration test", err)
	}
	return path
}

// prepLiveWrapArgv builds a real sandboxRuntime over temp dirs and runs Prepare
// for a live-source claude-code workspace, returning the composed WrapArgv plus
// the temp home / workspace / observer dirs the assertions bind-check.
func prepLiveWrapArgv(t *testing.T) (wrap []string, home, workspace, observerDir string) {
	t.Helper()
	return prepLiveWrapArgvTier(t, "host", 0, nil)
}

// prepLiveWrapArgvTier is prepLiveWrapArgv for an explicit network tier: the
// runtime forwards proxyPort (0 keeps the default) and seed runs over the
// temp home/workspace/observer dirs before Prepare, so a test can plant the
// protected files the overlays must cover.
func prepLiveWrapArgvTier(t *testing.T, egress string, proxyPort int, seed func(home, workspace, observerDir string)) (wrap []string, home, workspace, observerDir string) {
	t.Helper()
	return prepLiveWrapArgvCfg(t, config.TerminalSandboxConfig{Enabled: true, HomeMode: "tmpfs", Egress: egress}, proxyPort, seed)
}

// prepLiveWrapArgvCfg is prepLiveWrapArgvTier for a full [terminal.sandbox]
// block (extra binds, allow-lists).
func prepLiveWrapArgvCfg(t *testing.T, cfg config.TerminalSandboxConfig, proxyPort int, seed func(home, workspace, observerDir string)) (wrap []string, home, workspace, observerDir string) {
	t.Helper()
	res, _, home, workspace, observerDir := prepLiveRun(t, cfg, proxyPort, "", seed)
	return res.WrapArgv, home, workspace, observerDir
}

// prepLiveRun is prepLiveWrapArgvCfg's body: it also returns the Prepare
// result and the runtime, and takes the run's narrowing (the security
// assessments' own-box tier, F8; "" is a launch exactly as before).
func prepLiveRun(t *testing.T, cfg config.TerminalSandboxConfig, proxyPort int, narrow string, seed func(home, workspace, observerDir string)) (res termsvc.PrepareResult, rt *sandboxRuntime, home, workspace, observerDir string) {
	t.Helper()

	home = t.TempDir()
	// Plant a credential that must be BLINDED by the home tmpfs.
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "secret"), []byte("TOPSECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	observerDir = t.TempDir()
	workspace = t.TempDir()
	if seed != nil {
		seed(home, workspace, observerDir)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rt, err = newSandboxRuntime(cfg, nil, observerDir, exe, nil)
	if err != nil {
		t.Fatalf("newSandboxRuntime: %v", err)
	}
	if proxyPort > 0 {
		rt.proxyPort = proxyPort
		// A test that runs a proxy listener stands for a node that serves
		// the proxy (applyDaemonConfig's fact); without it every launch
		// computed unrouted and the A1 provider-block test could never see
		// the block (found in lane sbx-p2, the first lane with bwrap here).
		rt.proxyServing = true
	}

	res, err = rt.Prepare(context.Background(), termsvc.PrepareRequest{
		Tool:            "claude-code",
		ProjectRoot:     workspace,
		WorkspaceSource: "live",
		NarrowTier:      narrow,
	})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if res.Dir != workspace {
		t.Fatalf("live Dir = %q, want the project root %q", res.Dir, workspace)
	}
	if len(res.WrapArgv) < 3 {
		t.Fatalf("WrapArgv too short: %v", res.WrapArgv)
	}
	if res.WrapArgv[len(res.WrapArgv)-1] != "--" {
		t.Fatalf("WrapArgv must end in \"--\", got %v", res.WrapArgv)
	}
	// The runtime canonicalizes the observer dir via EvalSymlinks; mirror that
	// so the bind-writability assertion targets the same path bwrap bound.
	observerDir = rt.observerDir
	return res, rt, home, workspace, observerDir
}

// TestBwrapIntegrationBoundary is the plan §8 integration list, run for real on
// a host with a working bwrap: it wraps `bash -c <asserts>` in the Prepare-
// produced WrapArgv and checks the whole isolation contract at once — /usr
// read-only, the workspace + observer dir writable, the planted ~/.ssh/secret
// blinded by the home tmpfs, an inherited fd 3 surviving the exec, and a
// parent-opened 127.0.0.1 listener reachable inside (the shared-netns proof,
// which is exactly why egress = "host" is not the default: SR27-SBX-1).
func TestBwrapIntegrationBoundary(t *testing.T) {
	bwrapUsableForTest(t)
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not on PATH (needed for /dev/tcp) - skipping")
	}

	wrap, home, workspace, observerDir := prepLiveWrapArgv(t)

	// Parent-opened loopback listener: reachable inside iff the sandbox shares
	// the host network namespace (we deliberately do NOT --unshare-net).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_, _ = conn.Write([]byte("PONG"))
			_ = conn.Close()
		}
	}()

	// The fd-3 OOB survival marker (D4): a file we hand the child at fd 3.
	fd3 := filepath.Join(t.TempDir(), "fd3")
	if err := os.WriteFile(fd3, []byte("FD3_MARKER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd3f, err := os.Open(fd3)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fd3f.Close() }()

	script := fmt.Sprintf(
		`
read -r line <&3 || exit 11
[ "$line" = "FD3_MARKER" ] || exit 12
if touch /usr/.sbtest 2>/dev/null; then rm -f /usr/.sbtest; exit 13; fi
touch %q || exit 14
touch %q || exit 15
[ ! -e "$HOME/.ssh/secret" ] || exit 16
exec 4<>/dev/tcp/127.0.0.1/%d || exit 17
printf PING >&4 || exit 18
echo BOUNDARY_OK
`,
		filepath.Join(workspace, ".wtest"),
		filepath.Join(observerDir, ".otest"),
		port,
	)

	argv := append(append([]string(nil), wrap...), "bash", "-c", script)
	//nolint:gosec // argv[0] is the Prepare-resolved bwrap path; the rest is the
	// test's own fixed script — no external input.
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "HOME="+home)
	cmd.ExtraFiles = []*os.File{fd3f}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandboxed assertions failed: %v\noutput:\n%s", err, out)
	}
	if !strings.Contains(string(out), "BOUNDARY_OK") {
		t.Fatalf("missing BOUNDARY_OK marker; output:\n%s", out)
	}
}

// bwrapTeardownReapBound is how long TestBwrapIntegrationTeardown waits for
// the killed group to be reaped. It is a ceiling, not a timing claim: the
// wait returns the moment the group is gone. The old 3s wall-clock bound
// failed under -race and a loaded gate host while passing in isolation, so
// the bound is generous and the assertion is that the group is fully gone.
const bwrapTeardownReapBound = 30 * time.Second

// TestBwrapIntegrationTeardown proves the G12 teardown ladder: a long-running
// inner process, launched as a process-group leader, is reaped when the group
// is killed (the same kill(-pgid) the unix PTY backend uses), and no member of
// the group survives it.
func TestBwrapIntegrationTeardown(t *testing.T) {
	bwrapUsableForTest(t)
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not on PATH - skipping")
	}

	wrap, home, _, _ := prepLiveWrapArgv(t)
	marker := sleepMarker(300)
	argv := append(append([]string(nil), wrap...), "bash", "-c", "sleep "+marker)
	//nolint:gosec // argv[0] is the Prepare-resolved bwrap path; fixed test argv.
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "HOME="+home)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	// Wait until the inner process runs, then kill the whole group. A fixed
	// beat sent SIGTERM during bwrap's own setup on a loaded host, so the
	// inner process started after the signal and outlived it (TESTSLOW
	// audit finding 1); the marker wait is the sibling test's.
	startDeadline := time.Now().Add(bwrapTeardownReapBound)
	for !sleepMarkerRunning(marker) && time.Now().Before(startDeadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !sleepMarkerRunning(marker) {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		t.Fatalf("inner process never started within %s", bwrapTeardownReapBound)
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM); err != nil {
		t.Fatalf("kill -pgid: %v", err)
	}
	deadline := time.Now().Add(bwrapTeardownReapBound)
	select {
	case <-done:
		// reaped
	case <-time.After(bwrapTeardownReapBound):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		t.Fatalf("inner process not reaped within %s of SIGTERM to the group", bwrapTeardownReapBound)
	}
	// The leader is reaped; every other member of the group must be gone too
	// (kill with signal 0 reports ESRCH once the group is empty).
	for {
		err := syscall.Kill(-cmd.Process.Pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			t.Fatalf("process group %d still has members %s after SIGTERM (kill -0 err = %v)", cmd.Process.Pid, bwrapTeardownReapBound, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// --- probe floor + hot reload ---

// TestSandboxProbeVersionFloorIsInclusive pins the one boundary an operator
// can actually hit by accident: bwrap EXACTLY 0.4.0. The floor is
// documented as ">= 0.4.0" (internal/sandbox minBackendVersion), so 0.4.0
// itself must probe AVAILABLE, not backend_too_old. An off-by-one here
// would grey out "Run in a sandbox" on every distro still shipping the
// oldest supported bubblewrap, with a verdict telling the operator to
// upgrade a binary that is already new enough.
//
// The probe I/O is injected (no bwrap needed), so this runs everywhere.
func TestSandboxProbeVersionFloorIsInclusive(t *testing.T) {
	cases := []struct {
		name        string
		version     string
		canary      error
		wantVerdict string
		wantAvail   bool
	}{
		{"exact floor", "bubblewrap 0.4.0\n", nil, sandbox.VerdictAvailable, true},
		{"above floor", "bubblewrap 0.8.0\n", nil, sandbox.VerdictAvailable, true},
		{"below floor", "bubblewrap 0.3.3\n", nil, sandbox.VerdictBackendTooOld, false},
		{"floor but userns denied", "bubblewrap 0.4.0\n", errors.New("clone failed: Operation not permitted"), sandbox.VerdictUserNSDenied, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			av := sandbox.Probe(sandbox.Env{
				GOOS:      "linux",
				LookBwrap: func() (string, error) { return "/usr/bin/bwrap", nil },
				Version:   func() (string, error) { return tc.version, nil },
				Canary:    func() error { return tc.canary },
			})
			if av.Available != tc.wantAvail || av.Verdict != tc.wantVerdict {
				t.Fatalf("Probe(%q) = {available:%v verdict:%q reason:%q}, want {available:%v verdict:%q}",
					tc.version, av.Available, av.Verdict, av.Reason, tc.wantAvail, tc.wantVerdict)
			}
		})
	}
}

// writeSandboxConfig writes a minimal config.toml carrying just the
// [terminal.sandbox] block under test and returns its path. Each call
// bumps the file's mtime a second into the future so the holder's
// stat-based change detection sees the edit even on a filesystem with
// coarse timestamp granularity.
func writeSandboxConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
}

// newTestSandboxHolder builds a holder over a temp observer dir + the given
// config file, the same way resolveTerminalSandbox does in the daemon.
func newTestSandboxHolder(t *testing.T, cfgPath, observerDir string) *sandboxHolder {
	t.Helper()
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return newSandboxHolder(cfg, cfgPath, observerDir, exe, nil)
}

// TestSandboxHolderHotReloadsEnableSwitch is the regression pin for the
// reported bug: "Run in a sandbox" stayed greyed out after the operator
// enabled [terminal.sandbox] from the dashboard, because the seam was
// resolved ONCE in buildTerminalStack and nothing re-ran it.
//
// The stack is built once here and never rebuilt; only config.toml changes.
// The verdict must move off disabled_by_config on the very next probe.
func TestSandboxHolderHotReloadsEnableSwitch(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	observerDir := filepath.Join(dir, "observer")

	writeSandboxConfig(t, cfgPath, "[terminal.sandbox]\nenabled = false\n")
	h := newTestSandboxHolder(t, cfgPath, observerDir)

	av := h.ProbeSandbox(context.Background())
	if av.Available || av.Verdict != dashapi.VerdictDisabledByConfig {
		t.Fatalf("with enabled=false: verdict = %q (available=%v), want %q",
			av.Verdict, av.Available, dashapi.VerdictDisabledByConfig)
	}
	// Fail-closed while off: Prepare must refuse with the SAME error a nil
	// Sandboxer produces, so wiring the holder unconditionally never widens
	// what a sandboxed launch may do.
	if _, err := h.Prepare(context.Background(), termsvc.PrepareRequest{
		Tool: "claude-code", ProjectRoot: dir, WorkspaceSource: "live",
	}); !errors.Is(err, termsvc.ErrSandboxUnavailable) {
		t.Fatalf("Prepare while disabled = %v, want termsvc.ErrSandboxUnavailable", err)
	}

	// The operator saves the enable switch. No restart, no rebuilt stack.
	writeSandboxConfig(t, cfgPath, "[terminal.sandbox]\nenabled = true\nhome_mode = \"tmpfs\"\n")

	av = h.ProbeSandbox(context.Background())
	switch av.Verdict {
	case dashapi.VerdictDisabledByConfig:
		t.Fatalf("after enabling: verdict is still %q - the seam did not hot-reload", av.Verdict)
	case dashapi.VerdictRuntimeInitFailed:
		t.Fatalf("after enabling: runtime failed to initialize: %s", av.Reason)
	}
	// Whatever the host can do, the verdict must now be probe-DERIVED: on a
	// box with bwrap that is "available", on one without it is
	// backend_missing / userns_denied. Any of those proves the swap landed.
	if av.Backend == "" && av.Verdict != sandbox.VerdictBackendMissing {
		t.Fatalf("after enabling: verdict = %q reason = %q, want a probe-derived verdict", av.Verdict, av.Reason)
	}
	// The per-tool map is now populated from the registry, which is what the
	// New Terminal dialog reads to enable the checkbox per tool.
	if _, ok := av.Tools["claude-code"]; !ok {
		t.Fatalf("after enabling: tools map = %v, want a claude-code row", av.Tools)
	}

	// And back off again: disabling is not a failure, it clears the runtime.
	writeSandboxConfig(t, cfgPath, "[terminal.sandbox]\nenabled = false\n")
	if av = h.ProbeSandbox(context.Background()); av.Verdict != dashapi.VerdictDisabledByConfig {
		t.Fatalf("after disabling: verdict = %q, want %q", av.Verdict, dashapi.VerdictDisabledByConfig)
	}
}

// TestSandboxHolderReportsRuntimeInitFailure pins the third verdict: the
// feature is ON but the runtime cannot be built. Reporting that as
// "disabled_by_config" was the second half of the greyed-out-checkbox bug —
// it told an operator who had already enabled the sandbox to go and enable
// it. Here the workspaces dir is a FILE, so os.MkdirAll fails, and the
// construction error must come back verbatim under its own verdict.
func TestSandboxHolderReportsRuntimeInitFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	observerDir := filepath.Join(dir, "observer")
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	writeSandboxConfig(t, cfgPath, "[terminal.sandbox]\nenabled = true\nworkspaces_dir = \""+blocker+"\"\n")
	h := newTestSandboxHolder(t, cfgPath, observerDir)

	av := h.ProbeSandbox(context.Background())
	if av.Available {
		t.Fatalf("available = true, want false")
	}
	if av.Verdict != dashapi.VerdictRuntimeInitFailed {
		t.Fatalf("verdict = %q (reason %q), want %q", av.Verdict, av.Reason, dashapi.VerdictRuntimeInitFailed)
	}
	if !strings.Contains(av.Reason, "workspaces dir") {
		t.Fatalf("reason = %q, want the construction error verbatim", av.Reason)
	}
	// Still fail-closed for launches.
	if _, err := h.Prepare(context.Background(), termsvc.PrepareRequest{
		Tool: "claude-code", ProjectRoot: dir, WorkspaceSource: "live",
	}); err == nil {
		t.Fatal("Prepare succeeded with no runtime, want a refusal")
	}
}
