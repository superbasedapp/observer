//go:build linux

package local

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/extrun/extruntest"
	extrunhost "github.com/marmutapp/superbased-observer/internal/extrun/host"
	"github.com/marmutapp/superbased-observer/internal/isolation"
	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
)

// fakeIsolation records the directories it is built over and wraps a plan
// behind a fake launcher.
type fakeIsolation struct {
	dirs extrun.OneShotDirs
}

func (f *fakeIsolation) Name() string { return "fake.oneshot" }

func (f *fakeIsolation) Wrap(_ context.Context, p extrun.Plan) (extrun.Plan, error) {
	out := p
	out.Path = "/fake/bwrap"
	out.Args = append([]string{"--", p.Path}, p.Args...)
	return out, nil
}

// shortWorkDir is a work directory short enough for a unix socket path.
func shortWorkDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sbx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// TestLocalExecutorBuildsTheIsolatedRequest drives Run against the fake exec
// seam: the run's directories, the isolation provider, the request the
// runner gets (component, program, arguments, environment, limits) and the
// socket a program would reach, then the cleanup.
func TestLocalExecutorBuildsTheIsolatedRequest(t *testing.T) {
	interpDir := filepath.Join(t.TempDir(), "py", "bin")
	if err := os.MkdirAll(interpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	interp := filepath.Join(interpDir, "python3.13")
	if err := os.WriteFile(interp, []byte("#!fake"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(interpDir, "python3")
	if err := os.Symlink("python3.13", link); err != nil {
		t.Fatal(err)
	}
	work := shortWorkDir(t)
	var iso *fakeIsolation
	tools := &fakeTools{}
	var during struct {
		sockMode, rootMode os.FileMode
		code               string
		answer             toolAnswer
	}
	fx := &extruntest.Executor{Facts: func(p extrun.Plan) extrun.ExecFacts {
		// What the program would see: the socket, the files and one call.
		env := map[string]string{}
		for _, kv := range p.Env {
			k, v, _ := strings.Cut(kv, "=")
			env[k] = v
		}
		if fi, err := os.Lstat(env[EnvSocket]); err == nil {
			during.sockMode = fi.Mode()
		}
		if fi, err := os.Stat(filepath.Dir(iso.dirs.Project)); err == nil {
			during.rootMode = fi.Mode().Perm()
		}
		b, _ := os.ReadFile(filepath.Join(iso.dirs.Project, "main.py"))
		during.code = string(b)
		c, err := net.Dial("unix", env[EnvSocket])
		if err == nil {
			body, _ := json.Marshal(map[string]any{"key": env[EnvKey], "id": 1, "op": "call", "name": "echo", "args": map[string]string{"text": "via socket"}})
			_ = writeFrame(c, body)
			if ab, err := readFrame(c, MaxFrameBytes); err == nil {
				_ = json.Unmarshal(ab, &during.answer)
			}
			_ = c.Close()
		}
		return extrun.ExecFacts{Stdout: []byte("done\n"), Duration: 42 * time.Millisecond, PeakChildren: -1}
	}}
	base := &extrun.Runner{GOOS: "linux", Inspect: extrunhost.Inspect, Hash: extrunhost.HashFile, Getenv: func(string) (string, bool) { return "", false }, Exec: fx}
	ex, err := New(Options{
		Runner: base, WorkDir: work, Runtimes: map[string]string{"python": link},
		Isolation: func(d extrun.OneShotDirs) (extrun.IsolationProvider, error) {
			iso = &fakeIsolation{dirs: d}
			return iso, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	job := sandboxexec.Job{
		Org: "org-1", ExecID: "e1", Backend: "bwrap", Runtime: "python", Code: []byte("print('hi')\n"),
		Granted: map[string]int64{sandboxexec.LimitWallMS: 4000, sandboxexec.LimitOutputBytes: 2048, sandboxexec.LimitPids: 16}, MaxToolCalls: 5,
	}
	res, err := ex.Run(context.Background(), job, tools)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != sandboxexec.OutcomeOK || string(res.Stdout) != "done\n" || res.ToolCalls != 1 {
		t.Fatalf("Result = %+v", res)
	}
	if want := (map[string]int64{sandboxexec.UsageWallMS: 42, sandboxexec.UsageOutputBytes: 5}); !reflect.DeepEqual(res.Used, want) {
		t.Fatalf("Used = %v, want %v", res.Used, want)
	}
	root := filepath.Dir(iso.dirs.Project)
	if filepath.Dir(root) != work || iso.dirs.Output != filepath.Join(root, "output") || iso.dirs.Cache != filepath.Join(root, "cache") {
		t.Fatalf("dirs = %+v under %s", iso.dirs, work)
	}
	if !reflect.DeepEqual(iso.dirs.ProgramDirs, []string{filepath.Join(filepath.Dir(interpDir), "lib")}) {
		t.Fatalf("ProgramDirs = %v, want the interpreter's library directory", iso.dirs.ProgramDirs)
	}
	if during.sockMode&os.ModeSocket == 0 || during.sockMode.Perm() != 0o600 || during.rootMode != 0o700 || during.code != "print('hi')\n" {
		t.Fatalf("during the run: socket %v, root %v, code %q", during.sockMode, during.rootMode, during.code)
	}
	if during.answer.ID != 1 || string(during.answer.Result) != `{"text":"via socket"}` {
		t.Fatalf("the program's call was answered %+v", during.answer)
	}
	calls := fx.Calls()
	if len(calls) != 1 {
		t.Fatalf("plans = %d", len(calls))
	}
	p := calls[0]
	wantArgs := []string{"--", interp, "-I", "-B", "-u", filepath.Join(iso.dirs.Project, "sbo_tools.py"), filepath.Join(iso.dirs.Project, "main.py")}
	if p.Component != Component || p.Path != "/fake/bwrap" || p.Program != interp || !reflect.DeepEqual(p.Args, wantArgs) || p.Dir != iso.dirs.Project {
		t.Fatalf("plan = %+v", p)
	}
	names := extrun.EnvNames(p.Env)
	sort.Strings(names)
	if !reflect.DeepEqual(names, []string{EnvKey, EnvSocket}) {
		t.Fatalf("environment = %v, want only the channel variables", names)
	}
	for _, kv := range p.Env {
		if k, v, _ := strings.Cut(kv, "="); k == EnvKey && len(v) != 64 {
			t.Fatalf("key = %d hex chars, want 64", len(v))
		}
	}
	if p.Limits.Wall != 4*time.Second || p.Limits.StdoutBytes != 2048 || p.Limits.StderrBytes != 2048 || p.Limits.Children != 16 ||
		// W3-FIX-C item 4: a limit the job did not grant is the backend default, never unlimited.
		p.Limits.MemoryBytes != sandboxexec.DefaultCaps()[sandboxexec.LimitMemoryBytes] || p.Limits.CPU != time.Duration(sandboxexec.DefaultCaps()[sandboxexec.LimitCPUMS])*time.Millisecond {
		t.Fatalf("limits = %+v", p.Limits)
	}
	if ents, _ := os.ReadDir(work); len(ents) != 0 {
		t.Fatalf("the run directory was left behind: %v", ents)
	}
}

// TestLocalExecutorRefusals: an execution that cannot be isolated is refused
// and runs nothing; a runtime with no row or no interpreter is an error.
func TestLocalExecutorRefusals(t *testing.T) {
	fx := &extruntest.Executor{}
	base := &extrun.Runner{GOOS: "linux", Inspect: extrunhost.Inspect, Hash: extrunhost.HashFile, Getenv: func(string) (string, bool) { return "", false }, Exec: fx}
	py := filepath.Join(t.TempDir(), "python3")
	if err := os.WriteFile(py, []byte("#!fake"), 0o700); err != nil {
		t.Fatal(err)
	}
	job := sandboxexec.Job{Runtime: "python", Code: []byte("print(1)"), MaxToolCalls: 1}
	cases := []struct {
		name      string
		opts      Options
		job       sandboxexec.Job
		outcome   string
		detailHas string
		errHas    string
	}{
		{"no isolation factory", Options{Runner: base, Runtimes: map[string]string{"python": py}}, job, sandboxexec.OutcomeRefused, "no isolation is available", ""},
		{"the factory refuses", Options{Runner: base, Runtimes: map[string]string{"python": py}, Isolation: func(extrun.OneShotDirs) (extrun.IsolationProvider, error) {
			return nil, isolation.ErrNoBwrap
		}}, job, sandboxexec.OutcomeRefused, "bwrap is not available", ""},
		{"no runtime row", Options{Runner: base}, sandboxexec.Job{Runtime: "node"}, "", "", `no runtime row "node"`},
		{"no interpreter configured", Options{Runner: base}, job, "", "", "not configured"},
		{"a relative interpreter", Options{Runner: base, Runtimes: map[string]string{"python": "python3"}}, job, "", "", "not an absolute path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.WorkDir = shortWorkDir(t)
			ex, err := New(tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			res, err := ex.Run(context.Background(), tc.job, &fakeTools{})
			if tc.errHas != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errHas) {
					t.Fatalf("Run err = %v, want %q", err, tc.errHas)
				}
				return
			}
			if err != nil || res.Outcome != tc.outcome || !strings.Contains(res.Detail, tc.detailHas) || len(res.Used) != 0 {
				t.Fatalf("Run = (%+v, %v)", res, err)
			}
			if ents, _ := os.ReadDir(tc.opts.WorkDir); len(ents) != 0 {
				t.Fatalf("the run directory was left behind: %v", ents)
			}
		})
	}
	if len(fx.Calls()) != 0 {
		t.Fatal("a refused execution reached the exec seam")
	}
	if _, err := New(Options{}); err == nil {
		t.Fatal("New without a runner succeeded")
	}
}

// realSandbox returns the interpreter and an isolation factory for a real
// bwrap run, or skips with the reason.
func realSandbox(t *testing.T) (string, extrun.IsolationFactory) {
	t.Helper()
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bwrap is not installed on this host")
	}
	py := "/usr/local/bin/python3"
	if _, err := os.Stat(py); err != nil {
		if py, err = exec.LookPath("python3"); err != nil {
			t.Skip("python3 is not installed on this host")
		}
	}
	if out, err := exec.Command(bwrap, "--ro-bind", "/", "/", "--unshare-net", "--unshare-pid", "--proc", "/proc", "--dev", "/dev", "true").CombinedOutput(); err != nil {
		t.Skipf("bwrap cannot create namespaces here: %v: %s", err, out)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "/" {
		t.Skip("no home directory a one-shot can blind")
	}
	observerDir, err := os.MkdirTemp("", "sbo-obs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(observerDir) })
	return py, isolation.Factory(isolation.Host{Bwrap: bwrap, Home: home, ObserverDir: observerDir})
}

// TestLocalExecutorRunsWithNoNetwork runs a short Python script for real in
// the bwrap one-shot: it calls two tools through call(...) against a fake
// Tools, searches, gets a denied call as a ToolError, and tries two network
// dials (a public address and a loopback listener this test opened on the
// host), which both fail inside the sandbox.
func TestLocalExecutorRunsWithNoNetwork(t *testing.T) {
	py, factory := realSandbox(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	script := `import socket
import sbo_tools
r1 = call("echo", {"text": "hello"})
r2 = sbo_tools.call("add", {"a": 2, "b": 3})
print("r1", r1["text"])
print("r2", r2["sum"])
print("hits", [h["name"] for h in search("echo", 3)])
try:
    call("rm_rf", {})
except ToolError as e:
    print("err", e.code)
for host, port in (("1.1.1.1", 80), ("127.0.0.1", ` + strconv.Itoa(port) + `)):
    try:
        socket.create_connection((host, port), timeout=2).close()
        print("net", host, "open")
    except OSError:
        print("net", host, "blocked")
`
	work := shortWorkDir(t)
	ex, err := New(Options{Runner: extrunhost.NewRunner(extrunhost.Options{}), Isolation: factory, Runtimes: map[string]string{"python": py}, WorkDir: work})
	if err != nil {
		t.Fatal(err)
	}
	tools := &fakeTools{}
	job := sandboxexec.Job{
		Org: "org-1", ExecID: "e1", Backend: "bwrap", Runtime: "python", Code: []byte(script), MaxToolCalls: 10,
		Granted: map[string]int64{sandboxexec.LimitWallMS: 30000, sandboxexec.LimitOutputBytes: 1 << 20, sandboxexec.LimitMemoryBytes: 512 << 20, sandboxexec.LimitPids: 64, sandboxexec.LimitCPUMS: 30000},
	}
	res, err := ex.Run(context.Background(), job, tools)
	if err != nil {
		t.Fatal(err)
	}
	want := "r1 hello\nr2 5\nhits ['echo']\nerr denied\nnet 1.1.1.1 blocked\nnet 127.0.0.1 blocked\n"
	if res.Outcome != sandboxexec.OutcomeOK || string(res.Stdout) != want {
		t.Fatalf("Result = %+v\nstdout:\n%s\nstderr:\n%s", res, res.Stdout, res.Stderr)
	}
	if got := tools.seen(); !reflect.DeepEqual(got, []string{"echo", "add", "rm_rf"}) || res.ToolCalls != 3 {
		t.Fatalf("calls = %v (ToolCalls %d)", got, res.ToolCalls)
	}
	if res.Used[sandboxexec.UsageWallMS] <= 0 || res.Used[sandboxexec.UsageOutputBytes] != int64(len(want)) {
		t.Fatalf("Used = %v", res.Used)
	}
	select {
	case <-accepted:
		t.Fatal("the sandbox reached the host's loopback listener")
	case <-time.After(100 * time.Millisecond):
	}
	if ents, _ := os.ReadDir(work); len(ents) != 0 {
		t.Fatalf("the run directory was left behind: %v", ents)
	}
}

// TestLocalExecutorWallTimeout: a program past its wall_ms ends timeout.
func TestLocalExecutorWallTimeout(t *testing.T) {
	py, factory := realSandbox(t)
	ex, err := New(Options{Runner: extrunhost.NewRunner(extrunhost.Options{}), Isolation: factory, Runtimes: map[string]string{"python": py}, WorkDir: shortWorkDir(t)})
	if err != nil {
		t.Fatal(err)
	}
	job := sandboxexec.Job{
		Runtime: "python", Code: []byte("print('start', flush=True)\nwhile True:\n    pass\n"),
		Granted: map[string]int64{sandboxexec.LimitWallMS: 1500},
	}
	start := time.Now()
	res, err := ex.Run(context.Background(), job, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != sandboxexec.OutcomeTimeout || !strings.HasPrefix(string(res.Stdout), "start") || time.Since(start) > 20*time.Second {
		t.Fatalf("Result = %+v after %v", res, time.Since(start))
	}
	if errors.Is(err, ErrLinuxOnly) {
		t.Fatal("unreachable")
	}
}
