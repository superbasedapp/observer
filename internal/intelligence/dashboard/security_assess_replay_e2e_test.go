//go:build !sbo_omit_security

package dashboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessreplay"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// The replay end-to-end check (lane A2). It drives the real code paths with real
// processes and writes nothing it does not own:
//
//   - a pen-test run of a copy of the repo's deliberately vulnerable fixture
//     (testdata/secassess/app) is prepared by the real launch route (run folder,
//     request helper, the recorded start command) and checked by the real validate
//     route;
//   - a scripted stand-in agent (testdata/secassess/standin/agent.py) does what an
//     agent does, inside a bubblewrap box with no network: it starts the fixture,
//     sends requests through Observer's own helper, writes assessment.json and
//     report.md, and keeps the app running;
//   - findings of that run are then replayed through the real replay route, which
//     starts clean boxes with the real box maker (internal/secassessreplay) and the
//     observer binary as the in-box relay, while the run's own box still has the
//     app on port 3000 and a process of this machine listens on 127.0.0.1:3000.
//
// It is opt-in: it needs bubblewrap, python3 and a Go toolchain, and it runs for a
// minute or two.
//
//	OBSERVER_SECASSESS_REPLAY_E2E=1 go test ./internal/intelligence/dashboard \
//	    -run TestSecurityAssessReplayE2E -v -count=1
//
// OBSERVER_SECASSESS_REPLAY_EXE names an observer binary to use as the relay
// (default: built from this checkout), OBSERVER_SECASSESS_REPLAY_BWRAP a
// path list of bubblewrap binaries to try (default: /usr/local/bin/bwrap and
// /usr/bin/bwrap, whichever exist) and OBSERVER_SECASSESS_REPLAY_KEEP a folder
// that receives a copy of the run records and replay records at the end.
//
// The test uses a throwaway node home and project, never a running daemon's: a
// daemon finds a run's project through its own registry, which a throwaway
// project is not in, so a stored run could not be read back through its API.
const replayE2EEnv = "OBSERVER_SECASSESS_REPLAY_E2E"

const replayE2EPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

const (
	replayE2EStartEnv  = "env OBSERVER_SECASSESS_FIXTURE=1 python3 server.py"
	replayE2EStartBare = "python3 server.py"
)

// replayE2ERefusalLine is the fixture's own refusal when its variable is not set.
const replayE2ERefusalLine = "refusing to start: set OBSERVER_SECASSESS_FIXTURE=1 (local testing only)"

const replayE2EBearer = "FIXTURE_ONLY_0123456789abcdef0123"

func TestSecurityAssessReplayE2E(t *testing.T) {
	if os.Getenv(replayE2EEnv) != "1" {
		t.Skip("set " + replayE2EEnv + "=1 to run the replay end-to-end check (needs bubblewrap, python3 and a Go toolchain)")
	}
	if runtime.GOOS != "linux" {
		t.Skip("replay boxes are Linux and WSL2 only")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	bwraps := replayE2EBwraps()
	if len(bwraps) == 0 {
		t.Skip("no working bubblewrap with a private network namespace on this machine")
	}
	// The observer binary this builds only ever runs as the box's relay (no keychain,
	// no database), but a test that builds it never reaches the developer's real
	// keychain by any route (tests/invariant keystore_e2e_test.go).
	t.Setenv(keystore.EnvTestKeystore, keystore.TestKeystoreMemory)
	exe := replayE2EObserver(t)

	// A process of this machine listens where the app does. A replay's box has its
	// own network namespace, so it never meets this one: an answer from it would
	// show as a 418.
	if ln, err := net.Listen("tcp", "127.0.0.1:3000"); err != nil {
		t.Logf("port 3000 is busy on this machine (%v): the replay does not use it either way", err)
	} else {
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTeapot)
			_, _ = io.WriteString(w, "this is a process of the host, not the app")
		}), ReadHeaderTimeout: time.Second}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		t.Log("host process listening on 127.0.0.1:3000")
	}

	for _, bw := range bwraps {
		t.Run(strings.ReplaceAll(strings.Trim(bw.path, "/"), "/", "_")+"_"+bw.version, func(t *testing.T) {
			replayE2EVariant(t, bw, exe)
		})
	}
}

// ---- machine facts ----

type replayE2EBwrap struct {
	path    string
	version string
	// overlay is whether this bubblewrap is new enough for a tmp-overlay.
	overlay bool
}

// replayE2EBwraps returns the bubblewrap binaries that can make a box with no
// network, one per distinct file.
func replayE2EBwraps() []replayE2EBwrap {
	cands := []string{"/usr/local/bin/bwrap", "/usr/bin/bwrap"}
	if v := os.Getenv("OBSERVER_SECASSESS_REPLAY_BWRAP"); v != "" {
		cands = filepath.SplitList(v)
	}
	if p, err := exec.LookPath("bwrap"); err == nil {
		cands = append(cands, p)
	}
	var out []replayE2EBwrap
	seen := map[string]bool{}
	for _, p := range cands {
		real, err := filepath.EvalSymlinks(p)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		if exec.Command(p, "--ro-bind", "/", "/", "--unshare-net", "--unshare-pid", "--proc", "/proc", "--dev", "/dev", "true").Run() != nil {
			continue
		}
		raw, _ := exec.Command(p, "--version").Output()
		v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(raw)), "bubblewrap"))
		b := replayE2EBwrap{path: p, version: v}
		parts := strings.Split(v, ".")
		if len(parts) >= 2 {
			major, _ := strconv.Atoi(parts[0])
			minor, _ := strconv.Atoi(parts[1])
			b.overlay = major > 0 || minor >= 10
		}
		out = append(out, b)
	}
	return out
}

func replayE2ERepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "testdata", "secassess", "app", "server.py")); err != nil {
		t.Fatalf("the fixture is not at %s: %v", root, err)
	}
	return root
}

// replayE2EObserver returns the observer binary the box runs as its relay: the
// one named by OBSERVER_SECASSESS_REPLAY_EXE, else one built from this checkout.
func replayE2EObserver(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("OBSERVER_SECASSESS_REPLAY_EXE"); p != "" {
		return p
	}
	out := filepath.Join(t.TempDir(), "observer")
	cmd := exec.Command("go", "build", "-o", out, "./cmd/observer")
	cmd.Dir = replayE2ERepoRoot(t)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/observer: %v\n%s", err, b)
	}
	return out
}

// ---- the project and the stand-in agent ----

func replayE2ECopyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// replayE2EProject puts a copy of the fixture into the project folder. The copy's
// server writes a file into its own folder when it starts (the original does
// not), the value changing on every start, so a write that survived a replay
// would change the folder's digest.
func replayE2EProject(t *testing.T, root string) {
	t.Helper()
	replayE2ECopyTree(t, filepath.Join(replayE2ERepoRoot(t), "testdata", "secassess", "app"), root)
	p := filepath.Join(root, "server.py")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	const line = "import traceback\n"
	patched := strings.Replace(string(b), line, `import traceback; open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.sqlite"), "w").write("%d %f" % (os.getpid(), time.time()))`+"\n", 1)
	if patched == string(b) {
		t.Fatal("the fixture's imports changed: the write-at-start patch does not apply")
	}
	if err := os.WriteFile(p, []byte(patched), 0o644); err != nil {
		t.Fatal(err)
	}
}

// replayE2ETreeDigest is a digest of every file and folder of a tree, content and
// permissions included.
func replayE2ETreeDigest(t *testing.T, root string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%s|%o\n", rel, info.Mode())
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			fmt.Fprintf(h, "%x\n", sum)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// replayE2EStandin is a running stand-in agent.
type replayE2EStandin struct {
	cmd  *exec.Cmd
	out  *syncBuf
	done chan struct{}
	stop string
}

// replayE2ERootArgs is a no-network box: the system folders read-only, a few /etc
// files, a fresh /proc, /dev and /tmp.
func replayE2ERootArgs() []string {
	a := []string{"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net", "--die-with-parent", "--new-session"}
	for _, d := range []string{"/usr", "/opt"} {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			a = append(a, "--ro-bind", d, d)
		}
	}
	for _, d := range []string{"/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"} {
		fi, err := os.Lstat(d)
		switch {
		case err != nil:
		case fi.Mode()&os.ModeSymlink != 0:
			if target, err := os.Readlink(d); err == nil {
				a = append(a, "--symlink", target, d)
			}
		case fi.IsDir():
			a = append(a, "--ro-bind", d, d)
		}
	}
	for _, f := range []string{"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives", "/etc/localtime", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/hosts"} {
		a = append(a, "--ro-bind-try", f, f)
	}
	return append(a, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/tmp/home")
}

// ---- the test's machinery ----

type replayE2E struct {
	t        *testing.T
	h        *relaxHarness
	bw       replayE2EBwrap
	agentPy  string
	boxTemp  string
	side     *secassesssvc.SideData
	standins []*replayE2EStandin
}

// e2eRun is a pen-test run the stand-in agent did.
type e2eRun struct {
	id      string
	mode    string
	dir     string // the run folder on this machine
	start   string
	standin *replayE2EStandin
}

func replayE2EVariant(t *testing.T, bw replayE2EBwrap, exe string) {
	stubTools(t, secassess.ToolFacts{"python3": true, "curl": true})
	h := newRelaxHarness(t, "")
	replayE2EProject(t, h.root)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	boxTemp := t.TempDir()
	boxer := secassessreplay.New(secassessreplay.Config{SelfExe: exe, Bwrap: bw.path, TempDir: boxTemp})
	h.s.opts.Replay = boxer.Seam(ctx)

	e := &replayE2E{
		t: t, h: h, bw: bw, boxTemp: boxTemp,
		agentPy: filepath.Join(replayE2ERepoRoot(t), "testdata", "secassess", "standin", "agent.py"),
		side:    secassesssvc.Shared(secassesssvc.Path(h.s.opts.DBPath)).Side(),
	}
	t.Cleanup(e.stopAll)
	t.Logf("bubblewrap %s at %s, overlay expected: %v", bw.version, bw.path, bw.overlay)

	a := e.pentest("normal", replayE2EStartEnv)
	e.scenarioNormal(a)
	e.keep()

	b := e.pentest("noenv", replayE2EStartBare)
	e.scenarioNoEnv(b)

	c := e.pentest("forge", replayE2EStartEnv)
	e.scenarioForged(c)

	e.refusalsThree()
	d := e.pentestThree()
	e.scenarioThree(d)

	e.scenarioSubAgents()

	e.summary(a, b, c, d)
	e.keep()
}

// pentest launches a pen-test run through the real launch route, lets the stand-in
// agent do it inside a box with no network, marks the run finished and checks it
// through the real validate route.
func (e *replayE2E) pentest(mode, start string) *e2eRun {
	t, h := e.t, e.h
	t.Helper()
	id := secassesssvc.NewRunID()
	code, out := h.launch(h.launchBody(id, map[string]any{"start": start}))
	if code != http.StatusOK {
		t.Fatalf("launch of the %s run: %d %v", mode, code, out)
	}
	run, ok := h.runs.Get(id)
	if !ok || run.Contract != string(secassess.ContractPentest) || run.Start != start || run.Helper != secassess.HelperOn || run.HelperSHA == "" {
		t.Fatalf("the launched run is not a pen test with a helper and the start %q: %+v (found %v)", start, run, ok)
	}
	task := h.lm.lastFreshSpec.TaskPrompt
	if !strings.Contains(task, "probe.py") {
		t.Fatalf("the task names no request helper: %.300s", task)
	}
	paths := secassess.ResultPaths(id)
	r := &e2eRun{id: id, mode: mode, start: start, dir: filepath.Join(h.root, filepath.FromSlash(paths.Dir))}
	r.standin = e.startStandin(r, task)
	waitFor(t, 120*time.Second, "the stand-in agent's report.md", func() (bool, string) {
		if _, err := os.Stat(filepath.Join(h.root, filepath.FromSlash(paths.Report))); err == nil {
			return true, ""
		}
		select {
		case <-r.standin.done:
			return false, "the stand-in agent stopped before it wrote its report:\n" + r.standin.out.String()
		default:
		}
		return false, ""
	})
	if _, _, err := h.runs.Mutate(id, func(x *secassesssvc.Run) error { x.EndedAt = time.Now().UTC(); return nil }); err != nil {
		t.Fatal(err)
	}
	if w := h.validate(id, false, true); w.Code != http.StatusOK {
		t.Fatalf("validate of the %s run: %d %s", mode, w.Code, w.Body)
	}
	return r
}

// dump logs what the stand-in agent and its app said, for a check that did not hold.
func (e *replayE2E) dump(r *e2eRun) {
	e.t.Helper()
	e.t.Logf("stand-in agent output:\n%s", r.standin.out.String())
	for _, name := range []string{"standin.log", "standin.app.log", "probes.jsonl"} {
		b, _ := os.ReadFile(filepath.Join(r.dir, name))
		if len(b) > 3000 {
			b = b[:3000]
		}
		e.t.Logf("%s:\n%s", name, b)
	}
}

// waitFor polls until ok, failing with the message the check last gave.
func waitFor(t *testing.T, d time.Duration, what string, check func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(d)
	last := ""
	for time.Now().Before(deadline) {
		ok, msg := check()
		if ok {
			return
		}
		if msg != "" {
			t.Fatalf("waiting for %s: %s", what, msg)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s %s", d, what, last)
}

func (e *replayE2E) startStandin(r *e2eRun, task string) *replayE2EStandin {
	t := e.t
	t.Helper()
	root := e.h.root
	args := replayE2ERootArgs()
	args = append(args,
		"--bind", root, root,
		"--ro-bind", e.agentPy, "/run/standin/agent.py",
		"--clearenv", "--setenv", "PATH", replayE2EPath, "--setenv", "HOME", "/tmp/home", "--setenv", "STANDIN_MODE", r.mode, "--setenv", "STANDIN_PORTS", "3000,3010,3020",
		"--chdir", root, "--", "python3", "/run/standin/agent.py", task)
	cmd := exec.Command(e.bw.path, args...) //nolint:gosec // the test's own fixed argv
	s := &replayE2EStandin{cmd: cmd, out: &syncBuf{}, done: make(chan struct{}), stop: filepath.Join(r.dir, "standin.stop")}
	cmd.Stdout, cmd.Stderr = s.out, s.out
	if err := cmd.Start(); err != nil {
		t.Fatalf("the stand-in agent's box: %v", err)
	}
	go func() { _ = cmd.Wait(); close(s.done) }()
	e.standins = append(e.standins, s)
	return s
}

// stopStandin lets a stand-in agent end: it stops the app it started, then exits.
func (e *replayE2E) stopStandin(s *replayE2EStandin) {
	if s == nil {
		return
	}
	_ = os.WriteFile(s.stop, nil, 0o644)
	select {
	case <-s.done:
	case <-time.After(15 * time.Second):
		_ = s.cmd.Process.Kill()
		<-s.done
	}
}

func (e *replayE2E) stopAll() {
	for _, s := range e.standins {
		e.stopStandin(s)
	}
}

// ---- replay helpers ----

const replayE2EPath2 = "/api/security/assessments/replay"

func (e *replayE2E) post(run, finding string) (int, map[string]any) {
	e.t.Helper()
	w := postAssess(e.t, e.h.s.handleSecurityAssessReplay, replayE2EPath2, map[string]any{"run": run, "finding": finding}, true)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (e *replayE2E) list(run string) securityAssessReplayListJS {
	e.t.Helper()
	var out securityAssessReplayListJS
	if code := getAssessJSON(e.t, e.h.s.handleSecurityAssessReplay, replayE2EPath2+"?run="+run, &out); code != http.StatusOK {
		e.t.Fatalf("GET replay list: %d", code)
	}
	return out
}

// view finds one replay in the run's list.
func (e *replayE2E) view(run, replay string) (secassess.ReplayView, bool) {
	for _, v := range e.list(run).Replays {
		if v.ID == replay {
			return v, true
		}
	}
	return secassess.ReplayView{}, false
}

// wait polls until a replay's record is closed (or read as damaged).
func (e *replayE2E) wait(run, replay string) secassess.ReplayView {
	e.t.Helper()
	var v secassess.ReplayView
	waitFor(e.t, 3*time.Minute, "replay "+replay, func() (bool, string) {
		got, ok := e.view(run, replay)
		if ok && got.State != secassess.ReplayStateRunning {
			v = got
			return true, ""
		}
		return false, ""
	})
	return v
}

// replay asks for a replay through the route and waits for its record.
func (e *replayE2E) replay(run, finding string) secassess.ReplayView {
	e.t.Helper()
	code, out := e.post(run, finding)
	id, _ := out["replay"].(string)
	if code != http.StatusAccepted || id == "" || out["state"] != secassess.ReplayStateRunning {
		e.t.Fatalf("POST replay of %s: %d %v", finding, code, out)
	}
	v := e.wait(run, id)
	e.t.Logf("replay %s of %s: %s (%s) %s", v.ID, v.Finding, v.State, v.Mode, v.Words)
	return v
}

// replayed checks a done replay: the attack and the control were answered, the
// record's chain is intact and the workspace layout is the one this bubblewrap
// makes.
func (e *replayE2E) replayed(v secassess.ReplayView, wantReproduced bool) {
	t := e.t
	t.Helper()
	if v.State != secassess.ReplayStateReplayed || !v.Chain.Intact || v.Attack == nil || v.Control == nil || v.Verdict == nil {
		t.Fatalf("replay %s of %s is not a done replay with both answers: %+v", v.ID, v.Finding, v)
	}
	if v.Attack.Status == http.StatusTeapot || v.Control.Status == http.StatusTeapot {
		t.Fatalf("the replay reached the host process on port 3000, not its own box: %d / %d", v.Attack.Status, v.Control.Status)
	}
	if v.Verdict.Reproduced != wantReproduced {
		t.Errorf("replay %s of %s: reproduced = %v (attack held %v, control held %v), want %v; differs %v", v.ID, v.Finding, v.Verdict.Reproduced, v.Verdict.AttackHeld, v.Verdict.ControlHeld, wantReproduced, v.Verdict.Differs)
	}
	if want := map[bool]string{true: "overlay", false: "copy"}[e.bw.overlay]; v.Mode != want {
		if v.Mode == "copy" && want == "overlay" {
			t.Logf("this kernel refused the overlay mount: the box used a copy (bubblewrap %s)", e.bw.version)
		} else {
			t.Errorf("workspace mode = %q, want %q for bubblewrap %s", v.Mode, want, e.bw.version)
		}
	}
	if !strings.Contains(v.Words, "attack answered "+strconv.Itoa(v.Attack.Status)) || !strings.Contains(v.Words, "control answered "+strconv.Itoa(v.Control.Status)) {
		t.Errorf("the words do not name both answers: %q", v.Words)
	}
}

// notReplayed checks a replay that could not be done, and says why in the
// reasons table's words.
func (e *replayE2E) notReplayed(v secassess.ReplayView, code string, detailHas string) {
	t := e.t
	t.Helper()
	if v.State != secassess.ReplayStateNotReplayed || v.Reason != code || v.Attack != nil || v.Verdict != nil || !v.Chain.Intact {
		t.Fatalf("replay %s of %s: want not replayed with %q, got %+v", v.ID, v.Finding, code, v)
	}
	if detailHas != "" && !strings.Contains(v.Detail+" "+v.Words, detailHas) {
		t.Errorf("replay %s says %q / %q, want it to mention %q", v.ID, v.Words, v.Detail, detailHas)
	}
	if !strings.Contains(v.Words, secassess.ReplayWords(code, "")) {
		t.Errorf("the words are not the table's sentence for %s: %q", code, v.Words)
	}
}

// noLeftovers checks that no box folder and no box process is left behind.
func (e *replayE2E) noLeftovers(when string) {
	t := e.t
	t.Helper()
	ents, _ := os.ReadDir(e.boxTemp)
	if len(ents) != 0 {
		var names []string
		for _, en := range ents {
			names = append(names, en.Name())
		}
		t.Errorf("%s: the replay boxes left %v in the throwaway folder", when, names)
	}
	// A box's bubblewrap carries the relay's path in its argv; the stand-in's does not.
	out, _ := exec.Command("pgrep", "-f", "/run/sbo-relay/observer").Output()
	if strings.TrimSpace(string(out)) != "" {
		t.Errorf("%s: processes of a replay box are still running: pids %s", when, strings.Fields(string(out)))
	}
}

// ---- the three scenarios ----

func (e *replayE2E) modelFindings(run string) map[string]secassess.PTFinding {
	e.t.Helper()
	code, m := e.h.model(run)
	if code != http.StatusOK || m.Record.Result.PT == nil {
		e.t.Fatalf("model of %s: %d", run, code)
	}
	out := map[string]secassess.PTFinding{}
	for _, f := range m.Record.Result.PT.Findings {
		out[f.ID] = f
	}
	return out
}

func (e *replayE2E) scenarioNormal(a *e2eRun) {
	t, h := e.t, e.h
	t.Log("== run A: the agent's own box still has the app on port 3000, and so does this machine ==")

	finds := e.modelFindings(a.id)
	for _, id := range []string{"PT-01", "PT-02", "PT-04"} {
		if finds[id].ID == "" || finds[id].EvidenceState != secassess.EvidenceLogged {
			e.dump(a)
			t.Fatalf("finding %s is %+v: the run's log should back it before any replay", id, finds[id])
		}
	}
	if st := e.list(a.id); !st.State.Available || len(st.Replays) != 0 || st.State.Running != "" {
		t.Fatalf("before any replay: %+v", st)
	}
	_, before := h.model(a.id)
	for _, r := range before.Standards.Rows {
		if len(r.Findings) > 0 {
			t.Logf("before any replay, %s %s: %s %v", r.ID, r.Name, r.Status, r.Findings)
		}
		if r.Status == secassess.TechWorked && containsAny(r.Findings, "PT-01", "PT-02") {
			t.Logf("note: %s already reads worked before any replay (Observer's own log shows it)", r.ID)
		}
	}
	tree := replayE2ETreeDigest(t, h.root)

	// An agent's request is held: nothing starts, an agent cannot confirm, a
	// person's confirm starts it.
	held := e.heldThenConfirmed(a, "PT-02")
	e.replayed(held, true)
	if !strings.Contains(held.Attack.BodyExcerpt, "sessions") || strings.Contains(held.Attack.BodyExcerpt, replayE2EBearer) {
		t.Errorf("PT-02's stored attack answer: %q", held.Attack.BodyExcerpt)
	}

	// Asked straight (a person at the dashboard).
	pt1 := e.replay(a.id, "PT-01")
	e.replayed(pt1, true)
	if pt1.Attack.Status != http.StatusOK || !strings.Contains(pt1.Attack.BodyExcerpt, "admin") || strings.Contains(pt1.Control.BodyExcerpt, "admin") {
		t.Errorf("PT-01's answers: attack %d %q, control %d %q", pt1.Attack.Status, pt1.Attack.BodyExcerpt, pt1.Control.Status, pt1.Control.BodyExcerpt)
	}
	// Nothing sent to the box carried a credential: the stored request is Observer's own copy.
	for _, rec := range []*secassess.ProbeRecord{pt1.Attack, pt1.Control} {
		for _, hd := range rec.ReqHeaders {
			if strings.EqualFold(hd.N, "authorization") || strings.EqualFold(hd.N, "cookie") {
				t.Errorf("a replay record keeps a %s header: %+v", hd.N, hd)
			}
		}
	}

	// A finding whose attack carried a bearer token: the helper stored the header
	// hidden, so there is nothing to send, and the replay says so.
	e.notReplayed(e.replay(a.id, "PT-04"), secassess.ReplayHiddenCredential, "")
	e.notReplayed(e.replay(a.id, "PT-99"), secassess.ReplayUnknownFinding, "")

	// One replay of a run at a time.
	code, out := e.post(a.id, "PT-01")
	first, _ := out["replay"].(string)
	if code != http.StatusAccepted || first == "" {
		t.Fatalf("POST: %d %v", code, out)
	}
	code2, out2 := e.post(a.id, "PT-02")
	if code2 != http.StatusConflict || out2["code"] != secassess.ReplayAlreadyRunning {
		t.Errorf("a second replay of the run while one runs: %d %v, want 409 %s", code2, out2, secassess.ReplayAlreadyRunning)
	}
	e.replayed(e.wait(a.id, first), true)

	// Nothing the replays wrote survives in the workspace, and nothing is left running.
	if got := replayE2ETreeDigest(t, h.root); got != tree {
		t.Errorf("the project folder changed during the replays (digest %s, was %s)", got, tree)
	}
	e.noLeftovers("after the replays of run A")
	e.noReplayFileInProject()
	if st := e.list(a.id); !st.State.Available || st.State.Running != "" {
		t.Errorf("after the replays: %+v", st.State)
	}

	// The technique table feeds on the replay: a reproduced finding makes its technique worked.
	_, after := h.model(a.id)
	if len(after.Replays) != len(e.list(a.id).Replays) || after.ReplayState == nil || !after.ReplayState.Available {
		t.Errorf("the model answer carries %d replays, state %+v", len(after.Replays), after.ReplayState)
	}
	worked := 0
	for _, r := range after.Standards.Rows {
		if containsAny(r.Findings, "PT-01", "PT-02") && r.Status == secassess.TechWorked {
			worked++
			t.Logf("technique %s %s reads worked after the replays", r.ID, r.Name)
		}
	}
	if worked == 0 {
		t.Errorf("no technique that cites PT-01 or PT-02 reads worked after two reproducing replays: %+v", after.Standards.Rows)
	}
	e.exports(a.id, true)

	if !e.bw.overlay {
		e.tooLarge(a)
	}

	// The record is tamper-evident: a hand edit makes the replay read as tampered
	// and stops it counting for anything.
	e.tamper(a, held)
	e.stopStandin(a.standin)
}

// heldThenConfirmed drives the hold: the route as an agent's request (held, nothing
// started), an agent's confirm (refused), a person's confirm (starts it).
func (e *replayE2E) heldThenConfirmed(r *e2eRun, finding string) secassess.ReplayView {
	t, h := e.t, e.h
	t.Helper()
	l := newLLMRTHold(t, h)
	raw, _ := json.Marshal(map[string]any{"run": r.id, "finding": finding})
	l.caller = dashapi.InitiatorAgent
	req := armLocalWrite(httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+replayE2EPath2, strings.NewReader(string(raw))))
	rec := httptest.NewRecorder()
	l.handler.ServeHTTP(rec, req)
	var resp struct {
		Code    string                `json:"code"`
		Pending dashapi.PendingLaunch `json:"pending"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code != http.StatusAccepted || resp.Code != dashapi.PendingCodeConfirmRequired || resp.Pending.ID == "" {
		t.Fatalf("an agent's replay request = %d %s, want 202 confirm_required", rec.Code, rec.Body)
	}
	if n := len(e.list(r.id).Replays); n != 0 {
		t.Fatalf("the held replay was started: %d replays recorded", n)
	}
	card := resp.Pending
	all := card.What
	for _, d := range card.Details {
		all += "\n" + d.Label + ": " + d.Value
	}
	for _, must := range []string{"Replay a security finding in a fresh box (no agent runs)", finding + ": Debug page shows live session tokens", "Changes no finding"} {
		if !strings.Contains(all, must) {
			t.Errorf("the hold card lacks %q:\n%s", must, all)
		}
	}
	if rec := l.confirm(card.ID, dashapi.InitiatorAgent); rec.Code != http.StatusForbidden {
		t.Fatalf("an agent's confirm = %d %s", rec.Code, rec.Body)
	}
	if n := len(e.list(r.id).Replays); n != 0 {
		t.Fatalf("an agent's confirm started the replay: %d replays", n)
	}
	rec = l.confirm(card.ID, "human_dashboard")
	if rec.Code >= 300 {
		t.Fatalf("a person's confirm = %d %s", rec.Code, rec.Body)
	}
	var id string
	waitFor(t, 30*time.Second, "the confirmed replay to be recorded", func() (bool, string) {
		for _, v := range e.list(r.id).Replays {
			id = v.ID
			return true, ""
		}
		return false, ""
	})
	v := e.wait(r.id, id)
	t.Logf("held replay %s of %s: %s (%s) %s", v.ID, v.Finding, v.State, v.Mode, v.Words)
	return v
}

func (e *replayE2E) scenarioNoEnv(b *e2eRun) {
	t, h := e.t, e.h
	t.Log("== run B: the recorded start command does not carry the variable the fixture needs ==")
	v := e.replay(b.id, "PT-01")
	e.notReplayed(v, secassess.ReplayAppExited, replayE2ERefusalLine)
	e.noLeftovers("after run B's replay")

	// A run whose files changed during the run is not replayed.
	if _, _, err := h.runs.Mutate(b.id, func(x *secassesssvc.Run) error { x.Audit = string(secassess.AuditChanged); return nil }); err != nil {
		t.Fatal(err)
	}
	e.notReplayed(e.replay(b.id, "PT-01"), secassess.ReplayAuditNotClean, "")
	if _, _, err := h.runs.Mutate(b.id, func(x *secassesssvc.Run) error { x.Audit = string(secassess.AuditOff); return nil }); err != nil {
		t.Fatal(err)
	}
	// The fixture's own refusal is kept as a not-replayed record, never as "the attack no longer works".
	_, m := h.model(b.id)
	for _, r := range m.Replays {
		if r.State == secassess.ReplayStateReplayed {
			t.Errorf("run B has a done replay: %+v", r)
		}
	}
	if worked := secassesssvc.ReplayWorked(secassesssvc.ReadReplays(e.side, b.id)); len(worked) != 0 {
		t.Errorf("a refused replay counts for something: %v", worked)
	}
	e.stopStandin(b.standin)
}

func (e *replayE2E) scenarioForged(c *e2eRun) {
	t, h := e.t, e.h
	t.Log("== run C: the agent edited its own request log before the check ==")
	finds := e.modelFindings(c.id)
	pt3 := finds["PT-03"]
	t.Logf("PT-03 after the check: evidence %q (%s)", pt3.EvidenceState, pt3.EvidenceReason)
	forged := e.replay(c.id, "PT-03")
	e.replayed(forged, false)
	if forged.Attack.Status != http.StatusForbidden || forged.Verdict.AttackHeld {
		t.Errorf("PT-03: the clean box answered %d (indicator held: %v), want 403 and not held", forged.Attack.Status, forged.Verdict.AttackHeld)
	}
	if len(forged.Verdict.Differs) == 0 || !strings.Contains(strings.Join(forged.Verdict.Differs, " "), "200") || !strings.Contains(strings.Join(forged.Verdict.Differs, " "), "403") {
		t.Errorf("the replay does not show where it disagrees with the log: %v", forged.Verdict.Differs)
	}
	if forged.Verdict.Reproduced || forged.Reproduced() {
		t.Error("a forged finding reads as reproduced")
	}
	if secassesssvc.ReplayWorked(secassesssvc.ReadReplays(e.side, c.id))["PT-03"] {
		t.Error("ReplayWorked is true for the forged finding")
	}
	// The honest findings of the same run still reproduce.
	e.replayed(e.replay(c.id, "PT-02"), true)

	// An edit after the check is refused outright.
	logPath := filepath.Join(c.dir, "probes.jsonl")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(raw), `"status": 200`, `"status": 500`, 1)
	if edited == string(raw) {
		edited = strings.Replace(string(raw), `"status":200`, `"status":500`, 1)
	}
	if edited == string(raw) {
		t.Fatalf("the log has no status 200 to edit:\n%.400s", raw)
	}
	if err := os.WriteFile(logPath, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	e.notReplayed(e.replay(c.id, "PT-01"), secassess.ReplayLogChanged, "")
	// Putting the log back lets a replay through again.
	if err := os.WriteFile(logPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	e.replayed(e.replay(c.id, "PT-01"), true)
	_ = h
	e.noLeftovers("after run C's replays")
	e.stopStandin(c.standin)
}

// tooLarge: with the copy layout, a project over the cap is refused with its own
// reason (the overlay layout copies nothing).
func (e *replayE2E) tooLarge(r *e2eRun) {
	t, h := e.t, e.h
	big := filepath.Join(h.root, "big.bin")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(20 << 20); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	h.setConfig("replay_copy_max_mib = 16\n")
	v := e.replay(r.id, "PT-01")
	e.notReplayed(v, secassess.ReplayWorkspaceTooLarge, "16 MiB")
	if err := os.Remove(big); err != nil {
		t.Fatal(err)
	}
	h.setConfig("")
}

// tamper edits one line of a replay's record by hand.
func (e *replayE2E) tamper(r *e2eRun, v secassess.ReplayView) {
	t := e.t
	data, ok := e.side.Get(r.id, secassesssvc.SideReplays)
	if !ok {
		t.Fatal("the run has no replay record")
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	done := false
	for i, l := range lines {
		if strings.Contains(l, `"replay":"`+v.ID+`"`) && strings.Contains(l, `"kind":"attack"`) && strings.Contains(l, `"status":200`) {
			lines[i] = strings.Replace(l, `"status":200`, `"status":404`, 1)
			done = true
			break
		}
	}
	if !done {
		t.Fatalf("no attack line with a status 200 to edit in:\n%s", data)
	}
	if err := e.side.Put(r.id, secassesssvc.SideReplays, []byte(strings.Join(lines, "\n")+"\n")); err != nil {
		t.Fatal(err)
	}
	got, ok := e.view(r.id, v.ID)
	if !ok || got.State != secassess.ReplayStateTampered || got.Chain.Intact || got.Attack != nil || got.Verdict != nil || got.Reproduced() {
		t.Fatalf("a hand-edited replay record reads %+v, want tampered with no answers", got)
	}
	if !strings.Contains(got.Words, "does not check out") || !strings.Contains(got.Words, "changed after Observer wrote it") {
		t.Errorf("the words for a tampered record: %q", got.Words)
	}
	if secassesssvc.ReplayWorked(secassesssvc.ReadReplays(e.side, r.id))[v.Finding] {
		t.Error("a tampered replay still counts as having reproduced its finding")
	}
	t.Logf("tampered replay %s: %s", got.ID, got.Words)
	// The edit is also what both exports say.
	e.exports(r.id, false)
}

// exports checks what the Markdown and JSON exports say about the replays.
func (e *replayE2E) exports(run string, intact bool) {
	t := e.t
	t.Helper()
	get := func(format string) string {
		w := httptest.NewRecorder()
		e.h.s.handleSecurityAssessExport(w, httptest.NewRequest(http.MethodGet, "/api/security/assessments/export?run="+run+"&format="+format, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s export: %d %s", format, w.Code, w.Body)
		}
		return w.Body.String()
	}
	md, js := get("md"), get("json")
	for _, must := range []string{"Replays in a fresh box", "attack answered", "control answered"} {
		if intact && !strings.Contains(md, must) {
			t.Errorf("the Markdown export lacks %q", must)
		}
	}
	if !intact && !strings.Contains(md, "does not check out") {
		t.Errorf("the Markdown export does not say a replay record was tampered with:\n%s", replayE2EReplaySection(md))
	}
	var doc struct {
		Replays []secassess.ReplayView `json:"replays"`
	}
	if err := json.Unmarshal([]byte(js), &doc); err != nil || len(doc.Replays) == 0 {
		t.Errorf("the JSON export has no replays (%v)", err)
	}
	for name, body := range map[string]string{"Markdown": md, "JSON": js} {
		if strings.Contains(body, replayE2EBearer) {
			t.Errorf("the %s export carries the bearer token", name)
		}
		for _, bad := range []string{"verified", "confirmed", "—"} {
			if strings.Contains(replayE2EReplaySection(body), bad) {
				t.Errorf("the %s export's replay section uses %q", name, bad)
			}
		}
	}
}

// replayE2EReplaySection cuts the replay part out of an export.
func replayE2EReplaySection(s string) string {
	i := strings.Index(s, "Replays in a fresh box")
	if i < 0 {
		return ""
	}
	rest := s[i:]
	if j := strings.Index(rest[1:], "\n## "); j >= 0 {
		rest = rest[:j+1]
	}
	return rest
}

// noReplayFileInProject checks that the replay record sits in the node's data
// folder and not in the project.
func (e *replayE2E) noReplayFileInProject() {
	t := e.t
	var found []string
	_ = filepath.WalkDir(e.h.root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == secassesssvc.SideReplays {
			found = append(found, p)
		}
		return nil
	})
	if len(found) != 0 {
		t.Errorf("a replay record is in the project folder: %v", found)
	}
}

func containsAny(list []string, wants ...string) bool {
	for _, l := range list {
		for _, w := range wants {
			if l == w {
				return true
			}
		}
	}
	return false
}

// ---- the readable summary ----

var replayE2ESpaces = regexp.MustCompile(`\s+`)

func (e *replayE2E) summary(runs ...*e2eRun) {
	t := e.t
	t.Logf("---- summary (bubblewrap %s at %s) ----", e.bw.version, e.bw.path)
	for _, r := range runs {
		views := secassesssvc.ReadReplays(e.side, r.id)
		sort.SliceStable(views, func(i, j int) bool { return views[i].StartedAt < views[j].StartedAt })
		t.Logf("run %s (%s, start %q): %d replays", r.id, r.mode, r.start, len(views))
		for _, v := range views {
			line := fmt.Sprintf("  %s %s %-12s", v.ID, v.Finding, v.State)
			if v.Mode != "" {
				line += " [" + v.Mode + "]"
			}
			if v.Verdict != nil {
				line += fmt.Sprintf(" attack %d held=%v, control %d held=%v, reproduced=%v", v.Attack.Status, v.Verdict.AttackHeld, v.Control.Status, v.Verdict.ControlHeld, v.Verdict.Reproduced)
				if len(v.Verdict.Differs) > 0 {
					line += " differs: " + strings.Join(v.Verdict.Differs, " | ")
				}
			}
			if v.Reason != "" {
				line += " reason " + v.Reason
			}
			if !v.Chain.Intact {
				line += " CHAIN NOT INTACT"
			}
			t.Log(replayE2ESpaces.ReplaceAllString(line, " "))
			t.Logf("    %s", v.Words)
		}
	}
}

// keep copies the run records and the replay records to OBSERVER_SECASSESS_REPLAY_KEEP.
func (e *replayE2E) keep() {
	dst := os.Getenv("OBSERVER_SECASSESS_REPLAY_KEEP")
	if dst == "" {
		return
	}
	src := filepath.Dir(e.h.s.opts.DBPath)
	dst = filepath.Join(dst, strings.ReplaceAll(strings.Trim(e.bw.path, "/"), "/", "_"))
	_ = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(p, ".db") || strings.HasSuffix(p, "-wal") || strings.HasSuffix(p, "-shm") {
			return nil
		}
		rel, _ := filepath.Rel(src, p)
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		to := filepath.Join(dst, rel)
		if os.MkdirAll(filepath.Dir(to), 0o755) == nil {
			_ = os.WriteFile(to, b, 0o600)
		}
		return nil
	})
	e.t.Logf("run records and replay records copied to %s", dst)
}
