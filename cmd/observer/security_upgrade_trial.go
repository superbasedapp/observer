//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/integration"
	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxrelay"
	"github.com/marmutapp/superbased-observer/internal/sandboxrelayd"
	"github.com/marmutapp/superbased-observer/internal/secdepdetail"
	"github.com/marmutapp/superbased-observer/internal/secupgrade"
	"github.com/marmutapp/superbased-observer/internal/termsvc"
	"github.com/marmutapp/superbased-observer/internal/workspace"
)

// security_upgrade_trial.go runs "Try this upgrade" (security gap closure
// plan section 3 S7) for the dashboard and the CLI (one runner, in the
// daemon): from a dependency finding, a person sees and may edit the
// install, build and test commands, agrees that the project's code will run,
// and the daemon copies the project's committed work into a clone-local
// sandbox workspace (the bwrap row, Linux and WSL) and runs the fixed list
// with no agent: install, build, test; the version change with the project's
// own package manager; install, build, test again; a commit. Each step is
// its own box, started from here, so its exit is read by the host and the
// project's code cannot write the result. The boxes reach only the package
// manager's registry hosts that the machine's and the organization's lists
// also pass (the run record's EgressAllowHosts, sandboxAgentEgressRules). The
// commit comes back through the clone-local return (a branch under
// refs/observer/sandbox/<id>, the same checks as an agent's copy), and the
// result is one of secupgrade's five plain sentences, never "safe". A
// failing test step is run once more, and the record says so. The finding is
// closed only by a later scan.
//
// Records are JSON files under <observer dir>/upgrade-trials (outside every
// box: the observer dir is a tmpfs inside one). No table, no migration.

// upgradeTrialDirName holds one record per trial (<id>.json).
const upgradeTrialDirName = "upgrade-trials"

// upgradeTrialRecordMax caps one record read back.
const upgradeTrialRecordMax = 16 << 20

// upgradeTrialNotice is what the person agrees to before the run.
const upgradeTrialNotice = "Observer copies this project's committed work (changes you have not committed are not copied) into a sandbox workspace and runs the commands below there, without an agent: they run the project's own code and its packages' install scripts. The sandbox can reach only the package registry hosts listed. You get back a branch with the upgrade and its diff; your working folder is not changed. The finding closes only when a later scan no longer finds it."

// upgradeTrialRunner is the one runner of the daemon: one trial at a time.
type upgradeTrialRunner struct {
	configPath  string
	holder      *sandboxHolder
	observerDir string
	logger      *slog.Logger
	busy        atomic.Bool
	active      atomic.Pointer[string]
	mu          sync.Mutex
}

// upgradeTrialsDash is the dashboard seam: nil unless this build has the
// sandbox runtime holder (a nil interface, never a typed nil).
func upgradeTrialsDash(configPath string, prober dashapi.SandboxProber) dashapi.UpgradeTrials {
	h, ok := prober.(*sandboxHolder)
	if !ok || h == nil {
		return nil
	}
	return &upgradeTrialRunner{configPath: configPath, holder: h, observerDir: h.observerDir, logger: h.logger}
}

// trialGit runs one hardened read-only git command in repo.
func trialGit(ctx context.Context, repo string, args ...string) ([]byte, error) {
	argv := append([]string{"git", "-C", repo, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"}, args...)
	return runReturnGit(ctx, workspace.Step{Argv: argv, Hardened: true})
}

// trialSubdir is the folder the commands run in, from the finding's file.
func trialSubdir(relPath string) (string, error) {
	d := path.Dir(path.Clean("/" + filepath.ToSlash(relPath)))
	d = strings.TrimPrefix(d, "/")
	if d == "" {
		d = "."
	}
	if strings.HasPrefix(d, "..") {
		return "", fmt.Errorf("the finding's file %q is outside the project", relPath)
	}
	return d, nil
}

// trialFacts reads the folder's facts from the commit the copy is made
// from (HEAD), never from the working tree.
func trialFacts(ctx context.Context, root, sub, relPath string) (secupgrade.Facts, error) {
	pathspec := sub + "/"
	if sub == "." {
		pathspec = "."
	}
	out, err := trialGit(ctx, root, "ls-files", "-z", "--", pathspec)
	if err != nil {
		return secupgrade.Facts{}, fmt.Errorf("list the project's committed files: %w", err)
	}
	var paths []string
	for _, p := range strings.Split(string(out), "\x00") {
		if p == "" {
			continue
		}
		if sub != "." {
			p = strings.TrimPrefix(p, sub+"/")
		}
		paths = append(paths, p)
		if len(paths) >= 200000 {
			break
		}
	}
	l := secupgrade.Listing{Paths: paths, Files: map[string][]byte{}}
	for _, name := range secupgrade.FactFiles(paths) {
		rel := name
		if sub != "." {
			rel = sub + "/" + name
		}
		b, err := trialGit(ctx, root, "show", "HEAD:"+rel)
		if err != nil || len(b) > secupgrade.MaxManifestBytes {
			continue
		}
		l.Files[name] = b
	}
	return secupgrade.FactsFrom(l, relPath), nil
}

// runtimeNow is the holder's live runtime, or nil.
func (u *upgradeTrialRunner) runtimeNow() *sandboxRuntime {
	if u.holder == nil {
		return nil
	}
	return u.holder.rt.Load()
}

// limits are this trial's limits from [security.upgrade_trial].
func (u *upgradeTrialRunner) limits() config.SecurityUpgradeTrialConfig {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: u.configPath})
	if err != nil {
		return config.SecurityUpgradeTrialConfig{}.Effective()
	}
	return cfg.Security.UpgradeTrial.Effective()
}

// readiness says why this machine cannot run the plan now (a
// secupgrade.NotReady* code and its words, both "" when it can) and the
// hosts the run may reach.
func (u *upgradeTrialRunner) readiness(rt *sandboxRuntime, p secupgrade.Plan) ([]string, string, string) {
	if runtime.GOOS != "linux" {
		return nil, secupgrade.NotReadyNotLinux, "Try this upgrade runs on Linux and WSL for now (bubblewrap)."
	}
	if rt == nil {
		return nil, secupgrade.NotReadySandboxOff, "Sandboxed terminals are off on this machine: turn them on in Terminals, Settings, then try again."
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		return nil, secupgrade.NotReadyNoBwrap, "bubblewrap (bwrap) is not installed on this machine."
	}
	if err := sandboxLocalFloor(launchFloorConfig(rt.cfg, string(sandbox.EgressInternet))); err != nil {
		return nil, secupgrade.NotReadySandbox, err.Error()
	}
	switch sandbox.Egress(rt.cfg.Egress) {
	case sandbox.EgressNone, sandbox.EgressProxyOnly:
		return nil, secupgrade.NotReadyEgressClosed, "This machine's sandbox network setting (egress = " + rt.cfg.Egress + ") reaches no package registry."
	}
	machine, err := agentEgressRules(rt.cfg)
	if err != nil {
		return nil, secupgrade.NotReadyEgressRules, err.Error()
	}
	hosts := secupgrade.RunHosts(p.Hosts, func(h string) bool { return machine.Check(h) == "" })
	if len(hosts) == 0 {
		return nil, secupgrade.NotReadyNoRegistryHost, "This machine's or organization's sandbox host list allows none of the registry hosts (" + strings.Join(p.Hosts, ", ") + ")."
	}
	if _, err := exec.LookPath(p.Tool); err != nil {
		return hosts, secupgrade.NotReadyToolMissing, p.Tool + " is not installed on this machine."
	}
	if u.busy.Load() {
		return hosts, secupgrade.NotReadyBusy, "Another upgrade trial or lookup is running; wait for it to finish."
	}
	return hosts, "", ""
}

// Plan implements dashapi.UpgradeTrials.
func (u *upgradeTrialRunner) Plan(ctx context.Context, root string, f secupgrade.Finding, choice string) (dashapi.UpgradeTrialPlan, error) {
	out, _, err := u.plan(ctx, root, f, choice)
	return out, err
}

// plan is Plan with the facts it read (the lookup needs them).
func (u *upgradeTrialRunner) plan(ctx context.Context, root string, f secupgrade.Finding, choice string) (dashapi.UpgradeTrialPlan, secupgrade.Facts, error) {
	out, facts, err := u.planBase(ctx, root, f)
	if err != nil || !out.Offered || out.Indirect == nil {
		return out, facts, err
	}
	in := out.Indirect
	if in.NeedsLookup {
		_, in.LookupNotReadyCode, in.LookupNotReady = u.readiness(u.runtimeNow(), out.Plan)
		in.LookupReady = in.LookupNotReady == ""
	}
	offer := secupgrade.Offer{Offered: true, Indirect: true, Manager: out.Plan.Manager, Subdir: out.Plan.Subdir}
	in.Choices = secupgrade.ChoicesFor(f, facts, offer, in.Lookup)
	if in.Choices == nil {
		in.Choices = []secupgrade.Choice{}
	}
	c, ok := secupgrade.ChoiceByID(in.Choices, choice)
	switch {
	case ok:
		in.Choice = c.ID
		out.Plan = out.Plan.WithChoice(c)
		out.Steps = out.Plan.Steps()
	case choice != "":
		out.Ready, out.NotReady = false, "That choice is not offered for this lock file now."
	case in.NeedsLookup && in.Lookup == nil:
		out.Ready, out.NotReady = false, "Look up what to upgrade first."
	default:
		out.Ready, out.NotReady = false, "Nothing to try: no choice is offered."
	}
	return out, facts, nil
}

// planBase is the offer and the default plan; for a package pulled in by
// others, its chains and stored lookup without a choice.
func (u *upgradeTrialRunner) planBase(ctx context.Context, root string, f secupgrade.Finding) (dashapi.UpgradeTrialPlan, secupgrade.Facts, error) {
	out := dashapi.UpgradeTrialPlan{Notice: upgradeTrialNotice, Hosts: []string{}, Steps: []secupgrade.Step{}}
	if !filepath.IsAbs(root) {
		return out, secupgrade.Facts{}, errors.New("the project root is not an absolute path")
	}
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		out.Reason = "Not offered: the project folder is not on this machine."
		return out, secupgrade.Facts{}, nil
	}
	sub, err := trialSubdir(f.RelPath)
	if err != nil {
		out.Reason = "Not offered: " + err.Error()
		return out, secupgrade.Facts{}, nil
	}
	head, err := trialGit(ctx, root, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		out.Reason = "Not offered: the project is not a git repository with a commit; the trial copies committed work only."
		return out, secupgrade.Facts{}, nil
	}
	out.Head = strings.TrimSpace(string(head))
	facts, err := trialFacts(ctx, root, sub, f.RelPath)
	if err != nil {
		return out, facts, err
	}
	offer := secupgrade.OfferFor(f, facts)
	if !offer.Offered {
		out.Reason = offer.Reason
		return out, facts, nil
	}
	plan, err := secupgrade.PlanFor(f, facts, offer)
	if err != nil {
		out.Reason = "Not offered: " + err.Error()
		return out, facts, nil
	}
	out.Offered, out.Plan, out.Steps = true, plan, plan.Steps()
	if st, err := trialGit(ctx, root, "status", "--porcelain"); err == nil {
		out.Uncommitted = len(bytes.TrimSpace(st)) > 0
	}
	hosts, code, notReady := u.readiness(u.runtimeNow(), plan)
	if hosts != nil {
		out.Hosts = hosts
	}
	out.Ready, out.NotReadyCode, out.NotReady = notReady == "", code, notReady
	if offer.Indirect {
		out.Indirect = u.indirect(ctx, root, sub, f, offer)
	}
	return out, facts, nil
}

// StartRun implements dashapi.UpgradeTrials.
func (u *upgradeTrialRunner) StartRun(ctx context.Context, req dashapi.UpgradeTrialRequest) (dashapi.UpgradeTrial, error) {
	if !req.Agreed {
		return dashapi.UpgradeTrial{}, dashapi.ErrUpgradeTrialNotAgreed
	}
	pl, err := u.Plan(ctx, req.ProjectRoot, req.Finding, req.Choice)
	if err != nil {
		return dashapi.UpgradeTrial{}, err
	}
	if !pl.Offered {
		return dashapi.UpgradeTrial{}, fmt.Errorf("%w: %s", dashapi.ErrUpgradeTrialNotOffered, pl.Reason)
	}
	var chosen *secupgrade.Choice
	if pl.Indirect != nil {
		c, ok := secupgrade.ChoiceByID(pl.Indirect.Choices, pl.Indirect.Choice)
		if !ok || pl.Indirect.Choice == "" || pl.Plan.Apply == "" {
			return dashapi.UpgradeTrial{}, fmt.Errorf("%w: %s", dashapi.ErrUpgradeTrialNoChoice, pl.NotReady)
		}
		chosen = &c
	}
	if !pl.Ready {
		if u.busy.Load() {
			return dashapi.UpgradeTrial{}, dashapi.ErrUpgradeTrialBusy
		}
		return dashapi.UpgradeTrial{}, fmt.Errorf("%w: %s", dashapi.ErrUpgradeTrialUnavailable, pl.NotReady)
	}
	plan, err := pl.Plan.WithEdits(req.Install, req.Build, req.Test)
	if err != nil {
		return dashapi.UpgradeTrial{}, err
	}
	if !u.busy.CompareAndSwap(false, true) {
		return dashapi.UpgradeTrial{}, dashapi.ErrUpgradeTrialBusy
	}
	rt := u.runtimeNow()
	if rt == nil {
		u.busy.Store(false)
		return dashapi.UpgradeTrial{}, fmt.Errorf("%w: sandboxed terminals were turned off", dashapi.ErrUpgradeTrialUnavailable)
	}
	ws, err := rt.prepareWorkspace(ctx, termsvc.PrepareRequest{ProjectRoot: req.ProjectRoot, WorkspaceSource: string(workspace.SourceCloneLocal)})
	if err != nil {
		u.busy.Store(false)
		return dashapi.UpgradeTrial{}, fmt.Errorf("%w: copy the project: %s", dashapi.ErrUpgradeTrialUnavailable, err.Error())
	}
	rt.unattached.Delete(ws.id)
	run := termsvc.SandboxRun{ID: ws.id, Dir: ws.dir, ProjectRoot: req.ProjectRoot, Copy: true}
	ret, retOK := planLocalReturn(rt.managedRoot, run, runReturnGit, time.Now().UTC())
	surface := req.Surface
	if surface == "" {
		surface = "dashboard"
	}
	rec := dashapi.UpgradeTrial{
		ID: ws.id, FindingID: req.FindingID, ProjectRoot: req.ProjectRoot, Finding: req.Finding, Plan: plan,
		Hosts: pl.Hosts, Surface: surface, State: "running", StartedAt: time.Now().UTC().Format(time.RFC3339),
		Head: ret.CopyBase, Steps: []dashapi.UpgradeTrialStep{}, Choice: chosen,
	}
	if rec.Head == "" {
		rec.Head = pl.Head
	}
	id := ws.id
	u.active.Store(&id)
	if err := u.write(rec); err != nil {
		u.active.Store(nil)
		u.busy.Store(false)
		_ = removeTrialCopy(filepath.Dir(ws.dir))
		return dashapi.UpgradeTrial{}, err
	}
	go u.run(rt, ws, rec, ret, retOK, u.limits()) //nolint:gosec // G118: the trial outlives the request that started it; each step is bounded by step_timeout_seconds
	return rec, nil
}

// trialPhaseStop reports whether a failed step ends the trial: the first
// install (nothing else can run), the reset or the version change (nothing
// after it would be about the upgrade).
func trialPhaseStop(s secupgrade.Step) bool {
	return s.Phase == secupgrade.PhaseBefore && s.Kind == secupgrade.KindInstall ||
		s.Kind == secupgrade.KindReset || s.Kind == secupgrade.KindApply
}

// run is the trial's body, off the request.
func (u *upgradeTrialRunner) run(rt *sandboxRuntime, ws preparedWorkspace, rec dashapi.UpgradeTrial, ret sandboxLocalReturnRecord, retOK bool, lim config.SecurityUpgradeTrialConfig) {
	defer func() {
		u.active.Store(nil)
		u.busy.Store(false)
	}()
	ctx := context.Background()
	runDir := filepath.Dir(ws.dir)
	removed := false
	removeCopy := func() {
		if removed {
			return
		}
		removed = true
		if err := removeTrialCopy(runDir); err != nil && u.logger != nil {
			u.logger.Warn("upgrade trial: the sandbox copy could not be removed", "dir", runDir, "err", err)
		}
	}
	defer removeCopy()
	setupErr := ""
	box, err := trialBoxEnv(ctx, rec.ProjectRoot, rec.Plan, filepath.Join(runDir, "cache"), u.observerDir)
	if err != nil {
		setupErr = err.Error()
	}
	dir := ws.dir
	if rec.Plan.Subdir != "." {
		dir = filepath.Join(ws.dir, filepath.FromSlash(rec.Plan.Subdir))
	}
	var outcomes []secupgrade.Outcome
	afterBroke, committed := false, false
	for _, step := range rec.Plan.Steps() {
		if setupErr != "" {
			break
		}
		if afterBroke && step.Phase == secupgrade.PhaseAfter {
			continue
		}
		res, err := u.step(ctx, rt, ws, dir, step.Command, box, rec.Hosts, lim)
		if err != nil {
			setupErr = err.Error()
			break
		}
		o := secupgrade.Outcome{Phase: step.Phase, Kind: step.Kind, Ran: true, ExitCode: res.exit, TimedOut: res.timedOut}
		rs := dashapi.UpgradeTrialStep{Command: step.Command, Seconds: res.secs, Output: res.out, Truncated: res.truncated}
		if secupgrade.ShouldRerun(step.Kind, true, res.timedOut, res.exit) {
			again, err := u.step(ctx, rt, ws, dir, step.Command, box, rec.Hosts, lim)
			if err == nil {
				o.Rerun, o.RerunPassed = true, again.exit == 0 && !again.timedOut
				rs.Seconds += again.secs
				rs.Output = res.out + "\n----- run a second time -----\n" + again.out
				rs.Truncated = res.truncated || again.truncated
			}
		}
		rs.Outcome = o
		outcomes = append(outcomes, o)
		rec.Steps = append(rec.Steps, rs)
		_ = u.write(rec)
		if !o.Passed() {
			if trialPhaseStop(step) {
				break
			}
			if step.Phase == secupgrade.PhaseAfter && step.Kind == secupgrade.KindInstall {
				afterBroke = true
			}
		}
		if step.Kind == secupgrade.KindCommit && o.Passed() {
			committed = true
		}
	}
	rec.Verdict = secupgrade.Classify(setupErr, outcomes)
	// A failure an agent can fix (the tests broke after the change, or the
	// change itself failed) keeps the failing step's output for its brief.
	if secupgrade.FixableFailure(rec.Verdict) {
		for i := len(rec.Steps) - 1; i >= 0; i-- {
			s := rec.Steps[i]
			if (s.Phase == secupgrade.PhaseAfter || s.Phase == secupgrade.PhaseApply) && !s.Passed() {
				rec.FailedOutput = s.Output
				break
			}
		}
	}
	trialReturn(ctx, &rec, ret, retOK, committed, lim)
	if rec.LockCheck != nil {
		rec.BringsIn = trialBringsIn(ctx, rec.ProjectRoot, rec.Head, rec.Branch, rec.Plan, rec.Finding,
			securityLocalOSVPackageLookup(u.configPath), securityLocalOSVLookup(u.configPath))
	}
	// The copy goes before the record says done: removing a project's
	// installed packages takes seconds, and a trial that reads done must not
	// leave the next trial or lookup refused as busy meanwhile.
	removeCopy()
	rec.State, rec.FinishedAt = "done", time.Now().UTC().Format(time.RFC3339)
	if err := u.write(rec); err != nil && u.logger != nil {
		u.logger.Warn("upgrade trial: the record could not be written", "id", rec.ID, "err", err)
	}
}

// trialReturn brings the copy's commit back and fills the record with the
// branch, its diff and the lock check, or says why nothing came back.
func trialReturn(ctx context.Context, rec *dashapi.UpgradeTrial, ret sandboxLocalReturnRecord, retOK, committed bool, lim config.SecurityUpgradeTrialConfig) {
	switch {
	case !committed:
		rec.ReturnNote = "Nothing came back: the upgrade was not committed in the copy."
		return
	case !retOK:
		rec.ReturnNote = "Nothing came back: the copy's return could not be planned."
		return
	}
	done := runSandboxLocalReturn(ctx, ret, runReturnGit, sandboxLocalReturnScan(), time.Now().UTC())
	switch done.State {
	case workspace.CopyReturnReturned:
		// Only a ref that was written is the trial's branch: a refused
		// return names the ref it would have made.
		rec.Branch, rec.Commit = done.Ref, done.Commit
		rec.Diff, rec.DiffTruncated = trialDiff(ctx, rec.ProjectRoot, rec.Head, done.Ref, lim.DiffMaxBytes)
		rec.LockCheck = trialLockCheck(ctx, rec.ProjectRoot, done.Ref, rec.Plan, rec.Finding)
	case workspace.CopyReturnNothingNew:
		rec.ReturnNote = "Nothing came back: the copy holds no new commit."
	default:
		rec.ReturnNote = done.Reason
	}
}

// stepResult is one box's exit.
type stepResult struct {
	exit      int
	timedOut  bool
	out       string
	truncated bool
	secs      float64
	// stdout is the whole standard output of a captured run; overflow
	// says it passed the cap and was cut.
	stdout   []byte
	overflow bool
}

// trialCapture keeps the first max bytes written to it.
type trialCapture struct {
	mu  sync.Mutex
	max int
	b   []byte
	cut bool
}

func (c *trialCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.max - len(c.b); room < len(p) {
		c.b = append(c.b, p[:max(room, 0)]...)
		c.cut = true
		return len(p), nil
	}
	c.b = append(c.b, p...)
	return len(p), nil
}

// step runs one command in its own box. An error is a box that could not be
// built or started (not a command that failed).
func (u *upgradeTrialRunner) step(ctx context.Context, rt *sandboxRuntime, ws preparedWorkspace, dir, command string, box trialBox, hosts []string, lim config.SecurityUpgradeTrialConfig) (stepResult, error) {
	return u.boxRun(ctx, rt, ws, dir, command, box, hosts, lim, 0)
}

// boxRun runs one command in its own box. capture > 0 keeps the command's
// standard output whole up to capture bytes (a lookup reads it), and the
// tail is then its error output only.
func (u *upgradeTrialRunner) boxRun(ctx context.Context, rt *sandboxRuntime, ws preparedWorkspace, dir, command string, box trialBox, hosts []string, lim config.SecurityUpgradeTrialConfig, capture int) (stepResult, error) {
	runID, err := newWorkspaceID()
	if err != nil {
		return stepResult{}, err
	}
	run := termsvc.SandboxRun{ID: runID, Dir: ws.dir, ProjectRoot: ws.dir, Copy: true}
	if err := rt.writeRunRecordHosts(run, false, nil, hosts); err != nil {
		return stepResult{}, err
	}
	defer func() { _ = sandboxrelayd.RemoveRun(rt.observerDir, runID) }()
	wrap, err := rt.buildTrialArgv(ws.dir, runID, box.bins, box.ro, []string{filepath.Join(filepath.Dir(ws.dir), "cache")})
	if err != nil {
		return stepResult{}, err
	}
	// The box enters the folder, then runs the command with /bin/sh.
	argv := append(slices.Clip(wrap), "/bin/sh", "-c", `cd -- "$1" || exit 97; exec /bin/sh -c "$2"`, "sh", dir, command)
	cctx, cancel := context.WithTimeout(ctx, time.Duration(lim.StepTimeoutSeconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...) //nolint:gosec // G204: argv is the composed bwrap plan and the person's own command, run inside the box
	// The host helper filters its environment through the box allow-list
	// (sandboxHostChildEnv); the trial's own variables are named in it, so
	// the box gets exactly the environment trialBoxEnv built.
	cmd.Env = withSandboxEnvAllow(box.env, sandboxEnvNames(box.env), nil)
	cmd.Stdin = nil
	tail := &trialTail{max: lim.OutputTailBytes}
	cmd.Stdout, cmd.Stderr = tail, tail
	var whole *trialCapture
	if capture > 0 {
		whole = &trialCapture{max: capture}
		cmd.Stdout = whole
	}
	// The host helper ends the box and removes its sockets on SIGTERM.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 15 * time.Second
	start := time.Now()
	runErr := cmd.Run()
	res := stepResult{secs: time.Since(start).Seconds(), out: withoutRecheckMatch(tail.String()), truncated: tail.cut}
	if whole != nil {
		res.stdout, res.overflow = whole.b, whole.cut
	}
	var exitErr *exec.ExitError
	switch {
	case cctx.Err() != nil && ctx.Err() == nil:
		res.exit, res.timedOut = -1, true
	case runErr == nil:
		res.exit = 0
	case errors.As(runErr, &exitErr):
		res.exit = exitErr.ExitCode()
	default:
		return res, fmt.Errorf("start the sandbox: %w", runErr)
	}
	return res, nil
}

// buildTrialArgv composes one trial box: the bwrap plan of an agent run with
// no tool state, the egress gateway (the run record's registry hosts), the
// package manager's own folders read-only and the trial's cache folder
// read-write. It returns [observer sandbox-host ... --] bwrap <flags> --
// (guest helper ...), ready for the command.
func (r *sandboxRuntime) buildTrialArgv(workspaceRoot, runID string, binDirs, extraRO, extraRW []string) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("upgrade trial: resolve home: %w", err)
	}
	if resolved, rerr := filepath.EvalSymlinks(home); rerr == nil {
		home = resolved
	}
	bins := append([]string(nil), binDirs...)
	if r.observerRealDir != "" {
		bins = append(bins, r.observerRealDir)
	}
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, fmt.Errorf("upgrade trial: bwrap not found on PATH: %w", err)
	}
	// The trial always uses the tier with the egress gateway: no agent runs,
	// so no provider credential is bound, and the run's host list (the
	// registry hosts) refuses every other host, the model providers'
	// included. The model proxy is left out: a package's install script
	// could otherwise send the project's code through it to a provider.
	netReq := sandbox.NetRequest{
		Egress: sandbox.EgressInternet, ProxyPort: r.proxyPort, EgressAllowCIDRs: r.cfg.EgressAllowCIDRs,
		HostSocketDir: filepath.Join(os.TempDir(), "observer-sbx-"+runID), NoModelProxy: true,
	}
	overlays, pins, err := r.protection(home, workspaceRoot, integration.SandboxSpec{})
	if err != nil {
		return nil, err
	}
	hostMasks, err := hostSocketMasks(os.Getuid())
	if err != nil {
		return nil, err
	}
	sweeps, err := socketSweeps()
	if err != nil {
		return nil, err
	}
	bwrapRow, _ := sandboxbackend.Get(sandboxbackend.BackendBwrap)
	seccomp, err := sandboxSeccompProfile(r.cfg, bwrapRow, "")
	if err != nil {
		return nil, err
	}
	maskPaths, err := r.maskPaths()
	if err != nil {
		return nil, err
	}
	plan, err := sandbox.BuildPlan(sandbox.Request{
		Net: netReq, Overlays: overlays, SocketSweeps: sweeps, HostMasks: hostMasks, HostMaskKeep: hostMaskKeep(hostMasks),
		Home: home, ObserverDir: r.observerDir, WorkspaceRoot: workspaceRoot, ObserverBin: r.observerBin,
		ToolBinDirs: bins, RuntimeLadder: sandboxRuntimeLadder, MaskPaths: maskPaths, HomeMode: r.homeMode(),
		ExtraRO: append(slices.Clip(r.cfg.ExtraROBinds), extraRO...), ExtraRW: extraRW, Pins: pins,
		Relay:       sandbox.RelayRequest{RunID: runID, HostObserverDir: r.observerDir},
		ResolvePath: resolveSandboxBindPath, Seccomp: seccomp,
	})
	if err != nil {
		return nil, err
	}
	const sentinel = "OBSERVER_SANDBOX_INNER_SENTINEL"
	composed := plan.Argv([]string{sentinel})
	if len(composed) < 2 || composed[len(composed)-1] != sentinel {
		return nil, errors.New("upgrade trial: bwrap plan composition failed")
	}
	host, err := plan.HostArgv(r.observerBin)
	if err != nil {
		return nil, err
	}
	wrap := make([]string, 0, len(host)+len(composed))
	wrap = append(wrap, host...)
	wrap = append(wrap, bwrapPath)
	return append(wrap, composed[:len(composed)-1]...), nil
}

// trialHelpers are the other programs a manager's steps run.
var trialHelpers = map[secupgrade.Manager][]string{
	secupgrade.ManagerNPM:    {"node"},
	secupgrade.ManagerUV:     {"python3"},
	secupgrade.ManagerPoetry: {"python3"},
	secupgrade.ManagerPip:    {"python3"},
}

// trialBinDirs are the folders a plan's programs live in, each with its real
// folder, the virtual environment it belongs to (a pyvenv.cfg beside its
// bin) and the install prefix of a Node package's own script.
func trialBinDirs(p secupgrade.Plan) []string {
	seen := map[string]bool{}
	var dirs []string
	add := func(d string) {
		if d != "" && d != "." && filepath.IsAbs(d) && !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}
	for _, prog := range append([]string{p.Tool}, trialHelpers[p.Manager]...) {
		bin, err := exec.LookPath(prog)
		if err != nil {
			continue
		}
		add(filepath.Dir(bin))
		real, err := filepath.EvalSymlinks(bin)
		if err != nil {
			continue
		}
		rd := filepath.Dir(real)
		add(rd)
		if _, err := os.Stat(filepath.Join(filepath.Dir(rd), "pyvenv.cfg")); err == nil {
			add(filepath.Dir(rd))
		}
		if i := strings.Index(real, string(filepath.Separator)+"lib"+string(filepath.Separator)+"node_modules"+string(filepath.Separator)); i > 0 {
			add(real[:i])
		}
	}
	return dirs
}

// trialBoxEnv is the box's whole environment (nothing else of the daemon's
// passes): PATH, a home in the box's own tmpfs, the caches in the trial's
// cache folder (kept across the steps, removed with the copy), the commit's
// identity and quiet, non-interactive package managers. The guest helper
// adds the gateway's proxy variables. The machine's certificate authority
// settings are kept (trialCAFiles), each file shown read-only.
func trialBoxEnv(ctx context.Context, root string, p secupgrade.Plan, cache, observerDir string) (trialBox, error) {
	if err := os.MkdirAll(cache, 0o700); err != nil {
		return trialBox{}, fmt.Errorf("make the trial's cache folder: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return trialBox{}, err
	}
	bins := trialBinDirs(p)
	pathDirs := append([]string(nil), bins...)
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if filepath.IsAbs(d) && !strings.HasPrefix(d, home+string(filepath.Separator)) && !slices.Contains(pathDirs, d) {
			pathDirs = append(pathDirs, d)
		}
	}
	for _, d := range []string{"/usr/local/bin", "/usr/bin", "/bin"} {
		if !slices.Contains(pathDirs, d) {
			pathDirs = append(pathDirs, d)
		}
	}
	name, email := "Observer upgrade trial", "upgrade-trial@observer.invalid"
	if b, err := trialGit(ctx, root, "config", "user.name"); err == nil && strings.TrimSpace(string(b)) != "" {
		name = strings.TrimSpace(string(b))
	}
	if b, err := trialGit(ctx, root, "config", "user.email"); err == nil && strings.TrimSpace(string(b)) != "" {
		email = strings.TrimSpace(string(b))
	}
	env := []string{
		"PATH=" + strings.Join(pathDirs, string(filepath.ListSeparator)),
		"HOME=" + home, "LANG=C.UTF-8", "TERM=dumb", "CI=1",
		"XDG_CACHE_HOME=" + filepath.Join(cache, "xdg"),
		"GOMODCACHE=" + filepath.Join(cache, "gomod"), "GOCACHE=" + filepath.Join(cache, "gobuild"),
		"GOFLAGS=-modcacherw",
		"npm_config_cache=" + filepath.Join(cache, "npm"), "npm_config_update_notifier=false", "npm_config_fund=false",
		"PIP_CACHE_DIR=" + filepath.Join(cache, "pip"), "PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_NO_INPUT=1",
		"UV_CACHE_DIR=" + filepath.Join(cache, "uv"), "UV_PYTHON_DOWNLOADS=never",
		"POETRY_CACHE_DIR=" + filepath.Join(cache, "poetry"), "POETRY_VIRTUALENVS_IN_PROJECT=true", "POETRY_NO_INTERACTION=1",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=" + name, "GIT_AUTHOR_EMAIL=" + email, "GIT_COMMITTER_NAME=" + name, "GIT_COMMITTER_EMAIL=" + email,
	}
	caEnv, caRO := trialCAFiles(os.Getenv, observerDir)
	return trialBox{env: append(env, caEnv...), bins: bins, ro: caRO}, nil
}

// trialBox is what every step's box is built from: its whole environment,
// the program folders and the extra read-only files.
type trialBox struct {
	env, bins, ro []string
}

// trialCAFiles keeps the machine's certificate authority settings
// (secupgrade.CAVars): a variable is kept only when it names an absolute
// path to a regular file outside the observer directory that holds PEM
// certificates and no private key, and that file is shown read-only.
// UV_NATIVE_TLS (uv's switch to the system store) is kept when it is on.
func trialCAFiles(getenv func(string) string, observerDir string) (env, ro []string) {
	seen := map[string]bool{}
	if observerDir != "" {
		observerDir = filepath.Clean(observerDir)
	}
	for _, name := range secupgrade.CAVars {
		p := strings.TrimSpace(getenv(name))
		if p == "" || !filepath.IsAbs(p) {
			continue
		}
		p = filepath.Clean(p)
		if observerDir != "" && (p == observerDir || strings.HasPrefix(p, observerDir+string(filepath.Separator))) {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > secupgrade.MaxCABundleBytes {
			continue
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a CA bundle path the machine's own environment names, checked below
		if err != nil || !secupgrade.CertBundle(b) {
			continue
		}
		env = append(env, name+"="+p)
		if !seen[p] {
			seen[p] = true
			ro = append(ro, p)
		}
	}
	if v := strings.ToLower(strings.TrimSpace(getenv("UV_NATIVE_TLS"))); v == "1" || v == "true" {
		env = append(env, "UV_NATIVE_TLS=1")
	}
	return env, ro
}

// trialLockCheck reads the returned commit's lock file and says whether
// it still holds the vulnerable version (nil when the commit is not a
// return ref).
func trialLockCheck(ctx context.Context, repo, ref string, p secupgrade.Plan, f secupgrade.Finding) *secupgrade.LockCheck {
	if !strings.HasPrefix(ref, workspace.ReturnRefPrefix) {
		return nil
	}
	file := secupgrade.LockFile(p.Manager, f.RelPath)
	rel := file
	if p.Subdir != "." {
		rel = p.Subdir + "/" + file
	}
	b, err := trialGit(ctx, repo, "show", ref+":"+rel)
	if err != nil || len(b) > secupgrade.MaxLockBytes {
		b = nil
	}
	c := secupgrade.CheckLock(f, p.Manager, rel, b)
	return &c
}

// trialBringsIn compares the lock file at the trial's start and in the
// returned commit and checks every new package version against the LOCAL
// advisory database (no request; nil when the commit is not a return ref).
func trialBringsIn(ctx context.Context, repo, base, ref string, p secupgrade.Plan, f secupgrade.Finding,
	lookupPackage func(eco, name string) ([]string, error), lookupRecord func(eco, id string) ([]byte, error),
) *secupgrade.BringsIn {
	if !workspace.ValidSHA(base) || !strings.HasPrefix(ref, workspace.ReturnRefPrefix) {
		return nil
	}
	rel := secupgrade.LockFile(p.Manager, f.RelPath)
	if p.Subdir != "." {
		rel = p.Subdir + "/" + rel
	}
	read := func(rev string) []byte {
		b, err := trialGit(ctx, repo, "show", rev+":"+rel)
		if err != nil || len(b) > secupgrade.MaxLockBytes {
			return nil
		}
		return b
	}
	before, ok1 := secupgrade.LockPackages(p.Manager, read(base))
	after, ok2 := secupgrade.LockPackages(p.Manager, read(ref))
	if !ok1 || !ok2 {
		b := secupgrade.CheckBringsIn(rel, false, nil, nil, false, nil, false, "")
		return &b
	}
	added, changed, capped := secupgrade.NewVersions(before, after)
	checked, notChecked := true, ""
	var vulnerable []secupgrade.VulnerablePkg
	// A package with more advisories than one check reads is checked as far
	// as the cut and named: the upgrade is then not checked, never clean.
	var tooMany []string
	for _, pkg := range append(append([]secupgrade.Pkg{}, added...), changed...) {
		ids, _, err := secdepdetail.VersionAdvisories(f.Ecosystem, pkg.Name, pkg.Version, lookupPackage, lookupRecord)
		if errors.Is(err, secdepdetail.ErrTooManyAdvisories) {
			if !slices.Contains(tooMany, pkg.Name) {
				tooMany = append(tooMany, pkg.Name)
			}
			err = nil
		}
		if err != nil {
			checked, notChecked = false, "the local advisory database for "+f.Ecosystem+" could not be read."
			if errors.Is(err, secdepdetail.ErrDatabaseNotInstalled) {
				notChecked = "the local advisory database for " + f.Ecosystem + " is not installed."
			}
			break
		}
		if len(ids) > 0 {
			vulnerable = append(vulnerable, secupgrade.VulnerablePkg{Pkg: pkg, Advisories: ids})
		}
	}
	if checked && len(tooMany) > 0 {
		checked, notChecked = false, secupgrade.NotCheckedTooMany(tooMany, secdepdetail.MaxPackageAdvisories, vulnerable)
	}
	b := secupgrade.CheckBringsIn(rel, true, added, changed, capped, vulnerable, checked, notChecked)
	return &b
}

// trialDiff is the returned branch's diff against the copy's commit, read
// in the project's repository with hardened git, capped.
func trialDiff(ctx context.Context, repo, base, ref string, max int) (string, bool) {
	if !workspace.ValidSHA(base) || !strings.HasPrefix(ref, workspace.ReturnRefPrefix) {
		return "", false
	}
	out, err := trialGit(ctx, repo, "diff", "--no-ext-diff", "--no-textconv", "--no-color", base, ref, "--")
	if err != nil {
		return "", false
	}
	if len(out) > max {
		return string(out[:max]), true
	}
	return string(out), false
}

// removeTrialCopy removes a trial's managed run folder. Go's module cache
// is written read-only, so every folder is made writable first.
func removeTrialCopy(dir string) error {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o700) //nolint:gosec // G302: the trial's own folder, removed next
		}
		return nil
	})
	return os.RemoveAll(dir)
}

// withoutRecheckMatch cuts the host helper's "the launch re-check measured
// ... they match the plan" line from a step's output: it is the box's own
// note, not the project's, and it comes first in every step. A re-check that
// did not match or did not run keeps its line.
func withoutRecheckMatch(out string) string {
	line, rest, ok := strings.Cut(out, "\n")
	if ok && strings.HasPrefix(line, "observer sandbox: the launch re-check measured ") && strings.HasSuffix(strings.TrimSpace(line), "match the plan") {
		return strings.TrimLeft(rest, "\r\n")
	}
	return out
}

// trialTail keeps the last max bytes written to it.
type trialTail struct {
	mu  sync.Mutex
	max int
	b   []byte
	cut bool
}

func (t *trialTail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if over := len(t.b) - t.max; t.max > 0 && over > 0 {
		t.b = append(t.b[:0], t.b[over:]...)
		t.cut = true
	}
	return len(p), nil
}

func (t *trialTail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}

// trialDir is the records folder.
func (u *upgradeTrialRunner) trialDir() string {
	return filepath.Join(u.observerDir, upgradeTrialDirName)
}

// write stores a record (0600, through a temporary file and a rename).
func (u *upgradeTrialRunner) write(rec dashapi.UpgradeTrial) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := os.MkdirAll(u.trialDir(), 0o700); err != nil {
		return fmt.Errorf("upgrade trial: %w", err)
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("upgrade trial: %w", err)
	}
	tmp, err := os.CreateTemp(u.trialDir(), ".trial-*")
	if err != nil {
		return fmt.Errorf("upgrade trial: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("upgrade trial: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("upgrade trial: %w", err)
	}
	return os.Rename(tmp.Name(), filepath.Join(u.trialDir(), rec.ID+".json"))
}

// settle reads a record: one still "running" that is not this daemon's
// active trial was cut short (the daemon stopped), and reads so.
func (u *upgradeTrialRunner) settle(rec dashapi.UpgradeTrial) dashapi.UpgradeTrial {
	if rec.State != "running" {
		return rec
	}
	if a := u.active.Load(); a != nil && *a == rec.ID {
		return rec
	}
	rec.State = "done"
	var outcomes []secupgrade.Outcome
	for _, s := range rec.Steps {
		outcomes = append(outcomes, s.Outcome)
	}
	rec.Verdict = secupgrade.Classify("the trial was cut short: the daemon stopped while it ran", outcomes)
	return rec
}

// Trial implements dashapi.UpgradeTrials.
func (u *upgradeTrialRunner) Trial(id string) (dashapi.UpgradeTrial, bool) {
	if !sandboxrelay.ValidRunID(id) {
		return dashapi.UpgradeTrial{}, false
	}
	b, err := readRegularCapped(filepath.Join(u.trialDir(), id+".json"), upgradeTrialRecordMax)
	if err != nil {
		return dashapi.UpgradeTrial{}, false
	}
	var rec dashapi.UpgradeTrial
	if json.Unmarshal(b, &rec) != nil || rec.ID != id {
		return dashapi.UpgradeTrial{}, false
	}
	return u.settle(rec), true
}

// Recent implements dashapi.UpgradeTrials: newest first.
func (u *upgradeTrialRunner) Recent(n int) []dashapi.UpgradeTrial {
	entries, err := os.ReadDir(u.trialDir())
	if err != nil {
		return []dashapi.UpgradeTrial{}
	}
	out := []dashapi.UpgradeTrial{}
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		if rec, ok := u.Trial(strings.TrimSuffix(name, ".json")); ok {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt > out[j].StartedAt })
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}
