//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/relaymux"
)

// terminal_sandbox_hosted_kept_linux.go is the home side of a row whose
// agent keeper is started detached by a plain exec (Vendor.KeeperByExec,
// SandHold; the box side is sandbox_guest_keep_linux.go), and the kept run
// state every re-adoption reads.
//
// The run mints a keeper key, keeps it owner-only beside the run's record,
// and starts `sandbox-guest keep` in the box by a one-shot exec with the key
// on that exec's stdin. The keeper owns the agent's PTY and serves the run's
// attach socket; the agent starts at the first attach, which this helper
// makes at once through the attach verb over a pipe exec (attachKeptPTY).
// When that pipe is cut, the helper attaches again (bounded tries); when the
// daemon exits with a mark for the run, the helper leaves the box and its
// agent running, so the next start offers it (hostedKeptHoldOnStop); every
// other stop tears the box down as before. A box that takes no one-shot
// stdin (a Shared SandHold sandbox has no pipe, an older node lacks the
// field) or a keeper that does not come up falls back to the vendor's own
// terminal with no reattach, said on the terminal; nothing ran yet, so
// nothing runs twice.

// hostedRunKeptByExec reports whether a run takes the detached keeper.
func hostedRunKeptByExec(v sandboxremote.Vendor) bool {
	return v.KeeperByExec && hostedGuestReattachOn(v)
}

// hostedKeeperStart starts the detached keeper in the box and returns once
// it serves; a variable so a test can stand in for the vendor.
var hostedKeeperStart = func(ctx context.Context, r *hostedRun, argv []string, key []byte) error {
	rows, cols := r.t.size()
	full := append([]string{
		r.layout.Binary, "sandbox-guest", guestKeepVerb, "--run", r.plan.RunID,
		"--rows", strconv.Itoa(int(rows)), "--cols", strconv.Itoa(int(cols)), "--",
	}, argv...)
	errBuf := &hostedCappedBuffer{max: 8 << 10}
	p, err := r.client.Exec(ctx, r.rec.VendorID, sandboxremote.ExecSpec{
		Argv: full, Env: r.agentEnv(), Cwd: r.layout.Workspace,
		StdinData: []byte(hex.EncodeToString(key) + "\n"), Stderr: errBuf,
	})
	if err != nil {
		return err
	}
	defer p.Close()
	out, _ := io.ReadAll(io.LimitReader(p, 8<<10))
	code, err := p.Wait(ctx)
	if err != nil {
		return err
	}
	if code != 0 || !bytes.Contains(out, []byte(guestKeepReady)) {
		return fmt.Errorf("it exited %d: %s", code, hostedFirstLine(append(out, errBuf.bytes()...)))
	}
	return nil
}

// hostedKeptAttach is one attach of the run's terminal to its kept agent; a
// variable so a test can stand in for the vendor.
var hostedKeptAttach = func(ctx context.Context, r *hostedRun, term io.ReadWriteCloser, key []byte, setMux func(*relaymux.Host)) (int, error) {
	return r.attachKeptPTY(ctx, term, key, setMux)
}

// hostedKeptHoldOnStop decides, at a stop, whether the box and its agent
// are left running for the next start to offer (a daemon exit marked the
// run); a variable so a test can stand in.
var hostedKeptHoldOnStop = func(r *hostedRun) bool {
	return hostedConsumeDaemonExitMark(r.plan.ObserverDir, r.plan.RunID, time.Now())
}

// hostedCountingTerm is the terminal, counting what reached it (an attach
// that showed nothing never started the agent).
type hostedCountingTerm struct {
	in  io.Reader
	out io.Writer
	n   atomic.Int64
}

func (c *hostedCountingTerm) Read(b []byte) (int, error) { return c.in.Read(b) }
func (c *hostedCountingTerm) Write(b []byte) (int, error) {
	n, err := c.out.Write(b)
	c.n.Add(int64(n))
	return n, err
}
func (c *hostedCountingTerm) Close() error { return nil }

// hostedAttachResult is one attach's end.
type hostedAttachResult struct {
	code int
	err  error
}

// keptAttach runs one attach beside the terminal's stop. stopped carries
// the stop's reason when the stop came first (the attach is then ended).
func (r *hostedRun) keptAttach(ctx context.Context, term io.ReadWriteCloser, key []byte, setMux func(*relaymux.Host)) (hostedAttachResult, string, bool) {
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan hostedAttachResult, 1)
	go func() {
		code, err := hostedKeptAttach(actx, r, term, key, setMux)
		done <- hostedAttachResult{code, err}
	}()
	select {
	case res := <-done:
		return res, "", false
	case reason := <-r.t.stopped:
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		return hostedAttachResult{}, reason, true
	}
}

// runKeptByExec runs the agent under the detached keeper (KeeperByExec).
func (r *hostedRun) runKeptByExec(ctx context.Context, argv []string) (int, error) {
	dir, run := r.plan.ObserverDir, r.plan.RunID
	noReattach := func(why string) (int, error) {
		_ = os.Remove(hostedKeeperKeyPath(dir, run))
		if r.rec.Extra[sandboxremote.ExtraGuestAttach] != "" {
			delete(r.rec.Extra, sandboxremote.ExtraGuestAttach)
			_ = hostedSaveRecord(dir, r.rec)
		}
		r.say("%s, so this run has no reattach: the agent runs on the box's own terminal, which ends when this connection goes", why)
		return r.runVendorPTY(ctx, argv)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return noReattach("no keeper key could be made (" + err.Error() + ")")
	}
	if err := hostedSaveKeeperKey(dir, run, key); err != nil {
		return noReattach("the keeper key could not be kept on this machine (" + err.Error() + ")")
	}
	if err := hostedKeeperStart(ctx, r, argv, key); err != nil {
		if errors.Is(err, sandboxremote.ErrNotSupported) {
			return noReattach(r.vendor.Name + " takes no one-shot stdin for this box (a Shared sandbox has no pipe, or the node predates it)")
		}
		return noReattach("the agent's keeper did not start in the box (" + sandboxremote.Redact(err.Error(), r.cred.Secrets()) + ")")
	}
	r.setExtra(map[string]string{sandboxremote.ExtraGuestAttach: "1"})
	r.rec.SecretFiles = append(r.rec.SecretFiles, hostedKeeperKeyPath(dir, run))
	_ = hostedSaveRecord(dir, r.rec)

	// The terminal's resizes go to the current attach's mux, until this
	// run's attaches end.
	var curMux atomic.Pointer[relaymux.Host]
	attachesDone := make(chan struct{})
	defer close(attachesDone)
	go func() {
		for {
			select {
			case <-attachesDone:
				return
			case _, ok := <-r.t.resized:
				if !ok {
					return
				}
				if h := curMux.Load(); h != nil {
					rr, cc := r.t.size()
					_ = h.Resize(rr, cc)
				}
			}
		}
	}()
	first := true
	fails := 0
	var last error
	for {
		term := &hostedCountingTerm{in: r.t.in, out: termNoNUL{w: r.t.out}}
		res, reason, stopped := r.keptAttach(ctx, term, key, curMux.Store)
		curMux.Store(nil)
		if stopped {
			return r.keptStopped(reason)
		}
		shown := term.n.Load() > 0
		end := hostedClassifyAttach(res)
		if end == hostedAttachAgentExited {
			r.agentExited = true
			return res.code, nil
		}
		if first && !shown && end == hostedAttachNotStarted {
			// The first attach never reached the keeper, so no agent
			// started: the box's own terminal starts it, once. An attach
			// the keeper took may have started it, so that one is
			// re-attached instead (reattach review, item 8).
			return noReattach("the agent's keeper could not be attached")
		}
		first = false
		if shown {
			fails = 0
		}
		last = res.err
		if last == nil {
			last = errors.New("the attach to the kept agent failed")
		}
		if fails >= hostedInRunReattachTries || ctx.Err() != nil {
			r.cutStream(last)
			return 1, nil
		}
		fails++
		r.say("the connection to the box was cut; re-attaching this terminal to the kept agent (attempt %d of %d)", fails, hostedInRunReattachTries)
		if fails > 1 {
			select {
			case <-ctx.Done():
			case reason := <-r.t.stopped:
				return r.keptStopped(reason)
			case <-time.After(hostedInRunReattachWait):
			}
		}
	}
}

// keptStopped ends a kept run's terminal at a stop: a daemon exit that
// marked the run leaves the box and its agent running for the next start to
// offer; any other stop ends the run (the box is torn down).
func (r *hostedRun) keptStopped(reason string) (int, error) {
	if hostedKeptHoldOnStop(r) {
		r.keptForReattach = true
		return 129, nil
	}
	return 129, fmt.Errorf("stopped (%s)", reason)
}

// ---- the kept run state ------------------------------------------------------

// hostedKeptStateVersion is the kept state's version.
const hostedKeptStateVersion = 1

// hostedKeptState is what a re-adoption needs to run the keep-alive and the
// run's own teardown (the transcripts and the staged diff pulled before the
// delete): the run's plan (without the upload manifest), where the box's
// work starts, and when the run started. Owner-only beside the keeper key,
// deleted with the record (Record.SecretFiles). No secret is in it.
type hostedKeptState struct {
	V          int            `json:"v"`
	Plan       hostedPlanFile `json:"plan"`
	UploadBase hostedDiffBase `json:"upload_base"`
	Start      time.Time      `json:"start"`
}

// hostedKeptStatePath is a run's kept state.
func hostedKeptStatePath(observerDir, runID string) string {
	return filepath.Join(hostedSecretsDir(observerDir), runID+".kept.json")
}

// saveKeptState writes the run's kept state and names it in the record's
// secret files (best-effort: a run without it is still re-adopted, with a
// partial teardown).
func (r *hostedRun) saveKeptState() {
	plan := r.plan
	plan.Files = nil
	plan.UploadListing = hostedUploadListing{}
	b, err := json.Marshal(hostedKeptState{V: hostedKeptStateVersion, Plan: plan, UploadBase: r.uploadBase, Start: r.start})
	if err != nil {
		return
	}
	dir := hostedSecretsDir(r.plan.ObserverDir)
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	p := hostedKeptStatePath(r.plan.ObserverDir, r.plan.RunID)
	if os.WriteFile(p, b, 0o600) != nil {
		return
	}
	for _, f := range r.rec.SecretFiles {
		if f == p {
			return
		}
	}
	r.rec.SecretFiles = append(r.rec.SecretFiles, p)
}

// hostedReadKeptState reads a run's kept state.
func hostedReadKeptState(observerDir, runID string) (hostedKeptState, error) {
	b, err := hostedReadOwnerOnly(hostedKeptStatePath(observerDir, runID), 4<<20)
	if err != nil {
		return hostedKeptState{}, err
	}
	var s hostedKeptState
	if err := json.Unmarshal(b, &s); err != nil {
		return hostedKeptState{}, err
	}
	if s.V != hostedKeptStateVersion || s.Plan.RunID != runID {
		return hostedKeptState{}, errors.New("the kept run state is for another run or version")
	}
	return s, nil
}

// hostedReadOwnerOnly reads an owner-only regular file (never through a
// link), at most limit bytes.
func hostedReadOwnerOnly(p string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // G304: a run's own file under the state dir
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || fi.Size() > limit {
		return nil, fmt.Errorf("%s is not an owner-only regular file", filepath.Base(p))
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// ---- re-adoption --------------------------------------------------------------

func init() {
	hostedAdoptAndEnd = hostedAdoptAndEndLinux
	hostedAdoptCredPrepare = hostedAdoptCredPrepareLinux
}

// hostedAdoptCredPrepareLinux extends the run's credential record to the
// end of its kept plan's life under the limits in force (reattach review,
// items 3 and round 2 item 2), before the adoption re-opens the relay.
func hostedAdoptCredPrepareLinux(observerDir string, rec sandboxremote.Record, limits hostedAdoptLimits) {
	f := hostedCredAdoptHook
	if f == nil {
		return
	}
	run := &hostedRun{rec: rec, start: rec.CreatedAt}
	run.plan.RunID, run.plan.ObserverDir = rec.RunID, observerDir
	if ks, err := hostedReadKeptState(observerDir, rec.RunID); err == nil {
		run.plan = ks.Plan
		run.plan.ObserverDir = observerDir
		if !ks.Start.IsZero() {
			run.start = ks.Start
		}
	}
	limits.apply(&run.plan)
	f(run.plan, hostedAdoptUntil(run))
}

// hostedAdoptTermFor builds a re-adoption's terminal: the real one (its
// resizes, and the hangup or stop that ends the run) on this process's own
// stdin; a variable so a test hands one with its own stop channel.
var hostedAdoptTermFor = func(a hostedAdoptment) (hostedTerm, func()) {
	if f, ok := a.in.(*os.File); ok && f == os.Stdin {
		rt, restore := realHostedTerm()
		unraw := rt.raw()
		return rt, func() { unraw(); restore() }
	}
	return hostedTerm{in: a.in, out: a.out, size: func() (uint16, uint16) { return 24, 80 }}, func() {}
}

// hostedAdoptAndEndLinux drives a re-adopted run as its own helper did:
// the box is kept alive and its transcripts pulled on the run's checkpoint
// while the terminal is attached, under the limits in force now (a lowered
// one applies, item 6), and with the run's model key served again (item 3).
// Once the agent's status comes back, or the terminal is closed or stopped
// (item 4), the run's own teardown pulls the transcripts and the staged diff
// and then deletes the box, and a delete that fails is an error (item 8); a
// daemon exit that marked the run holds it again instead. An attach that
// fails returns its error and leaves the box as it was.
func hostedAdoptAndEndLinux(ctx context.Context, a hostedAdoptment) error {
	t, undo := hostedAdoptTermFor(a)
	defer undo()
	run := hostedAdoptRun(a.observerDir, a.rec, a.v, a.c, a.cred, sandbox.HostArgs{}, t)
	run.ingest = hostedOpenIngester
	run.start = a.rec.CreatedAt
	if ks, err := hostedReadKeptState(a.observerDir, a.rec.RunID); err == nil {
		run.plan = ks.Plan
		run.plan.ObserverDir = a.observerDir
		run.uploadBase = ks.UploadBase
		if !ks.Start.IsZero() {
			run.start = ks.Start
		}
	} else {
		run.say("this run's plan was not kept (%v), so no keep-alive runs and the transcripts pulled at its end may be fewer", err)
	}
	a.limits.apply(&run.plan)
	// A gateway run's key is taken over with the run: renewed on each
	// extension here and revoked at its end (S10). The credential record was
	// already extended before the relay re-opened (hostedAdoptCredPrepare,
	// reattach review round 2); extending it again here would write over
	// the re-open's new token hash.
	run.gatewayAdopt(ctx)
	if run.plan.KeepAliveSeconds > 0 {
		run.t.out = &hostedLockedWriter{w: run.t.out}
	}
	kaCtx, stopKeepAlive := context.WithCancel(ctx)
	kaDone := make(chan time.Time, 1)
	go func() { kaDone <- run.keepAlive(kaCtx) }()
	stopCheckpoints := run.checkpoints(kaCtx)
	attachErr := hostedAdoptAttach(ctx, run, a)
	stopCheckpoints()
	stopKeepAlive()
	if dl := <-kaDone; dl.After(run.rec.Deadline) {
		run.rec.Deadline = dl
		_ = hostedSaveRecord(a.observerDir, run.rec)
	}
	if attachErr != nil {
		run.gatewayRelease()
		return attachErr
	}
	if run.keptForReattach {
		run.gatewayRelease()
		run.hold(ctx)
		run.say("this machine's daemon stopped: the %s box %s is kept with the agent running in it, and its next start offers it to re-attach (observer sandbox hosted adopt %s); unless re-attached it stops by itself at %s", run.vendor.Name, run.rec.VendorID, run.rec.RunID, run.rec.Deadline.UTC().Format(time.RFC3339))
		return nil
	}
	a.stopRelay()
	run.teardown(context.WithoutCancel(ctx))
	run.gatewayEnd(context.WithoutCancel(ctx), "run_settled")
	if f := hostedCredTeardownHook; f != nil {
		f(run.plan)
	}
	if run.rec.State != sandboxremote.StateGone {
		return fmt.Errorf("run %s: the %s box %s was not deleted (%s); it stays listed under Hosted sandboxes, where Delete retries it", run.rec.RunID, run.vendor.Name, run.rec.VendorID, run.rec.LastError)
	}
	return nil
}

// hostedAdoptAttach bridges the re-adopted terminal to the agent and returns
// once the agent's status came back or the terminal was stopped (nil; a
// stop that a daemon exit marked sets run.keptForReattach), or the attach
// failed (its error; the box is left as it was). A lost attach is an error,
// never the agent's end (item 1).
func hostedAdoptAttach(ctx context.Context, run *hostedRun, a hostedAdoptment) error {
	redact := func(err error) error { return errors.New(sandboxremote.Redact(err.Error(), a.cred.Secrets())) }
	if !a.guest {
		p, err := a.c.Reattach(ctx, a.rec.VendorID, a.pid)
		if err != nil {
			return redact(err)
		}
		fmt.Fprint(a.out, hostedAdoptNotice(a.rec.RunID, a.v.Name, a.relayNote))
		go func() { _, _ = io.Copy(p, run.t.in) }()
		copied := make(chan struct{})
		go func() { _, _ = io.Copy(termNoNUL{w: run.t.out}, p); close(copied) }()
		select {
		case <-copied:
			// A stream cut before the agent's status is not its end.
			if _, err := p.Wait(ctx); err != nil {
				return fmt.Errorf("run %s: the attach was lost (%w); the box and its agent are left as they were: re-attach again or delete it", a.rec.RunID, redact(err))
			}
		case reason := <-run.t.stopped:
			// The terminal was closed or stopped: the run ends here, its
			// box deleted, rather than billed until its stop time.
			_ = p.Close()
			// The output copy ends with the stream; the terminal is written
			// once it has.
			select {
			case <-copied:
			case <-time.After(5 * time.Second):
			}
			run.say("stopped (%s): ending the run and deleting its box", reason)
		}
		return nil
	}
	key, err := hostedReadKeeperKey(a.observerDir, a.rec.RunID)
	if err != nil {
		return fmt.Errorf("the run's PTY keeper key: %w (a run started before the keeper key cannot be re-attached; delete it instead)", err)
	}
	fmt.Fprint(a.out, hostedAdoptNotice(a.rec.RunID, a.v.Name, a.relayNote))
	res, reason, stopped := run.keptAttach(ctx, hostedTermConn{in: run.t.in, out: termNoNUL{w: run.t.out}}, key, nil)
	if stopped {
		if _, serr := run.keptStopped(reason); !run.keptForReattach {
			run.say("%v: ending the run and deleting its box", serr)
		}
		return nil
	}
	switch hostedClassifyAttach(res) {
	case hostedAttachAgentExited:
		return nil
	case hostedAttachNotStarted:
		if res.err != nil {
			return redact(res.err)
		}
		return fmt.Errorf("run %s: the attach did not reach the kept agent (exit %d); the box is left as it was", a.rec.RunID, res.code)
	}
	if res.err != nil {
		return fmt.Errorf("run %s: the attach was lost (%w); the box and its agent are left as they were: re-attach again or delete it", a.rec.RunID, redact(res.err))
	}
	return fmt.Errorf("run %s: the attach was lost (another attach took the agent, or the stream was cut); the box and its agent are left as they were: re-attach again or delete it", a.rec.RunID)
}
