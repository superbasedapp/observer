package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/listenhandover"
	"github.com/marmutapp/superbased-observer/internal/service"
)

// restart_respawn.go: operator ruling L-495 (2026-12-15): the dashboard's
// Restart and `observer restart` work on native Windows too.
//
// On unix the daemon restarts in place: it re-executes itself (execve, same
// pid) and hands the proxy's listening socket to the new image
// (proxy_handover.go), so the port never stops answering. Windows has no
// execve and no way to pass a socket across one, so there the daemon
// restarts by starting a second copy of itself and watching it, the way the
// in-place update supervises its successor (update_handshake.go):
//
//  1. the routes that reach this proxy come off, as for any restart that
//     cannot hand the socket over (service.DecideStopRoutes, "restart
//     without a hand-over"; a route an `observer restart` already holds, or
//     your organization's, stays as it is);
//  2. the second daemon starts with the same executable, arguments and log
//     and a one-time handshake (two environment variables naming a nonce and
//     a file). It opens the database and starts everything, then finds the
//     proxy and dashboard ports still taken and writes "waiting";
//  3. this daemon closes those two sockets (listenhandover.Resumable: the
//     servers keep running, requests already accepted finish here) and the
//     second one binds them, within its 25 ms retry, and writes "ready";
//  4. this daemon gives up its other listeners at once (the session-attach
//     channel, the OTLP receiver and every other one bound through
//     daemon_listeners.go, which the new daemon is waiting to bind), ends
//     keep-alives on the proxy and the dashboard so every client's next
//     request opens a new connection to the new daemon, finishes what it
//     was serving (bounded) and exits; the new daemon puts the routes back
//     once its proxy answers.
//
// When the second daemon fails, exits or hangs before "ready", this one
// stops it, binds its sockets again, puts the routes back and keeps
// serving: the machine is never left without a daemon. The failure is kept
// for GET /api/admin/restart, so the dashboard's overlay stops waiting and
// says why.
//
// The port is closed only for the moment between step 3's close and the new
// daemon's bind, with the routes off; a session that already holds the
// proxy's address can see one refused connection in that moment, which its
// own retry covers. That is the honest difference from unix's hand-over.

// selfRestartMechanism is how this daemon restarts itself. A closed
// vocabulary, reported by GET /api/admin/restart as self_restart.
type selfRestartMechanism string

const (
	// selfRestartNone: the daemon cannot restart itself.
	selfRestartNone selfRestartMechanism = ""
	// selfRestartExec: execve in place (unix), the proxy socket handed over.
	selfRestartExec selfRestartMechanism = "in_place"
	// selfRestartRespawn: a watched second daemon (native Windows).
	selfRestartRespawn selfRestartMechanism = "respawn"
)

// selfRestartInputs is what the choice reads.
type selfRestartInputs struct {
	// ExecReplace: this OS can re-exec the daemon in place.
	ExecReplace bool
	// Respawn: this build can start and watch a second daemon.
	Respawn bool
	// ForceRespawn: OBSERVER_RESTART_MODE=respawn, the diagnostic that
	// runs the Windows restart on unix (docs/daemon-restart-runbook.md).
	ForceRespawn bool
}

type selfRestartRule struct {
	name  string
	match func(selfRestartInputs) bool
	mech  selfRestartMechanism
}

// selfRestartRules is the ordered choice (CLAUDE.md rule 5); the first match
// wins. One test case per row (restart_respawn_test.go).
var selfRestartRules = []selfRestartRule{
	{"respawn asked for", func(in selfRestartInputs) bool { return in.ForceRespawn && in.Respawn }, selfRestartRespawn},
	{"re-exec in place", func(in selfRestartInputs) bool { return in.ExecReplace }, selfRestartExec},
	{"start and watch a second daemon", func(in selfRestartInputs) bool { return in.Respawn }, selfRestartRespawn},
	{"cannot restart itself", func(selfRestartInputs) bool { return true }, selfRestartNone},
}

// decideSelfRestart walks selfRestartRules.
func decideSelfRestart(in selfRestartInputs) selfRestartMechanism {
	for _, r := range selfRestartRules {
		if r.match(in) {
			return r.mech
		}
	}
	return selfRestartNone
}

// restartModeEnv is the diagnostic that runs the respawn restart where the
// in-place one would be used ("respawn"); any other value is ignored.
const restartModeEnv = "OBSERVER_RESTART_MODE"

var (
	selfRestartOnce sync.Once
	selfRestartMech selfRestartMechanism
)

// processSelfRestart is this process's mechanism, chosen once.
func processSelfRestart() selfRestartMechanism {
	selfRestartOnce.Do(func() {
		selfRestartMech = decideSelfRestart(selfRestartInputs{
			ExecReplace:  reexecSupported(),
			Respawn:      true,
			ForceRespawn: strings.EqualFold(strings.TrimSpace(os.Getenv(restartModeEnv)), string(selfRestartRespawn)),
		})
	})
	return selfRestartMech
}

// The handshake between a restarting daemon and the one it starts.
const (
	// respawnNonceEnv carries the one-time nonce; respawnFileEnv the file
	// the new daemon writes its state to (temp file + rename).
	respawnNonceEnv = "OBSERVER_RESTART_HANDSHAKE"
	respawnFileEnv  = "OBSERVER_RESTART_HANDSHAKE_FILE"

	// The states the new daemon writes, each followed by the nonce.
	respawnStateWaiting = "waiting"
	respawnStateReady   = "ready"
	respawnStateFail    = "fail"
)

// Bounds of the respawn. A var block so tests shorten them.
var (
	// respawnStartBound: how long the new daemon may take to open the
	// database and reach its listeners (a schema migration included).
	respawnStartBound = 90 * time.Second
	// respawnBindBound: how long, once this daemon closed its sockets, the
	// new one may take to bind them and say so.
	respawnBindBound = 15 * time.Second
	// respawnBindRetry: how often the new daemon tries the ports again.
	respawnBindRetry = 25 * time.Millisecond
	// respawnResumeBound: how long this daemon tries to bind its sockets
	// again after a failed restart.
	respawnResumeBound = 10 * time.Second
	// respawnPoll: how often the parent reads the handshake file.
	respawnPoll = 50 * time.Millisecond
	// respawnFlushDelay lets the restart route's response flush first.
	respawnFlushDelay = 300 * time.Millisecond
	// respawnSayBound: how long the new daemon keeps trying to write a
	// state to the handshake file. On Windows the rename fails while the
	// parent has the file open to read it, so it is tried again.
	respawnSayBound = 3 * time.Second
	// respawnSayRetry: how often a write that did not land is tried again.
	respawnSayRetry = 20 * time.Millisecond
)

// errRestartInProgress: a restart is already running in this daemon.
var errRestartInProgress = errors.New("a restart is already running")

// respawnProcess is the second daemon, as the parent sees it.
type respawnProcess interface {
	// Kill stops it at once.
	Kill() error
	// Wait waits for it to exit. A goroutine waits on it for the whole
	// restart; after a hand-off it is left waiting until this process
	// exits, which leaves the new daemon running.
	Wait() (*os.ProcessState, error)
}

// respawnFailure is the last restart that did not take.
type respawnFailure struct {
	At     time.Time
	Reason string
}

// respawnRestarter is this daemon's respawn restart: one per process
// (processRespawn), the one owner of its state.
type respawnRestarter struct {
	mu        sync.Mutex
	running   bool
	failure   respawnFailure
	listeners map[string]*listenhandover.Resumable
	// holdRoutes takes the routes to this proxy off before the port changes
	// hands (it reports whether any came off); putBack puts a pending hold
	// back once this proxy serves. Both are set once the daemon knows its
	// proxy port (setRoutes); nil means there is no proxy to route to.
	holdRoutes func() bool
	putBack    func(ctx context.Context)
	// owner says who decides about this machine's proxy routes (nil: no
	// proxy, or not known yet).
	owner func() service.RouteOwner

	// handedOver: the new daemon said "ready"; this one is ending.
	handedOver atomic.Bool
	// handOverHooks run once the new daemon serves the ports (the proxy's
	// and the dashboard's EndKeepAlives; onHandOver).
	handOverHooks []func()
	// handedOverCh closes at the hand-over (untilHandOver).
	handedOverCh   chan struct{}
	handedOverOnce sync.Once

	// Seams.
	spawn    func(argv, env []string) (respawnProcess, error)
	argv     func() []string
	environ  func() []string
	stateDir func() string
	inFlight func() int
	drain    func(retryAfter time.Duration)
	// releaseSecondary gives up every other listener once the new daemon
	// serves the ports (processDaemonListeners.release).
	releaseSecondary func() error
	now              func() time.Time
	sleep            func(time.Duration)
	log              io.Writer
}

// processRespawn is this process's respawn restarter.
var processRespawn = newRespawnRestarter()

func newRespawnRestarter() *respawnRestarter {
	return &respawnRestarter{
		listeners:        map[string]*listenhandover.Resumable{},
		handedOverCh:     make(chan struct{}),
		spawn:            spawnRespawnDaemon,
		argv:             func() []string { return append([]string(nil), os.Args...) },
		environ:          os.Environ,
		stateDir:         respawnStateDir,
		inFlight:         func() int { return updateDrainGate().InFlight() },
		drain:            func(d time.Duration) { updateDrainGate().BeginDrain(d) },
		releaseSecondary: func() error { return processDaemonListeners.release() },
		now:              time.Now,
		sleep:            time.Sleep,
		log:              os.Stderr,
	}
}

// respawnStateDir is where the handshake file lives: the observer state dir
// beside the default database, else the temp dir.
func respawnStateDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		dir := filepath.Join(home, ".observer")
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			return dir
		}
	}
	return os.TempDir()
}

// wrap returns ln as a Resumable registered under name (proxy, dashboard)
// when this process restarts by respawn; otherwise ln itself.
func (r *respawnRestarter) wrap(name string, ln net.Listener, addr string) net.Listener {
	if processSelfRestart() != selfRestartRespawn {
		return ln
	}
	res := listenhandover.NewResumable(ln, "tcp", addr)
	r.mu.Lock()
	r.listeners[name] = res
	r.mu.Unlock()
	return res
}

// setRoutes records the route hold and put-back for this daemon's proxy,
// and who decides about its routes.
func (r *respawnRestarter) setRoutes(hold func() bool, putBack func(ctx context.Context), owner func() service.RouteOwner) {
	r.mu.Lock()
	r.holdRoutes, r.putBack, r.owner = hold, putBack, owner
	r.mu.Unlock()
}

// onHandOver adds a hook that runs once the new daemon serves the ports.
func (r *respawnRestarter) onHandOver(fn func()) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.handOverHooks = append(r.handOverHooks, fn)
	r.mu.Unlock()
}

// untilHandOver returns a context that ends with parent or at the
// hand-over, whichever comes first. A background loop that owns shared
// state on disk runs under it, so the old daemon stops writing that state
// the moment the new daemon took over, while it still finishes the
// requests it was serving (the guard posture: two writers read each
// other's writes as tampering, a false High guard event).
func (r *respawnRestarter) untilHandOver(parent context.Context) context.Context {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		defer cancel()
		select {
		case <-r.handedOverCh:
		case <-ctx.Done():
		}
	}()
	return ctx
}

// endOwnedLoops ends every context untilHandOver returned: at the
// respawn's hand-over, and when an in-place update releases the daemon's
// listeners to its new binary (start.go), whose successor owns that state
// from then on.
func (r *respawnRestarter) endOwnedLoops() {
	if r.handedOverCh != nil {
		r.handedOverOnce.Do(func() { close(r.handedOverCh) })
	}
}

// lastFailure is the last respawn restart that did not take (zero when none).
func (r *respawnRestarter) lastFailure() respawnFailure {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failure
}

// begin claims the one restart this process runs at a time.
func (r *respawnRestarter) begin() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		return false
	}
	r.running = true
	return true
}

// schedule starts the restart after the route's response flushed; cancel
// ends this daemon once the new one serves.
func (r *respawnRestarter) schedule(cancel context.CancelFunc) error {
	if !r.begin() {
		return errRestartInProgress
	}
	go func() {
		r.sleep(respawnFlushDelay)
		r.run(context.Background(), cancel)
	}()
	return nil
}

// run is the restart (see the file comment). It returns once this daemon is
// ending (success) or serving again (failure).
func (r *respawnRestarter) run(ctx context.Context, cancel context.CancelFunc) {
	r.mu.Lock()
	hold, putBack := r.holdRoutes, r.putBack
	r.mu.Unlock()
	tookOff := false
	if hold != nil {
		tookOff = hold()
	}
	err := r.handOff(ctx)
	if err == nil {
		r.handedOver.Store(true)
		fmt.Fprintln(r.log, "restart: the new daemon serves the ports; this one gives up its other listeners, finishes what it was serving and exits")
		r.handOver()
		r.finish()
		cancel()
		return
	}
	r.mu.Lock()
	r.failure = respawnFailure{At: r.now().UTC(), Reason: err.Error()}
	r.running = false
	r.mu.Unlock()
	fmt.Fprintf(r.log, "WARN restart: %v; this daemon keeps running and serving\n", err)
	if tookOff && putBack != nil {
		pctx, pcancel := context.WithTimeout(ctx, respawnResumeBound)
		putBack(pctx)
		pcancel()
	}
}

// handOff starts the second daemon and passes the ports to it. On any
// failure the second daemon is stopped and this daemon's sockets are bound
// again before it returns.
func (r *respawnRestarter) handOff(ctx context.Context) error {
	nonce, err := respawnNonce()
	if err != nil {
		return fmt.Errorf("the restart could not start: %w", err)
	}
	file := filepath.Join(r.stateDir(), "restart-handshake-"+nonce)
	defer func() { _ = os.Remove(file) }()
	child, err := r.spawn(r.argv(), predecessorEnv(respawnEnv(r.environ(), nonce, file), os.Getpid()))
	if err != nil {
		return fmt.Errorf("the new daemon could not be started: %w", err)
	}
	exited := make(chan struct{})
	go func() {
		_, _ = child.Wait()
		close(exited)
	}()
	fail := func(cause error) error {
		_ = child.Kill()
		select {
		case <-exited:
		case <-time.After(respawnResumeBound):
		}
		if rerr := r.resumeListeners(); rerr != nil {
			return fmt.Errorf("%w; binding this daemon's ports again failed too: %w", cause, rerr)
		}
		return cause
	}

	state, why := r.await(ctx, file, nonce, exited, respawnStartBound, respawnStateWaiting, respawnStateReady)
	switch state {
	case respawnStateWaiting, respawnStateReady:
	default:
		return fail(fmt.Errorf("the new daemon did not start: %s", why))
	}
	if err := r.suspendListeners(); err != nil {
		return fail(fmt.Errorf("this daemon could not give its ports up: %w", err))
	}
	if state != respawnStateReady {
		state, why = r.await(ctx, file, nonce, exited, respawnBindBound, respawnStateReady)
		if state != respawnStateReady {
			return fail(fmt.Errorf("the new daemon did not take the ports: %s", why))
		}
	}
	return nil
}

// await polls the handshake file until it names one of want, the child
// exits, it writes fail, or bound passes. It returns the state reached ("" on
// a failure) and, on a failure, why.
func (r *respawnRestarter) await(ctx context.Context, file, nonce string, exited <-chan struct{}, bound time.Duration, want ...string) (string, string) {
	deadline := r.now().Add(bound)
	for {
		state, detail := readRespawnState(file, nonce)
		for _, w := range want {
			if state == w {
				return state, ""
			}
		}
		if state == respawnStateFail {
			return "", "it stopped: " + detail
		}
		select {
		case <-exited:
			if s, _ := readRespawnState(file, nonce); slicesContains(want, s) {
				return s, ""
			}
			return "", "it exited (its log says why)"
		case <-ctx.Done():
			return "", ctx.Err().Error()
		default:
		}
		if !r.now().Before(deadline) {
			return "", fmt.Sprintf("it did not answer within %s", bound)
		}
		r.sleep(respawnPoll)
	}
}

// handOver runs once the new daemon said "ready", never before: the loops
// under untilHandOver stop, every other listener is given up at once (a
// restart that does not take keeps them all), then the hooks end
// keep-alives on the proxy and the dashboard.
func (r *respawnRestarter) handOver() {
	r.endOwnedLoops()
	if r.releaseSecondary != nil {
		if err := r.releaseSecondary(); err != nil {
			fmt.Fprintf(r.log, "WARN restart: some listeners could not be given up, so the new daemon binds them once this one exits: %v\n", err)
		}
	}
	r.mu.Lock()
	hooks := append([]func(){}, r.handOverHooks...)
	r.mu.Unlock()
	for _, fn := range hooks {
		fn()
	}
}

// suspendListeners closes this daemon's proxy and dashboard sockets.
func (r *respawnRestarter) suspendListeners() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, l := range r.listeners {
		if err := l.Suspend(); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// resumeListeners binds the sockets again, retrying while a stopping second
// daemon still holds a port.
func (r *respawnRestarter) resumeListeners() error {
	r.mu.Lock()
	ls := make(map[string]*listenhandover.Resumable, len(r.listeners))
	for k, v := range r.listeners {
		ls[k] = v
	}
	r.mu.Unlock()
	deadline := r.now().Add(respawnResumeBound)
	var errs []string
	for name, l := range ls {
		for l.Suspended() {
			err := l.Resume()
			if err == nil {
				break
			}
			if !r.now().Before(deadline) {
				errs = append(errs, name+": "+err.Error())
				break
			}
			r.sleep(respawnBindRetry * 4)
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// finish lets this daemon's proxied requests in flight end (bounded); a
// request arriving on a kept-alive connection meanwhile gets 503 with
// Retry-After and comes back on a new connection to the new daemon.
func (r *respawnRestarter) finish() {
	r.drain(time.Second)
	deadline := r.now().Add(restartDrainBound)
	for r.inFlight() > 0 && r.now().Before(deadline) {
		r.sleep(restartDrainPoll)
	}
}

// respawnNonce is a fresh one-time nonce.
func respawnNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// respawnEnv is env with the handshake variables set (earlier values
// removed).
func respawnEnv(env []string, nonce, file string) []string {
	out := make([]string, 0, len(env)+2)
	for _, kv := range env {
		if strings.HasPrefix(kv, respawnNonceEnv+"=") || strings.HasPrefix(kv, respawnFileEnv+"=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, respawnNonceEnv+"="+nonce, respawnFileEnv+"="+file)
}

// readRespawnState reads the handshake file: the state when it carries
// nonce, and the rest of the line as its detail.
func readRespawnState(file, nonce string) (state, detail string) {
	b, err := os.ReadFile(file) //nolint:gosec // G304: the handshake file this process named
	if err != nil {
		return "", ""
	}
	line := strings.TrimSpace(string(bytes.SplitN(b, []byte("\n"), 2)[0]))
	fields := strings.SplitN(line, " ", 3)
	if len(fields) < 2 || fields[1] != nonce {
		return "", ""
	}
	if len(fields) == 3 {
		detail = fields[2]
	}
	return fields[0], detail
}

func slicesContains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// --- the new daemon's side ---

// respawnChild is this process's side of a respawn handshake: nil unless a
// restarting daemon started it.
type respawnChild struct {
	nonce, file string

	mu       sync.Mutex
	expected map[string]bool
	bound    map[string]bool
	armed    bool
	// said is the last state that landed in the handshake file.
	said string

	// Seams (nil: the os functions and time.Sleep).
	writeFile func(name string, data []byte, perm os.FileMode) error
	rename    func(oldpath, newpath string) error
	sleep     func(time.Duration)
}

// processRespawnChild is set by claimRespawnHandshake (nil otherwise).
var processRespawnChild *respawnChild

// claimRespawnHandshake reads the handshake variables and removes them from
// the environment, so no process this daemon starts inherits them. It runs
// first thing in main(); only `observer start` uses the result.
func claimRespawnHandshake() {
	processRespawnChild = claimRespawnFrom(os.Getenv, os.Unsetenv)
}

func claimRespawnFrom(get func(string) string, unset func(string) error) *respawnChild {
	nonce, file := strings.TrimSpace(get(respawnNonceEnv)), strings.TrimSpace(get(respawnFileEnv))
	_ = unset(respawnNonceEnv)
	_ = unset(respawnFileEnv)
	if nonce == "" || file == "" {
		return nil
	}
	return &respawnChild{nonce: nonce, file: file, expected: map[string]bool{}, bound: map[string]bool{}}
}

// expect names a listener the new daemon binds before it is ready. Call it
// for each before arm.
func (c *respawnChild) expect(name string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.expected[name] = true
	c.mu.Unlock()
}

// arm marks the expectations complete; with none the daemon is ready now.
func (c *respawnChild) arm() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.armed = true
	c.mu.Unlock()
	c.maybeReady()
}

// bind runs bind until it succeeds or respawnBindBound passes after the
// first refusal (the restarting daemon gives its ports up once this one
// says it is waiting). Outside a respawn it binds once.
func (c *respawnChild) bind(name string, bind func() (net.Listener, error)) (net.Listener, error) {
	ln, err := bind()
	if c == nil || err == nil {
		c.markBound(name, err)
		return ln, err
	}
	c.say(respawnStateWaiting, "")
	deadline := time.Now().Add(respawnBindBound)
	for time.Now().Before(deadline) {
		time.Sleep(respawnBindRetry)
		if ln, err = bind(); err == nil {
			c.markBound(name, nil)
			return ln, nil
		}
	}
	c.say(respawnStateFail, name+" port: "+err.Error())
	return nil, err
}

func (c *respawnChild) markBound(name string, err error) {
	if c == nil || err != nil {
		return
	}
	c.mu.Lock()
	c.bound[name] = true
	c.mu.Unlock()
	c.maybeReady()
}

// fail tells the restarting daemon this one cannot start.
func (c *respawnChild) fail(reason string) {
	if c == nil {
		return
	}
	c.say(respawnStateFail, reason)
}

func (c *respawnChild) maybeReady() {
	c.mu.Lock()
	ready := c.armed
	for n := range c.expected {
		if !c.bound[n] {
			ready = false
		}
	}
	c.mu.Unlock()
	if ready {
		c.say(respawnStateReady, "")
	}
}

// say writes state to the handshake file (temp file + rename, so the parent
// never reads half a line). Ready and fail are final.
func (c *respawnChild) say(state, detail string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.said == respawnStateReady || c.said == respawnStateFail || c.said == state {
		return
	}
	line := state + " " + c.nonce
	if detail != "" {
		line += " " + strings.ReplaceAll(detail, "\n", " ")
	}
	if err := c.write(line + "\n"); err != nil {
		// The parent reads no new state, so it gives up at its own bound
		// and keeps serving; this daemon's log says why.
		fmt.Fprintf(os.Stderr, "WARN restart: the handshake state %q could not be written: %v\n", state, err)
		return
	}
	c.said = state
}

// write replaces the handshake file with line (a temp file renamed over
// it), trying again for respawnSayBound: on Windows a rename over a file
// the parent has open to read fails, and a state that never lands leaves
// the parent waiting for nothing.
func (c *respawnChild) write(line string) error {
	writeFile, rename, sleep := c.writeFile, c.rename, c.sleep
	if writeFile == nil {
		writeFile = os.WriteFile
	}
	if rename == nil {
		rename = os.Rename
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	tmp := c.file + ".tmp"
	var err error
	for waited := time.Duration(0); ; waited += respawnSayRetry {
		if err = writeFile(tmp, []byte(line), 0o600); err == nil {
			if err = rename(tmp, c.file); err == nil {
				return nil
			}
		}
		if waited >= respawnSayBound {
			_ = os.Remove(tmp)
			return err
		}
		sleep(respawnSayRetry)
	}
}

// spawnRespawnDaemon starts the second daemon: same executable and
// arguments, detached (its own session or process group, no console), its
// output on this daemon's log when that is a file, else appended to the
// default daemon log, whose path this daemon prints.
func spawnRespawnDaemon(argv, env []string) (respawnProcess, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	argv = append([]string{exe}, argv[1:]...)
	out, logPath := respawnOutput()
	if out == nil {
		fmt.Fprintf(os.Stderr, "restart: the new daemon runs in the background; its log is %s\n", logPath)
	}
	return startDaemonDetachedWith(detachedStart{
		argv: argv, env: env, logPath: logPath, out: out,
		startedBy: "the daemon's restart (pid " + fmt.Sprint(os.Getpid()) + ")",
	})
}

// respawnOutput is where the new daemon writes: this daemon's own stdout
// when it is a regular file (a daemon started in the background), else nil
// and the default daemon log.
func respawnOutput() (*os.File, string) {
	if fi, err := os.Stdout.Stat(); err == nil && fi.Mode().IsRegular() {
		return os.Stdout, ""
	}
	return nil, daemonLogPath()
}

// stopEventFor maps the respawn's hand-off onto the stop-routes vocabulary:
// a daemon ending because its successor took the ports leaves the routes.
func (r *respawnRestarter) stopEvent(otherwise service.StopEvent) service.StopEvent {
	if r.handedOver.Load() {
		return service.StopEventRestartRespawn
	}
	return otherwise
}

// --- the report and the dashboard's own bind ---

// restartOfferInputs is what decides whether the dashboard offers the
// restart.
type restartOfferInputs struct {
	Mechanism selfRestartMechanism
	// Owner decides about the proxy routes; read only for a restart that
	// closes the port (respawn).
	Owner service.RouteOwner
	// ProxyServed: this daemon's proxy serves a port (no proxy, no routes).
	ProxyServed bool
}

type restartOfferRule struct {
	name     string
	match    func(restartOfferInputs) bool
	refusal  string
	command  string
	waivable bool
}

// restartOfferRules is the ordered table of where the dashboard does not
// start a restart (L-495: never a button that fails); the first match
// wins, no match offers it. One test case per row.
var restartOfferRules = []restartOfferRule{
	{
		name:    "cannot restart itself",
		match:   func(in restartOfferInputs) bool { return in.Mechanism == selfRestartNone },
		refusal: "this daemon cannot restart itself on this platform",
		command: "observer restart",
	},
	{
		name: "organization maintains routes",
		match: func(in restartOfferInputs) bool {
			return in.Mechanism == selfRestartRespawn && in.ProxyServed && in.Owner == service.RouteOwnerOrg
		},
		refusal: "your organization maintains this machine's proxy routes, and a restart here closes the proxy port for a moment, so the routes would point at it meanwhile; " +
			"run the command below between AI turns",
		command:  "observer restart --keep-routes",
		waivable: true,
	},
	{
		name: "organization route posture unreadable",
		match: func(in restartOfferInputs) bool {
			return in.Mechanism == selfRestartRespawn && in.ProxyServed && in.Owner != service.RouteOwnerNode
		},
		refusal: "whether your organization maintains this machine's proxy routes could not be read, and a restart here closes the proxy port for a moment; " +
			"run the command below between AI turns",
		command:  "observer restart --keep-routes",
		waivable: true,
	},
}

// decideRestartOffer walks restartOfferRules; ok is true when the dashboard
// offers the restart.
func decideRestartOffer(in restartOfferInputs) (restartOfferRule, bool) {
	for _, r := range restartOfferRules {
		if r.match(in) {
			return r, false
		}
	}
	return restartOfferRule{}, true
}

// report is the dashboard's RestartSelf seam.
func (r *respawnRestarter) report() dashapi.RestartSelfReport {
	mech := processSelfRestart()
	in := restartOfferInputs{Mechanism: mech, ProxyServed: processProxyHandover.proxyServed()}
	r.mu.Lock()
	owner := r.owner
	rep := dashapi.RestartSelfReport{Mechanism: string(mech), FailedAt: r.failure.At, Failure: r.failure.Reason}
	r.mu.Unlock()
	if mech == selfRestartRespawn && in.ProxyServed {
		in.Owner = service.RouteOwnerUnknown
		if owner != nil {
			in.Owner = owner()
		}
	}
	if rule, ok := decideRestartOffer(in); !ok {
		rep.Refusal, rep.Command, rep.Waivable = rule.refusal, rule.command, rule.waivable
	}
	return rep
}

// serveDashboard runs the dashboard on addr. The daemon binds the socket
// itself, so bound runs only once THIS process holds the port (the "dashboard
// ready" line waits for it; a dial could be answered by another daemon on the
// same port). A daemon that restarts by respawn wraps the socket so it can
// give the port up and take it back, and a daemon a restarting one started
// binds it once that one lets go (restart_respawn.go). A port another process
// holds is reported by listenInUseError.
func serveDashboard(ctx context.Context, srv daemonDashboard, addr string, bound func(), others func() []int) error {
	if err := srv.AllowsListen(addr); err != nil {
		return err
	}
	ln, err := processRespawnChild.bind("dashboard", func() (net.Listener, error) { return net.Listen("tcp", addr) })
	if err != nil {
		return listenInUseError("dashboard", addr, err, others)
	}
	if bound != nil {
		bound()
	}
	return srv.ServeListener(ctx, addr, processRespawn.wrap("dashboard", ln, addr))
}
