package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/listenhandover"
	"github.com/marmutapp/superbased-observer/internal/service"
)

// TestDecideSelfRestartRows: one case per selfRestartRules row (L-495).
func TestDecideSelfRestartRows(t *testing.T) {
	cases := []struct {
		name string
		in   selfRestartInputs
		want selfRestartMechanism
	}{
		{"respawn asked for on unix", selfRestartInputs{ExecReplace: true, Respawn: true, ForceRespawn: true}, selfRestartRespawn},
		{"re-exec in place (unix)", selfRestartInputs{ExecReplace: true, Respawn: true}, selfRestartExec},
		{"start and watch a second daemon (native Windows)", selfRestartInputs{Respawn: true}, selfRestartRespawn},
		{"cannot restart itself", selfRestartInputs{}, selfRestartNone},
		{"a forced respawn this build cannot do falls through", selfRestartInputs{ExecReplace: true, ForceRespawn: true}, selfRestartExec},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := decideSelfRestart(c.in); got != c.want {
				t.Fatalf("decideSelfRestart(%+v) = %q, want %q", c.in, got, c.want)
			}
		})
	}
	if len(selfRestartRules) != 4 {
		t.Fatalf("selfRestartRules has %d rows; add a case above for the new one", len(selfRestartRules))
	}
}

// TestDecideRestartOfferRows: one case per restartOfferRules row, and the
// shapes the dashboard offers the restart in (L-495: never a button that
// fails).
func TestDecideRestartOfferRows(t *testing.T) {
	cases := []struct {
		name     string
		in       restartOfferInputs
		rule     string
		offered  bool
		waivable bool
	}{
		{"cannot restart itself", restartOfferInputs{Mechanism: selfRestartNone}, "cannot restart itself", false, false},
		{"respawn, organization maintains routes", restartOfferInputs{Mechanism: selfRestartRespawn, ProxyServed: true, Owner: service.RouteOwnerOrg}, "organization maintains routes", false, true},
		{"respawn, posture unreadable", restartOfferInputs{Mechanism: selfRestartRespawn, ProxyServed: true, Owner: service.RouteOwnerUnknown}, "organization route posture unreadable", false, true},
		{"respawn, individual node", restartOfferInputs{Mechanism: selfRestartRespawn, ProxyServed: true, Owner: service.RouteOwnerNode}, "", true, false},
		{"respawn, no proxy (no routes to point anywhere)", restartOfferInputs{Mechanism: selfRestartRespawn, Owner: service.RouteOwnerOrg}, "", true, false},
		{"in place keeps the port open, managed or not", restartOfferInputs{Mechanism: selfRestartExec, ProxyServed: true, Owner: service.RouteOwnerOrg}, "", true, false},
	}
	covered := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rule, ok := decideRestartOffer(c.in)
			if ok != c.offered || rule.name != c.rule || rule.waivable != c.waivable {
				t.Fatalf("decideRestartOffer(%+v) = %q offered=%v waivable=%v, want %q offered=%v waivable=%v", c.in, rule.name, ok, rule.waivable, c.rule, c.offered, c.waivable)
			}
			if !ok && (rule.refusal == "" || !strings.HasPrefix(rule.command, "observer restart")) {
				t.Fatalf("a refusal names why and an `observer restart` command: %+v", rule)
			}
		})
		covered[c.rule] = true
	}
	for _, r := range restartOfferRules {
		if !covered[r.name] {
			t.Errorf("restartOfferRules row %q has no case", r.name)
		}
	}
}

// fakeRespawnChild is the second daemon in the respawn tests: it writes
// the handshake states its script names.
type fakeRespawnChild struct {
	exited chan struct{}
	once   sync.Once
	killed atomic.Bool
}

func (f *fakeRespawnChild) Kill() error {
	f.killed.Store(true)
	f.exit()
	return nil
}

func (f *fakeRespawnChild) Wait() (*os.ProcessState, error) {
	<-f.exited
	return nil, nil
}

func (f *fakeRespawnChild) exit() { f.once.Do(func() { close(f.exited) }) }

// respawnScript is what the fake child does once started.
type respawnScript func(t *testing.T, write func(state, detail string), parent *respawnRestarter, child *fakeRespawnChild)

func TestRespawnRestart(t *testing.T) {
	waitSuspended := func(t *testing.T, r *respawnRestarter) bool {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			r.mu.Lock()
			all := len(r.listeners) > 0
			for _, l := range r.listeners {
				if !l.Suspended() {
					all = false
				}
			}
			r.mu.Unlock()
			if all {
				return true
			}
			time.Sleep(5 * time.Millisecond)
		}
		return false
	}
	cases := []struct {
		name       string
		script     respawnScript
		holdTakes  bool
		wantOK     bool
		wantReason string
		wantKill   bool
	}{
		{
			name: "waiting, then ready once the parent gave the ports up",
			script: func(t *testing.T, write func(string, string), parent *respawnRestarter, _ *fakeRespawnChild) {
				write(respawnStateWaiting, "")
				if !waitSuspended(t, parent) {
					t.Error("the parent never gave its ports up")
					return
				}
				write(respawnStateReady, "")
			},
			holdTakes: true, wantOK: true,
		},
		{
			name: "ready at once (the ports changed in the config)",
			script: func(_ *testing.T, write func(string, string), _ *respawnRestarter, _ *fakeRespawnChild) {
				write(respawnStateReady, "")
			},
			holdTakes: true, wantOK: true,
		},
		{
			name: "the child exits before it waits",
			script: func(_ *testing.T, _ func(string, string), _ *respawnRestarter, c *fakeRespawnChild) {
				c.exit()
			},
			holdTakes: true, wantReason: "did not start: it exited", wantKill: true,
		},
		{
			name: "the child says it failed",
			script: func(_ *testing.T, write func(string, string), _ *respawnRestarter, _ *fakeRespawnChild) {
				write(respawnStateFail, "the database could not be opened")
			},
			holdTakes: true, wantReason: "the database could not be opened", wantKill: true,
		},
		{
			name: "the child waits but never binds",
			script: func(_ *testing.T, write func(string, string), _ *respawnRestarter, _ *fakeRespawnChild) {
				write(respawnStateWaiting, "")
			},
			holdTakes: true, wantReason: "did not take the ports", wantKill: true,
		},
		{
			name: "a failure with routes the hold left on puts nothing back",
			script: func(_ *testing.T, _ func(string, string), _ *respawnRestarter, c *fakeRespawnChild) {
				c.exit()
			},
			holdTakes: false, wantReason: "it exited", wantKill: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			setRespawnBounds(t, 2*time.Second, 300*time.Millisecond)
			dir := t.TempDir()
			r := newRespawnRestarter()
			r.log = &strings.Builder{}
			r.stateDir = func() string { return dir }
			r.argv = func() []string { return []string{"observer", "start"} }
			r.environ = func() []string { return []string{"A=1", respawnNonceEnv + "=stale"} }
			r.inFlight = func() int { return 0 }
			var drained atomic.Bool
			r.drain = func(time.Duration) { drained.Store(true) }
			r.sleep = func(d time.Duration) { time.Sleep(d / 10) }
			proxyAddr := bindResumable(t, r, "proxy")
			bindResumable(t, r, "dashboard")
			// A secondary listener (the OTLP receiver, say) in this
			// daemon's registry: given up only once the new daemon said
			// ready, and kept when the restart does not take.
			reg := newDaemonListeners(func() *predecessorGate { return nil })
			probe, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			secAddr := probe.Addr().String()
			_ = probe.Close()
			sec, err := reg.listen(context.Background(), "secondary", func() (net.Listener, error) { return net.Listen("tcp", secAddr) })
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sec.Close() })
			go func() {
				for {
					conn, err := sec.Accept()
					if err != nil {
						return
					}
					_ = conn.Close()
				}
			}()
			var readyWritten, releasedBeforeReady, released, hooked atomic.Bool
			r.releaseSecondary = func() error {
				released.Store(true)
				releasedBeforeReady.Store(!readyWritten.Load())
				return reg.release()
			}
			r.onHandOver(func() { hooked.Store(true) })
			owned := r.untilHandOver(context.Background())
			var held, putBack atomic.Bool
			r.setRoutes(func() bool { held.Store(true); return c.holdTakes }, func(context.Context) { putBack.Store(true) }, nil)

			child := &fakeRespawnChild{exited: make(chan struct{})}
			var gotEnv []string
			r.spawn = func(argv, env []string) (respawnProcess, error) {
				gotEnv = env
				nonce, file := respawnTestEnv(env, respawnNonceEnv), respawnTestEnv(env, respawnFileEnv)
				cs := &respawnChild{nonce: nonce, file: file, expected: map[string]bool{}, bound: map[string]bool{}}
				say := func(state, detail string) {
					if state == respawnStateReady {
						readyWritten.Store(true)
					}
					cs.say(state, detail)
				}
				go c.script(t, say, r, child)
				return child, nil
			}
			if !r.begin() {
				t.Fatal("begin refused the first restart")
			}
			var cancelled atomic.Bool
			r.run(context.Background(), func() { cancelled.Store(true) })

			if !held.Load() {
				t.Fatal("the routes were not taken off before the port changed hands")
			}
			if strings.Count(strings.Join(gotEnv, "\n"), respawnNonceEnv+"=") != 1 || respawnTestEnv(gotEnv, respawnNonceEnv) == "stale" {
				t.Fatalf("the child's environment carries one fresh nonce: %v", gotEnv)
			}
			if respawnTestEnv(gotEnv, predecessorPIDEnv) != strconv.Itoa(os.Getpid()) {
				t.Fatalf("the child is not told which daemon it replaces: %v", gotEnv)
			}
			if c.wantOK {
				if !cancelled.Load() || !r.handedOver.Load() || !drained.Load() {
					t.Fatalf("a hand-off ends this daemon: cancelled=%v handedOver=%v drained=%v", cancelled.Load(), r.handedOver.Load(), drained.Load())
				}
				if putBack.Load() {
					t.Fatal("a hand-off left the put-back to the new daemon")
				}
				if r.stopEvent(service.StopEventRestart) != service.StopEventRestartRespawn {
					t.Fatal("a handed-over daemon ends with restart_respawn")
				}
				if r.begin() {
					t.Fatal("a second restart began while this daemon is ending")
				}
				if !released.Load() || releasedBeforeReady.Load() {
					t.Fatalf("the other listeners are given up once the new daemon said ready: released=%v before ready=%v", released.Load(), releasedBeforeReady.Load())
				}
				if len(reg.names()) != 0 {
					t.Fatalf("still serving after the hand-over: %v", reg.names())
				}
				if !hooked.Load() {
					t.Fatal("the hand-over hooks (keep-alives off) did not run")
				}
				select {
				case <-owned.Done():
				case <-time.After(time.Second):
					t.Fatal("a loop that owns shared state (the guard posture) still runs in the old daemon after the hand-over")
				}
				return
			}
			if owned.Err() != nil {
				t.Fatal("a restart that did not take stopped this daemon's owned loops")
			}
			if released.Load() || hooked.Load() {
				t.Fatalf("a restart that did not take gave up listeners (%v) or ran the hand-over hooks (%v)", released.Load(), hooked.Load())
			}
			if conn, err := net.DialTimeout("tcp", secAddr, time.Second); err != nil {
				t.Fatalf("the secondary listener is not served after a failed restart: %v", err)
			} else {
				_ = conn.Close()
			}
			if cancelled.Load() || r.handedOver.Load() {
				t.Fatal("a failed restart ended this daemon")
			}
			if child.killed.Load() != c.wantKill {
				t.Fatalf("child killed = %v, want %v", child.killed.Load(), c.wantKill)
			}
			if putBack.Load() != c.holdTakes {
				t.Fatalf("put back = %v, want %v (only routes the hold took off go back)", putBack.Load(), c.holdTakes)
			}
			f := r.lastFailure()
			if f.At.IsZero() || !strings.Contains(f.Reason, c.wantReason) {
				t.Fatalf("failure = %+v, want a reason with %q", f, c.wantReason)
			}
			// This daemon serves its ports again.
			conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
			if err != nil {
				t.Fatalf("the proxy port is not served again after a failed restart: %v", err)
			}
			_ = conn.Close()
			if r.stopEvent(service.StopEventStop) != service.StopEventStop {
				t.Fatal("a daemon that kept running ends with its own stop event")
			}
			if !r.begin() {
				t.Fatal("a failed restart left the next one refused")
			}
		})
	}
}

// TestRespawnScheduleRefusesASecondRestart: one restart at a time.
func TestRespawnScheduleRefusesASecondRestart(t *testing.T) {
	r := newRespawnRestarter()
	r.running = true
	if err := r.schedule(func() {}); !errors.Is(err, errRestartInProgress) {
		t.Fatalf("schedule while running: %v, want errRestartInProgress", err)
	}
}

// TestRespawnChildHandshake: the new daemon says waiting while a port is
// taken, binds it once freed, and says ready only once every listener it
// expects is bound and the expectations are armed.
func TestRespawnChildHandshake(t *testing.T) {
	setRespawnBounds(t, 2*time.Second, 2*time.Second)
	file := filepath.Join(t.TempDir(), "hs")
	env := map[string]string{respawnNonceEnv: "n1", respawnFileEnv: file}
	var unset []string
	c := claimRespawnFrom(func(k string) string { return env[k] }, func(k string) error { unset = append(unset, k); return nil })
	if c == nil || len(unset) != 2 {
		t.Fatalf("claim: %v, unset %v", c, unset)
	}
	if claimRespawnFrom(func(string) string { return "" }, func(string) error { return nil }) != nil {
		t.Fatal("no handshake variables, no child")
	}
	c.expect("proxy")
	c.expect("dashboard")
	c.arm()
	if s, _ := readRespawnState(file, "n1"); s != "" {
		t.Fatalf("state before any bind: %q", s)
	}

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := busy.Addr().String()
	got := make(chan net.Listener, 1)
	go func() {
		ln, err := c.bind("proxy", func() (net.Listener, error) { return net.Listen("tcp", addr) })
		if err != nil {
			t.Errorf("bind after the port was freed: %v", err)
		}
		got <- ln
	}()
	waitState(t, file, "n1", respawnStateWaiting)
	_ = busy.Close()
	ln := <-got
	if ln == nil {
		t.Fatal("no listener")
	}
	defer func() { _ = ln.Close() }()
	if s, _ := readRespawnState(file, "n1"); s != respawnStateWaiting {
		t.Fatalf("ready before the dashboard bound: %q", s)
	}
	dash, err := c.bind("dashboard", func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dash.Close() }()
	waitState(t, file, "n1", respawnStateReady)
	c.fail("late")
	if s, _ := readRespawnState(file, "n1"); s != respawnStateReady {
		t.Fatalf("ready is final, got %q", s)
	}
	if s, _ := readRespawnState(file, "other"); s != "" {
		t.Fatalf("a file with another nonce reads as nothing, got %q", s)
	}
	// Outside a respawn (nil child) bind binds once and says nothing.
	var nilChild *respawnChild
	l2, err := nilChild.bind("proxy", func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") })
	if err != nil {
		t.Fatal(err)
	}
	_ = l2.Close()
	nilChild.expect("x")
	nilChild.arm()
	nilChild.fail("x")
}

// TestRespawnChildBindGivesUp: a port that never frees fails the bind and
// says so to the parent.
func TestRespawnChildBindGivesUp(t *testing.T) {
	setRespawnBounds(t, time.Second, 150*time.Millisecond)
	file := filepath.Join(t.TempDir(), "hs")
	c := &respawnChild{nonce: "n", file: file, expected: map[string]bool{}, bound: map[string]bool{}}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	if _, err := c.bind("proxy", func() (net.Listener, error) { return net.Listen("tcp", busy.Addr().String()) }); err == nil {
		t.Fatal("a port that never frees bound")
	}
	if s, d := readRespawnState(file, "n"); s != respawnStateFail || !strings.Contains(d, "proxy port") {
		t.Fatalf("state %q %q, want fail naming the proxy port", s, d)
	}
}

func TestRespawnEnvReplacesEarlierValues(t *testing.T) {
	env := respawnEnv([]string{"A=1", respawnNonceEnv + "=old", respawnFileEnv + "=/old"}, "new", "/f")
	if respawnTestEnv(env, respawnNonceEnv) != "new" || respawnTestEnv(env, respawnFileEnv) != "/f" || respawnTestEnv(env, "A") != "1" || len(env) != 3 {
		t.Fatalf("respawnEnv = %v", env)
	}
}

// bindResumable binds a loopback listener, registers it as name and serves
// it (accepting and closing), as the daemon's servers would.
func bindResumable(t *testing.T, r *respawnRestarter, name string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	res := listenhandover.NewResumable(ln, "tcp", addr)
	r.mu.Lock()
	r.listeners[name] = res
	r.mu.Unlock()
	t.Cleanup(func() { _ = res.Close() })
	go func() {
		for {
			c, err := res.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return addr
}

func setRespawnBounds(t *testing.T, start, bind time.Duration) {
	t.Helper()
	oldStart, oldBind, oldResume, oldPoll, oldRetry := respawnStartBound, respawnBindBound, respawnResumeBound, respawnPoll, respawnBindRetry
	respawnStartBound, respawnBindBound, respawnResumeBound, respawnPoll, respawnBindRetry = start, bind, 2*time.Second, 5*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() {
		respawnStartBound, respawnBindBound, respawnResumeBound, respawnPoll, respawnBindRetry = oldStart, oldBind, oldResume, oldPoll, oldRetry
	})
}

func waitState(t *testing.T, file, nonce, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s, _ := readRespawnState(file, nonce); s == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	s, d := readRespawnState(file, nonce)
	t.Fatalf("state %q (%q), want %q", s, d, want)
}

func respawnTestEnv(env []string, key string) string {
	v := ""
	for _, kv := range env {
		if strings.HasPrefix(kv, key+"=") {
			v = strings.TrimPrefix(kv, key+"=")
		}
	}
	return v
}

// TestRespawnChildSayRetriesUntilItLands pins lead review FIX 4: on
// Windows the rename over the handshake file fails while the parent has it
// open, so the write is tried again, and the state counts as said only once
// it landed (a state that did not land is tried again by the next say).
func TestRespawnChildSayRetriesUntilItLands(t *testing.T) {
	old := respawnSayBound
	respawnSayBound = 200 * time.Millisecond
	t.Cleanup(func() { respawnSayBound = old })
	busy := errors.New("Access is denied.")
	for _, c := range []struct {
		name      string
		failFirst int // renames that fail before one succeeds (-1: all)
		wantSaid  bool
	}{
		{name: "lands at once", failFirst: 0, wantSaid: true},
		{name: "the rename fails twice, then lands", failFirst: 2, wantSaid: true},
		{name: "never lands within the bound", failFirst: -1, wantSaid: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "restart-handshake-n")
			renames := 0
			ch := &respawnChild{
				nonce: "n", file: file, expected: map[string]bool{}, bound: map[string]bool{},
				rename: func(o, n string) error {
					renames++
					if c.failFirst < 0 || renames <= c.failFirst {
						return busy
					}
					return os.Rename(o, n)
				},
				sleep: func(time.Duration) {},
			}
			ch.say(respawnStateReady, "")
			state, _ := readRespawnState(file, "n")
			if c.wantSaid {
				if state != respawnStateReady || ch.said != respawnStateReady {
					t.Fatalf("state in file %q, said %q; want ready in both", state, ch.said)
				}
				if renames != c.failFirst+1 {
					t.Fatalf("renames = %d, want %d", renames, c.failFirst+1)
				}
				return
			}
			if state != "" || ch.said != "" {
				t.Fatalf("a state that never landed counts as said: file %q, said %q", state, ch.said)
			}
			if _, err := os.Stat(file + ".tmp"); !os.IsNotExist(err) {
				t.Fatalf("the temp file is left behind: %v", err)
			}
			// The next say tries again (and here lands).
			c.failFirst = 0
			renames = 0
			ch.rename = os.Rename
			ch.say(respawnStateReady, "")
			if st, _ := readRespawnState(file, "n"); st != respawnStateReady || ch.said != respawnStateReady {
				t.Fatalf("the retried say did not land: file %q, said %q", st, ch.said)
			}
		})
	}
}
