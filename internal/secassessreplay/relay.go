package secassessreplay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// BoxArg is the first argument the box's own process is started with: the
// observer binary, run as the relay and the app's parent inside the box. cmd
// dispatches on it before anything else starts (cmd/observer/main.go).
const BoxArg = "__secassess-replay-box"

// File names inside the folder the host and the box share.
const (
	// SpecFile is the start spec the host writes for the box.
	SpecFile = "spec.json"
	// StateFile is the box's one-line state: "starting", "listening", "exited
	// <code>" or "prepare_failed <step>".
	StateFile = "state"
	// SocketFile is the unix socket the box relays to the app's port. A run of
	// several addresses has one socket more for each further app (SocketName).
	SocketFile = "box.sock"
	// PortsFile lists, comma separated, the ports of the box's apps that have
	// answered so far; the host reads it to say which one never did.
	PortsFile = "ports"
	// AppErrFile and AppOutFile hold the first bytes the app wrote to stderr and
	// stdout (or a failed preparation step's).
	AppErrFile = "app.err"
	AppOutFile = "app.out"
)

// maxAppOutput bounds what is kept of the app's output: the first error line is
// all anyone needs.
const maxAppOutput = 8 << 10

// SocketName is the name of the socket the box relays one app's port to: the
// first app (the run's main address) keeps SocketFile, every further one has
// its port in the name.
func SocketName(first bool, port int) string {
	if first {
		return SocketFile
	}
	return "box-" + strconv.Itoa(port) + ".sock"
}

// boxApp is one program of the box: where it runs, how it is started and the
// port it answers on.
type boxApp struct {
	// Dir is the app's working directory (an absolute path inside the box).
	Dir     string     `json:"dir"`
	Argv    []string   `json:"argv"`
	Prepare [][]string `json:"prepare,omitempty"`
	Port    int        `json:"port"`
}

// boxSpec is what the host tells the box (spec.json in the shared folder). The
// top-level app is the run's first address; More are the further addresses of a
// run of several, started beside it in the same box.
type boxSpec struct {
	// Dir is the app's working directory (an absolute path inside the box).
	Dir     string     `json:"dir"`
	Argv    []string   `json:"argv"`
	Prepare [][]string `json:"prepare,omitempty"`
	Port    int        `json:"port"`
	Env     []string   `json:"env"`
	More    []boxApp   `json:"more,omitempty"`
}

// apps returns every app of the box, the first address first.
func (s boxSpec) apps() []boxApp {
	return append([]boxApp{{Dir: s.Dir, Argv: s.Argv, Prepare: s.Prepare, Port: s.Port}}, s.More...)
}

// validBoxSpec says the spec names at least one app and every app has a command and
// a port of its own.
func validBoxSpec(s boxSpec) bool {
	seen := map[int]bool{}
	for _, a := range s.apps() {
		if len(a.Argv) == 0 || a.Port < 1 || a.Port > 65535 || seen[a.Port] {
			return false
		}
		seen[a.Port] = true
	}
	return len(s.More) < 3
}

// BoxMain is the box's own process: BoxMain(args) with args after BoxArg, the
// only one being the shared folder's path ("--dir <path>"). It runs until the
// box is killed and returns only on an error that stops it from relaying.
func BoxMain(args []string) int {
	if len(args) != 2 || args[0] != "--dir" {
		fmt.Fprintln(os.Stderr, "usage: "+BoxArg+" --dir <folder>")
		return 2
	}
	dir := args[1]
	// The relay starts the program the spec names, so it runs only as the box
	// starts it: with the shared folder at the one path the box mounts it on.
	// Anywhere else the hidden argument does nothing.
	if dir != boxShareDir {
		fmt.Fprintln(os.Stderr, BoxArg+" runs only inside a replay box")
		return 2
	}
	raw, err := os.ReadFile(filepath.Join(dir, SpecFile))
	if err != nil {
		fmt.Fprintln(os.Stderr, "no start spec:", err)
		return 2
	}
	var spec boxSpec
	if err := json.Unmarshal(raw, &spec); err != nil || !validBoxSpec(spec) {
		fmt.Fprintln(os.Stderr, "bad start spec")
		return 2
	}
	b := &boxRun{dir: dir, spec: spec}
	b.state("starting")
	for i, app := range spec.apps() {
		ln, err := net.Listen("unix", filepath.Join(dir, SocketName(i == 0, app.Port)))
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot listen:", err)
			return 2
		}
		go b.relay(ln, app.Port)
	}
	go b.start()
	select {} // the box lives until the host kills it
}

type boxRun struct {
	dir  string
	spec boxSpec
	mu   sync.Mutex
}

// state writes the one-line state file, atomically.
func (b *boxRun) state(line string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tmp := filepath.Join(b.dir, StateFile+".tmp")
	if os.WriteFile(tmp, []byte(line+"\n"), 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(b.dir, StateFile))
	}
}

// start runs the preparation steps of every app, one after the other (two
// steps that touch one local database never run side by side), then starts
// every app, and watches for their ports.
func (b *boxRun) start() {
	apps := b.spec.apps()
	for _, app := range apps {
		for i, step := range app.Prepare {
			if len(step) == 0 {
				continue
			}
			if code, err := b.run(app.Dir, step, AppErrFile, AppOutFile); err != nil || code != 0 {
				b.state("prepare_failed " + strconv.Itoa(i+1))
				return
			}
		}
	}
	done := make(chan struct{})
	var once sync.Once
	for _, app := range apps {
		go func() {
			code, err := b.run(app.Dir, app.Argv, AppErrFile, AppOutFile)
			if err != nil && code == 0 {
				code = 127
			}
			b.state("exited " + strconv.Itoa(code))
			once.Do(func() { close(done) })
		}()
	}
	b.watchPorts(apps, done)
}

// run starts a program in the box with the spec's environment, its output kept
// (bounded) in the shared folder, and waits for it.
func (b *boxRun) run(dir string, argv []string, errFile, outFile string) (int, error) {
	cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec // the start command of the run's own project, in a box
	cmd.Dir, cmd.Env = dir, b.spec.Env
	eout, err := os.OpenFile(filepath.Join(b.dir, errFile), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return 1, err
	}
	defer func() { _ = eout.Close() }()
	oout, err := os.OpenFile(filepath.Join(b.dir, outFile), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return 1, err
	}
	defer func() { _ = oout.Close() }()
	cmd.Stderr, cmd.Stdout = &capWriter{w: eout}, &capWriter{w: oout}
	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(eout, "%v\n", err)
		return 127, err
	}
	err = cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 0, err
}

// watchPorts writes the ports that have answered into PortsFile as they do, and
// "listening" once every app's port accepts a connection and no app has exited.
func (b *boxRun) watchPorts(apps []boxApp, done <-chan struct{}) {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	up := map[int]bool{}
	for {
		select {
		case <-done:
			return
		case <-t.C:
			changed := false
			for _, app := range apps {
				if up[app.Port] {
					continue
				}
				if c, err := dialLoopback(app.Port, 500*time.Millisecond, net.DialTimeout); err == nil {
					_ = c.Close()
					up[app.Port], changed = true, true
				}
			}
			if !changed {
				continue
			}
			var ports []string
			for _, app := range apps {
				if up[app.Port] {
					ports = append(ports, strconv.Itoa(app.Port))
				}
			}
			_ = os.WriteFile(filepath.Join(b.dir, PortsFile), []byte(strings.Join(ports, ",")+"\n"), 0o600)
			if len(ports) == len(apps) {
				select {
				case <-done:
				default:
					b.state("listening")
				}
				return
			}
		}
	}
}

// relay passes each connection of one app's shared socket to that app's port.
func (b *boxRun) relay(ln net.Listener, port int) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer func() { _ = c.Close() }()
			up, err := dialLoopback(port, 2*time.Second, net.DialTimeout)
			if err != nil {
				return
			}
			defer func() { _ = up.Close() }()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _, _ = io.Copy(up, c); cancel() }()
			go func() { _, _ = io.Copy(c, up); cancel() }()
			<-ctx.Done()
		}(c)
	}
}

// loopbackAddrs lists, in the order they are tried, the addresses the app's port
// may answer on inside the box: the IPv4 loopback first, then the IPv6 one. An
// app that listens on "localhost" can be on either: Node 17 and later resolve
// the name in the order the system gives, which is often ::1 first, so the app
// may be on ::1 alone.
func loopbackAddrs(port int) []string {
	p := strconv.Itoa(port)
	return []string{net.JoinHostPort("127.0.0.1", p), net.JoinHostPort("::1", p)}
}

// dialFunc is net.DialTimeout's shape, so a test can stand in for the network.
type dialFunc func(network, address string, timeout time.Duration) (net.Conn, error)

// dialLoopback connects to the app's port on the first loopback address that
// answers (see loopbackAddrs). When none does it returns every attempt's error
// together, so the reason names both addresses.
func dialLoopback(port int, timeout time.Duration, dial dialFunc) (net.Conn, error) {
	var errs []error
	for _, addr := range loopbackAddrs(port) {
		c, err := dial("tcp", addr, timeout)
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

// capWriter passes the first maxAppOutput bytes on and drops the rest, always
// reporting a full write so the program never blocks on its output.
type capWriter struct {
	w io.Writer
	n int
}

func (c *capWriter) Write(p []byte) (int, error) {
	if room := maxAppOutput - c.n; room > 0 {
		cut := p
		if len(cut) > room {
			cut = cut[:room]
		}
		n, _ := c.w.Write(cut)
		c.n += n
	}
	return len(p), nil
}
