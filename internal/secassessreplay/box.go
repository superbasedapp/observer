package secassessreplay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// boxPath is the PATH of the box: the system folders the box mounts. Nothing of
// the daemon's own PATH reaches it.
const boxPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// boxHome is the HOME of the box: an empty folder in its tmpfs.
const boxHome = "/tmp/home"

// In-box locations of the two things the host binds in.
const (
	boxRelayExe = "/run/sbo-relay/observer"
	boxShareDir = "/run/sbo-share"
)

// overlayMinVersion is the first bubblewrap with --tmp-overlay.
var overlayMinVersion = [2]int{0, 10}

// etcFiles are the few /etc entries a toolchain needs to start; nothing else of
// /etc is mounted.
var etcFiles = []string{
	"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/ssl", "/etc/ca-certificates", "/etc/pki",
	"/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/hosts", "/etc/localtime", "/etc/alternatives", "/etc/os-release", "/etc/mime.types",
}

// Boxer is the real box maker: bubblewrap on Linux.
type Boxer struct {
	cfg Config

	mu       sync.Mutex
	platAt   time.Time
	platVerd PlatformVerdict
	platPath string
}

// New returns a Boxer.
func New(cfg Config) *Boxer { return &Boxer{cfg: cfg} }

// platformTTL is how long a platform answer is reused.
const platformTTL = 30 * time.Second

// bwrapPath is the bubblewrap binary in use.
func (b *Boxer) bwrapPath() (string, error) {
	if b.cfg.Bwrap != "" {
		return b.cfg.Bwrap, nil
	}
	return exec.LookPath("bwrap")
}

// probe walks the platform ladder (the injected PlatformProbe, or the minimal
// one below) with real probes: a private network namespace is required, so the
// net canary is on.
func (b *Boxer) probe(ctx context.Context) (PlatformVerdict, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.platAt.IsZero() && time.Since(b.platAt) < platformTTL {
		return b.platVerd, b.platPath
	}
	path := ""
	run := func(args ...string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var errb bytes.Buffer
		c := exec.CommandContext(cctx, path, args...) //nolint:gosec // fixed smoke argv; the binary came from LookPath or the config
		c.Stderr = &errb
		c.Env = []string{"PATH=" + boxPath}
		err := c.Run()
		return errb.String(), err
	}
	canary := []string{"--ro-bind", "/", "/", "--unshare-pid", "--proc", "/proc", "--tmpfs", "/tmp", "--die-with-parent", "--", "true"}
	netCanary := []string{"--ro-bind", "/", "/", "--unshare-pid", "--proc", "/proc", "--tmpfs", "/tmp", "--unshare-net", "--die-with-parent", "--", "true"}
	probe := b.cfg.Probe
	if probe == nil {
		probe = minimalPlatformProbe
	}
	av := probe(PlatformTools{
		GOOS: runtime.GOOS,
		LookBwrap: func() (string, error) {
			p, err := b.bwrapPath()
			path = p
			return p, err
		},
		Version: func() (string, error) {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			out, err := exec.CommandContext(cctx, path, "--version").Output() //nolint:gosec // see above
			return string(out), err
		},
		Canary:    func() (string, error) { return run(canary...) },
		NetCanary: func() (string, error) { return run(netCanary...) },
	})
	b.platAt, b.platVerd, b.platPath = time.Now(), av, path
	return av, path
}

// Platform reports why a clean box cannot be started here.
func (b *Boxer) Platform(ctx context.Context) *Failure {
	av, _ := b.probe(ctx)
	switch {
	case av.Available:
		return nil
	case av.UnsupportedPlatform:
		return &Failure{Code: secassess.ReplayPlatformUnsupported}
	}
	return &Failure{Code: secassess.ReplaySandboxUnavailable, Detail: av.Reason}
}

// versionAtLeast reports whether a dotted version is at least major.minor.
func versionAtLeast(v string, min [2]int) bool {
	parts := strings.Split(v, ".")
	num := func(i int) int {
		if i >= len(parts) {
			return 0
		}
		n, _ := strconv.Atoi(parts[i])
		return n
	}
	if num(0) != min[0] {
		return num(0) > min[0]
	}
	return num(1) >= min[1]
}

// rootArgs is the box's root: read-only system folders, a few /etc files, a
// fresh /proc, /dev and /tmp.
func rootArgs() []string {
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
			if t, err := os.Readlink(d); err == nil {
				a = append(a, "--symlink", t, d)
			}
		case fi.IsDir():
			a = append(a, "--ro-bind", d, d)
		}
	}
	for _, f := range etcFiles {
		a = append(a, "--ro-bind-try", f, f)
	}
	return append(a, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", boxHome)
}

// Session is a running clean box.
type Session struct {
	mode    string
	readyMS int
	temp    string
	share   string
	// shareDir is the shared folder opened, kept for the box's life so that its
	// socket can be reached by a short path (see sockPath).
	shareDir *os.File
	cmd      *exec.Cmd
	exited   <-chan struct{}
	client   *http.Client
	port     int
	// more are the ports of the run's further addresses.
	more []int

	mu     sync.Mutex
	closed bool
}

// Mode says how the workspace was laid out: "overlay" or "copy".
func (s *Session) Mode() string { return s.mode }

// ReadyMS is how long the app took to answer.
func (s *Session) ReadyMS() int { return s.readyMS }

// Start makes the box and waits until the app answers.
func (b *Boxer) Start(ctx context.Context, spec Spec) (*Session, *Failure) {
	if f := b.Platform(ctx); f != nil {
		return nil, f
	}
	av, bwrap := b.probe(ctx)
	self := b.cfg.SelfExe
	if self == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, &Failure{Code: secassess.ReplayBoxFailed, Detail: "Observer could not find its own program to run in the box."}
		}
		self = exe
	}
	base := b.cfg.TempDir
	if base == "" {
		base = os.TempDir()
	}
	temp, err := os.MkdirTemp(base, "sbo-replay-*")
	if err != nil {
		return nil, &Failure{Code: secassess.ReplayBoxFailed, Detail: "A throwaway folder could not be made."}
	}
	s := &Session{temp: temp, share: filepath.Join(temp, "share"), port: spec.Port}
	for _, m := range spec.More {
		s.more = append(s.more, m.Port)
	}
	fail := func(f *Failure) (*Session, *Failure) {
		_ = s.Close()
		return nil, f
	}
	if err := os.Mkdir(s.share, 0o700); err != nil {
		return fail(&Failure{Code: secassess.ReplayBoxFailed, Detail: "A throwaway folder could not be made."})
	}
	dirf, err := os.Open(s.share)
	if err != nil {
		return fail(&Failure{Code: secassess.ReplayBoxFailed, Detail: "A throwaway folder could not be made."})
	}
	s.shareDir = dirf
	ws, err := filepath.Abs(spec.Workspace)
	if err != nil {
		return fail(&Failure{Code: secassess.ReplayProjectGone})
	}
	args := rootArgs()
	overlay := versionAtLeast(av.BackendVersion, overlayMinVersion) && overlayWorks(ctx, bwrap, ws)
	if overlay {
		s.mode = "overlay"
		args = append(args, "--overlay-src", ws, "--tmp-overlay", ws, "--tmpfs", filepath.Join(ws, ".observer"))
	} else {
		s.mode = "copy"
		copyDir := filepath.Join(temp, "ws")
		if err := copyTree(ctx, ws, copyDir, spec.CopyMaxBytes); err != nil {
			var tl *tooLargeError
			if errors.As(err, &tl) {
				return fail(&Failure{Code: secassess.ReplayWorkspaceTooLarge, Detail: fmt.Sprintf("The copy would be over %d MiB (the setting security.assessments.replay_copy_max_mib).", spec.CopyMaxBytes>>20)})
			}
			if ctx.Err() != nil {
				return fail(&Failure{Code: secassess.ReplayStopped})
			}
			return fail(&Failure{Code: secassess.ReplayBoxFailed, Detail: "The workspace could not be copied."})
		}
		args = append(args, "--bind", copyDir, ws)
	}
	env := []string{"PATH=" + boxPath, "HOME=" + boxHome}
	bs := boxSpec{Dir: filepath.Join(ws, filepath.FromSlash(spec.Cwd)), Argv: spec.Argv, Prepare: spec.Prepare, Port: spec.Port, Env: env}
	for _, m := range spec.More {
		bs.More = append(bs.More, boxApp{Dir: filepath.Join(ws, filepath.FromSlash(m.Cwd)), Argv: m.Argv, Prepare: m.Prepare, Port: m.Port})
	}
	if !validBoxSpec(bs) {
		return fail(&Failure{Code: secassess.ReplayBoxFailed, Detail: "The addresses to start are not usable (each needs its own command and port)."})
	}
	if raw, err := json.Marshal(bs); err != nil || os.WriteFile(filepath.Join(s.share, SpecFile), raw, 0o600) != nil {
		return fail(&Failure{Code: secassess.ReplayBoxFailed, Detail: "The box's start file could not be written."})
	}
	args = append(args,
		"--ro-bind", self, boxRelayExe,
		"--bind", s.share, boxShareDir,
		"--clearenv", "--setenv", "PATH", boxPath, "--setenv", "HOME", boxHome,
		"--chdir", "/", "--",
		boxRelayExe, BoxArg, "--dir", boxShareDir)
	var bwErr cappedBuf
	cmd := exec.Command(bwrap, args...) //nolint:gosec // argv composed here from fixed words and the run's own paths
	cmd.Env = []string{"PATH=" + boxPath}
	cmd.Stderr, cmd.Stdout = &bwErr, io.Discard
	ownGroup(cmd)
	if err := cmd.Start(); err != nil {
		return fail(&Failure{Code: secassess.ReplayBoxFailed, Detail: "bubblewrap could not be started."})
	}
	s.cmd = cmd
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	s.exited = exited
	s.client = &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true, DisableCompression: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				_, p, _ := net.SplitHostPort(addr)
				port, _ := strconv.Atoi(p)
				return s.dialApp(ctx, port)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	started := time.Now()
	if f := s.waitReady(ctx, spec, exited, &bwErr); f != nil {
		return fail(f)
	}
	s.readyMS = int(time.Since(started) / time.Millisecond)
	return s, nil
}

// overlayWorks runs a one-second canary of the overlay mount: a bubblewrap new
// enough to know the flag can still be refused by the kernel.
func overlayWorks(ctx context.Context, bwrap, ws string) bool {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := append(rootArgs(), "--overlay-src", ws, "--tmp-overlay", ws, "--", "true")
	c := exec.CommandContext(cctx, bwrap, args...) //nolint:gosec // fixed argv, see Start
	c.Env = []string{"PATH=" + boxPath}
	return c.Run() == nil
}

// waitReady polls the box's state file until the app answers, exits, fails to
// prepare or the wait runs out.
func (s *Session) waitReady(ctx context.Context, spec Spec, exited <-chan struct{}, bwErr *cappedBuf) *Failure {
	wait := spec.ReadyWait
	if wait <= 0 {
		wait = 90 * time.Second
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		st := s.readState()
		switch {
		case st == "listening":
			return nil
		case strings.HasPrefix(st, "exited"):
			return &Failure{Code: secassess.ReplayAppExited, Detail: s.firstLineDetail()}
		case strings.HasPrefix(st, "prepare_failed"):
			n := strings.TrimSpace(strings.TrimPrefix(st, "prepare_failed"))
			d := "Step " + n + " failed."
			if l := s.firstLine(); l != "" {
				d += " " + `Its first error line was: "` + l + `".`
			}
			return &Failure{Code: secassess.ReplayPrepareFailed, Detail: d}
		}
		select {
		case <-ctx.Done():
			return &Failure{Code: secassess.ReplayStopped}
		case <-exited:
			if st := s.readState(); st == "listening" {
				return nil
			}
			d := "bubblewrap stopped."
			if l := firstLine(bwErr.String()); l != "" {
				d = `bubblewrap said: "` + l + `".`
			}
			return &Failure{Code: secassess.ReplayBoxFailed, Detail: d}
		case <-deadline.C:
			return &Failure{Code: secassess.ReplayAppNoAnswer, Detail: fmt.Sprintf("Observer waited %d seconds for %s (the setting security.assessments.replay_ready_wait_seconds).", int(wait/time.Second), s.waitingFor(spec))}
		case <-tick.C:
		}
	}
}

// waitingFor names what the wait ran out on: the one port of a single app, or,
// for several, the ports that had not answered by then (the box writes the ones
// that had into PortsFile).
func (s *Session) waitingFor(spec Spec) string {
	if len(spec.More) == 0 {
		return fmt.Sprintf("port %d", spec.Port)
	}
	answered := map[string]bool{}
	if b, ok := readShared(s.share, PortsFile, maxStateBytes); ok {
		for _, p := range strings.Split(strings.TrimSpace(b), ",") {
			answered[p] = true
		}
	}
	var missing []string
	for _, p := range append([]int{spec.Port}, s.more...) {
		if !answered[strconv.Itoa(p)] {
			missing = append(missing, strconv.Itoa(p))
		}
	}
	if len(missing) == 0 {
		return "the apps"
	}
	if len(missing) == 1 {
		return "port " + missing[0]
	}
	return "ports " + strings.Join(missing, ", ")
}

// dialApp connects to the socket of the app on a port: the first address's
// (SocketFile) or a further one's.
func (s *Session) dialApp(ctx context.Context, port int) (net.Conn, error) {
	if port == s.port || port == 0 {
		return s.dialBox(ctx)
	}
	for _, m := range s.more {
		if m == port {
			return s.dialSocket(ctx, SocketName(false, port))
		}
	}
	return nil, fmt.Errorf("the box has no app on port %d", port)
}

// maxSockPath is the longest unix socket path used as it is: the kernel's limit
// is 108 bytes with the closing NUL, and a throwaway folder under a long
// temporary-folder setting can pass it.
const maxSockPath = 100

// sockPathOf is where to dial the box's socket of one app (SocketName). A path
// too long for a socket address is reached through the open shared folder
// instead (/proc/self/fd/N), which is short whatever the temporary folder is
// called.
func (s *Session) sockPathOf(name string) string {
	direct := filepath.Join(s.share, name)
	if len(direct) <= maxSockPath || s.shareDir == nil {
		return direct
	}
	return filepath.Join("/proc/self/fd", strconv.Itoa(int(s.shareDir.Fd())), name)
}

// maxStateBytes bounds the state file: its longest line is a few dozen bytes.
const maxStateBytes = 256

// readState reads the box's state file. The shared folder is the app's to write
// (see shared_linux.go), so a link, a pipe or a huge file there reads as nothing.
func (s *Session) readState() string {
	b, _ := readShared(s.share, StateFile, maxStateBytes)
	return strings.TrimSpace(b)
}

// firstLine is the first non-empty line the app wrote to stderr, else stdout.
func (s *Session) firstLine() string {
	for _, f := range []string{AppErrFile, AppOutFile} {
		if b, ok := readShared(s.share, f, maxAppOutput); ok {
			if l := firstLine(b); l != "" {
				return l
			}
		}
	}
	return ""
}

func (s *Session) firstLineDetail() string {
	if l := s.firstLine(); l != "" {
		return `Its first line of output was: "` + l + `".`
	}
	return "It wrote nothing before it stopped."
}

// firstLine is the first non-empty line of s, cut to 160 characters.
func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.Join(strings.Fields(l), " "); l != "" {
			if len(l) > 160 {
				l = strings.ToValidUTF8(l[:160], "")
			}
			return strings.ReplaceAll(l, `"`, "'")
		}
	}
	return ""
}

// bannedRequestHeaders are never copied from a stored request: the transport
// sets them.
var bannedRequestHeaders = map[string]bool{"host": true, "connection": true, "content-length": true, "transfer-encoding": true}

// Do sends one request to the app through the box's socket.
func (s *Session) Do(ctx context.Context, r Request) (Answer, error) {
	port := s.port
	if r.Port != 0 {
		port = r.Port
	}
	u, err := url.Parse("http://" + net.JoinHostPort(r.Host, strconv.Itoa(port)) + r.Path)
	if err != nil {
		return Answer{}, fmt.Errorf("secassessreplay.Session.Do: the stored path is not a URL: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	var body io.Reader
	if r.Body != "" {
		body = strings.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), body)
	if err != nil {
		return Answer{}, fmt.Errorf("secassessreplay.Session.Do: %w", err)
	}
	req.Header.Set("User-Agent", "superbased-observer-replay")
	for _, h := range r.Headers {
		if bannedRequestHeaders[strings.ToLower(h[0])] {
			continue
		}
		req.Header.Set(h[0], h[1])
	}
	start := time.Now()
	resp, err := s.client.Do(req)
	if err != nil {
		return Answer{}, &SendError{Plain: "the app did not answer: " + sendFailure(ctx, err), Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswerBody+1))
	if err != nil && len(data) == 0 {
		return Answer{}, fmt.Errorf("secassessreplay.Session.Do: the answer could not be read: %w", err)
	}
	ans := Answer{Status: resp.StatusCode, MS: int(time.Since(start) / time.Millisecond)}
	if len(data) > MaxAnswerBody {
		data, ans.BodyTruncated = data[:MaxAnswerBody], true
	}
	ans.Body = data
	names := make([]string, 0, len(resp.Header))
	for n := range resp.Header {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, v := range resp.Header[n] {
			ans.Headers = append(ans.Headers, [2]string{n, v})
		}
	}
	return ans, nil
}

// SendError is a request that got no answer. Plain is its reason in a few
// words, safe to show; Err is the cause, for the log.
type SendError struct {
	Plain string
	Err   error
}

// Error implements error.
func (e *SendError) Error() string {
	return "secassessreplay.Session.Do: " + e.Plain + ": " + e.Err.Error()
}

// Unwrap returns the cause.
func (e *SendError) Unwrap() error { return e.Err }

// PlainReason is the part of the error that is safe to show a person.
func (e *SendError) PlainReason() string { return e.Plain }

// sendFailure is why a send failed, in a few plain words and without the box's
// own paths.
func sendFailure(ctx context.Context, err error) string {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "it did not answer within " + strconv.Itoa(int(RequestTimeout/time.Second)) + " seconds"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "it closed the connection without answering"
	}
	return "the connection failed"
}

// Close kills everything the box started and removes what it made.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.cmd != nil {
		killGroup(s.cmd)
		// The box's processes die with bubblewrap: wait for it, so that nothing is
		// still writing into the folder that is removed next.
		select {
		case <-s.exited:
		case <-time.After(3 * time.Second):
		}
	}
	if s.shareDir != nil {
		_ = s.shareDir.Close()
	}
	if s.temp != "" {
		return os.RemoveAll(s.temp)
	}
	return nil
}

// cappedBuf keeps the first 4 KiB written to it.
type cappedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (c *cappedBuf) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := 4096 - c.b.Len(); room > 0 {
		cut := p
		if len(cut) > room {
			cut = cut[:room]
		}
		c.b.Write(cut)
	}
	return len(p), nil
}

func (c *cappedBuf) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.String()
}
