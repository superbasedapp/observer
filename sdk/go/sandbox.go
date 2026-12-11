package superbased

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// sandbox.go: sandboxes for your AI apps (component apps.sandbox, beta, off
// by default on the node; the shared cases are sdk/contract/sandbox-cases.json).
//
// Run code your app or its model wrote in a sandbox, not on your machine:
//
//	sb := superbased.NewSandboxClient(superbased.SandboxOptions{})
//	box, err := sb.Create(ctx, superbased.SandboxCreateOptions{Profile: "py-data"})
//	_, err = box.WriteFiles(ctx, []superbased.SandboxFile{{Path: "main.py", Text: "print(6*7)"}})
//	r, err := box.Run(ctx, superbased.Argv("python3", "main.py"), superbased.SandboxRunOptions{})
//	r, err = box.RunStream(ctx, superbased.Code("print(1)", ""), superbased.SandboxRunOptions{}, func(ev superbased.SandboxRunEvent) {})
//	f, err := box.ReadFile(ctx, "out.txt", 0)
//	info, err := box.Extend(ctx, superbased.SandboxExtendOptions{TTLSeconds: 900})
//	_, err = box.Stop(ctx)
//	one, err := sb.RunCode(ctx, "print(42)", superbased.SandboxRunCodeOptions{})
//
// Backend-neutral: a box is an id, a profile a name kept on the node,
// isolation process, container, userspace_kernel or hw_vm, and the network
// none (the default) or internet. The node picks the sandbox backend.
//
// Auth: an app token (sbat1_..., scope sdk:sandbox) a person minted for this
// one app with `observer apps sandbox token mint <name>` or on the dashboard;
// an app never asks for one. Pass it as SandboxOptions.AppToken or set
// SUPERBASED_APP_TOKEN. The node must be this machine (127.0.0.1, ::1 or
// localhost), so the token never leaves it; it is only ever sent in the
// Authorization header and never appears in an error message.

// Sandbox wire constants.
const (
	// SandboxAPIVersion is the sandbox API version this SDK speaks.
	SandboxAPIVersion = 1
	// SandboxAppTokenEnv is the environment variable the app token is read from.
	SandboxAppTokenEnv = "SUPERBASED_APP_TOKEN" //nolint:gosec // a variable name, not a credential
	// SandboxNodeEnv is the environment variable the node address is read from.
	SandboxNodeEnv = "SUPERBASED_NODE_URL"
	// SandboxPrefix is the path prefix of the node's sandbox routes.
	SandboxPrefix = "/api/sdk/sandbox"
	// SandboxScope is the scope an app token needs.
	SandboxScope = "sdk:sandbox"
	// DefaultSandboxNode is the node address used when none is given.
	DefaultSandboxNode = "http://127.0.0.1:8081"
)

// Sandbox error codes the SDK raises itself (the node's own codes, such as
// sandbox_off or quota_exceeded, come through as the node sent them).
const (
	// SandboxErrNoAppToken: no token was given and SUPERBASED_APP_TOKEN is empty.
	SandboxErrNoAppToken = "no_app_token"
	// SandboxErrNodeNotLoopback: the node address is not this machine.
	SandboxErrNodeNotLoopback = "node_not_loopback"
	// SandboxErrNodeUnreachable: the node did not answer.
	SandboxErrNodeUnreachable = "node_unreachable"
	// SandboxErrUnsupported: the node has no sandbox routes.
	SandboxErrUnsupported = "sandbox_unsupported"
	// SandboxErrTimeout: the SDK's own timeout, or the caller's context
	// deadline, passed before the node answered.
	SandboxErrTimeout = "timeout"
)

// The SDK's own timeouts sit above the node's, so the node, not the SDK,
// decides when a create or a run has taken too long.
const (
	// SandboxCreateTimeout bounds a create and a one-shot run's create: the
	// node gives a create up to 5 minutes.
	SandboxCreateTimeout = 6 * time.Minute
	// SandboxRunMargin is added to a run's wall_ms for the SDK's timeout.
	SandboxRunMargin = 60 * time.Second
	// SandboxDefaultWall is the wall time assumed when a run names none
	// (the node's ceiling).
	SandboxDefaultWall = 600 * time.Second
)

// SandboxError is a refused or failed sandbox call. Status is the HTTP
// status, or 0 when the SDK refused the call itself, the node did not answer
// or a stream's error event ended the run. Message never holds the app token.
type SandboxError struct {
	// Code is the node's error code or one of the SandboxErr* codes.
	Code string
	// Status is the HTTP status, 0 when there was none.
	Status int
	// Message is the human-readable reason.
	Message string
	err     error
}

// Error answers the message.
func (e *SandboxError) Error() string { return e.Message }

// Unwrap answers the underlying error (a context error, for one), if any.
func (e *SandboxError) Unwrap() error { return e.err }

// SandboxOptions says where sandbox calls go. Empty fields come from the
// environment.
type SandboxOptions struct {
	// NodeURL is this machine's Observer node: SUPERBASED_NODE_URL, else
	// http://127.0.0.1:8081. It must be 127.0.0.1, ::1 or localhost.
	NodeURL string
	// AppToken is the app token: SUPERBASED_APP_TOKEN when empty.
	AppToken string
	// Timeout bounds calls that are not runs or creates (default 2
	// minutes). A create waits at least SandboxCreateTimeout, a run its
	// wall_ms plus SandboxRunMargin.
	Timeout time.Duration
}

// String answers the options with the token hidden.
func (o SandboxOptions) String() string {
	tok := "unset"
	if o.AppToken != "" {
		tok = "set"
	}
	return fmt.Sprintf("SandboxOptions{NodeURL:%q AppToken:%s Timeout:%s}", o.NodeURL, tok, o.Timeout)
}

// GoString answers the options with the token hidden.
func (o SandboxOptions) GoString() string { return o.String() }

// SandboxCreateOptions is what a box is asked for; zero fields are not sent.
type SandboxCreateOptions struct {
	// Profile is a profile name kept on the node.
	Profile string
	// MinIsolation is the least isolation the box may have: process,
	// container, userspace_kernel or hw_vm.
	MinIsolation string
	// Network is "none" (the node's default) or "internet".
	Network string
	// TTLSeconds is how long the box lives (0: the node's default).
	TTLSeconds int
	// RunID ties the box to a run of the app.
	RunID string
}

// SandboxExtendOptions is how a box's life is extended; zero fields are not sent.
type SandboxExtendOptions struct {
	// TTLSeconds is the new life from now (0: the node's default).
	TTLSeconds int
}

// SandboxBoxInfo is a box as the node describes it. A field the node did not send
// is "".
type SandboxBoxInfo struct {
	// ID is the box's id.
	ID string `json:"id"`
	// Profile is the profile the box was made from.
	Profile string `json:"profile"`
	// Isolation is the isolation the box got.
	Isolation string `json:"isolation"`
	// Network is the box's network: none or internet.
	Network string `json:"network"`
	// ExpiresAt is when the box ends (RFC 3339).
	ExpiresAt string `json:"expires_at"`
	// MaxExpiresAt is the latest an extend can push ExpiresAt to (RFC 3339).
	MaxExpiresAt string `json:"max_expires_at"`
	// RunID is the run the box belongs to.
	RunID string `json:"run_id"`
	// Backend is the sandbox backend the node picked.
	Backend string `json:"backend"`
}

// SandboxQuota is an app's quota.
type SandboxQuota struct {
	// BoxesAtOnce is how many boxes the app may hold open.
	BoxesAtOnce int64 `json:"boxes_at_once"`
	// RunsPerMinute is how many runs the app may start a minute.
	RunsPerMinute int64 `json:"runs_per_minute"`
	// BoxMinutesPerDay is how many box minutes the app may use a day.
	BoxMinutesPerDay int64 `json:"box_minutes_per_day"`
}

// SandboxLifetime is how long the app's boxes may live.
type SandboxLifetime struct {
	// DefaultSeconds is a new box's life when none is asked for.
	DefaultSeconds int64 `json:"default_seconds"`
	// MaxSeconds is the longest a box may live from its start.
	MaxSeconds int64 `json:"max_seconds"`
}

// SandboxStatus is where the app stands on the node.
type SandboxStatus struct {
	// AppID is the app's id on the node.
	AppID string `json:"app_id"`
	// Name is the app's name.
	Name string `json:"name"`
	// Status is the app token's status (active, revoked, ...).
	Status string `json:"status"`
	// Backend is the sandbox backend the node would use.
	Backend string `json:"backend"`
	// ProfilesAllowed are the profiles the app may ask for.
	ProfilesAllowed []string `json:"profiles_allowed"`
	// Quota is the app's quota.
	Quota SandboxQuota `json:"quota"`
	// Lifetime is how long the app's boxes may live.
	Lifetime SandboxLifetime `json:"lifetime"`
	// APIVersion is the node's sandbox API version.
	APIVersion int `json:"api_version"`
}

// SandboxFile is one file to write: Text, or Bytes when set.
type SandboxFile struct {
	// Path is relative to the box's workspace.
	Path string
	// Text is the content when Bytes is nil (sent as content).
	Text string
	// Bytes is the content when set (sent as content_b64).
	Bytes []byte
	// Mode is the file mode (0: the node's default).
	Mode int
}

// SandboxCommand is argv or code in a runtime; build it with SandboxArgv or
// SandboxCode.
type SandboxCommand struct {
	argv    []string
	code    string
	runtime string
}

// SandboxArgv is a command to run.
func SandboxArgv(argv ...string) SandboxCommand {
	if argv == nil {
		argv = []string{}
	}
	return SandboxCommand{argv: argv}
}

// SandboxCode is code to run in a runtime (python, node, bash, sh; "" is the
// node's default, python).
func SandboxCode(code, runtime string) SandboxCommand {
	return SandboxCommand{code: code, runtime: runtime}
}

// SandboxLimits are the limits an app may lower (0 is not sent).
type SandboxLimits struct {
	// WallMS is the run's wall-clock limit in milliseconds.
	WallMS int64
	// OutputBytes is the most output the run keeps.
	OutputBytes int64
}

// SandboxRunOptions is how a run goes.
type SandboxRunOptions struct {
	// Limits lowers the run's limits.
	Limits SandboxLimits
	// Env is extra environment for the command (sent only when set).
	Env map[string]string
}

// SandboxRunResult is what a run ended with.
type SandboxRunResult struct {
	// ExitCode is the command's exit code, -1 when no exit status was read
	// (the run never started, or its answer was cut off).
	ExitCode int `json:"exit_code"`
	// Outcome is ok, error, timeout or another node outcome.
	Outcome string `json:"outcome"`
	// Stdout is the run's standard output.
	Stdout string `json:"stdout"`
	// Stderr is the run's standard error.
	Stderr string `json:"stderr"`
	// StdoutTruncated says the node cut Stdout at its limit.
	StdoutTruncated bool `json:"stdout_truncated"`
	// StderrTruncated says the node cut Stderr at its limit.
	StderrTruncated bool `json:"stderr_truncated"`
	// Granted are the limits the run got (wall_ms, output_bytes, ...).
	Granted map[string]int64 `json:"granted"`
	// Used is what the run used of them.
	Used map[string]int64 `json:"used"`
	// ExecID is the run's id on the node.
	ExecID string `json:"exec_id"`
	// Detail is the node's note on the outcome, if any.
	Detail string `json:"detail"`
}

// UnmarshalJSON reads a result; a missing exit_code is -1, never 0.
func (r *SandboxRunResult) UnmarshalJSON(b []byte) error {
	type plain SandboxRunResult
	p := plain{ExitCode: -1}
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*r = SandboxRunResult(p)
	return nil
}

// noExit is the result of a run whose exit status was never read.
func noExit() SandboxRunResult {
	return SandboxRunResult{ExitCode: -1, Granted: map[string]int64{}, Used: map[string]int64{}}
}

// SandboxRunEvent is one event of a streamed run: Type stdout or stderr with Data,
// or exit with Result.
type SandboxRunEvent struct {
	// Type is stdout, stderr or exit.
	Type string
	// Data is the output chunk ("" for exit).
	Data string
	// Result is the run's result (exit only).
	Result *SandboxRunResult
}

// SandboxFileContent is what a file read gives back.
type SandboxFileContent struct {
	// Path is the file's path as the node read it.
	Path string
	// Data is the whole file (a file over the asked maximum is refused
	// with code too_large, never cut).
	Data []byte
	// Size is the file's byte length.
	Size int64
}

// SandboxRunCodeOptions are the one-shot run's options.
type SandboxRunCodeOptions struct {
	SandboxCreateOptions
	// Runtime is the code's runtime ("": python).
	Runtime string
	// Files are written into the box before the code runs.
	Files []SandboxFile
	// Limits lowers the run's limits.
	Limits SandboxLimits
	// Env is extra environment for the code (sent only when set).
	Env map[string]string
}

// SandboxClient talks to this machine's Observer node.
type SandboxClient struct{ o SandboxOptions }

// NewSandboxClient builds a client. Nothing is checked or sent until a call.
func NewSandboxClient(o SandboxOptions) *SandboxClient { return &SandboxClient{o: o} }

// String answers the client with the token hidden.
func (c *SandboxClient) String() string { return "SandboxClient{" + c.o.String() + "}" }

// GoString answers the client with the token hidden.
func (c *SandboxClient) GoString() string { return c.String() }

// sandboxTarget is one call's resolved node and token.
type sandboxTarget struct {
	base string // scheme://host[/path], no trailing slash
	addr string // scheme://host, for messages
	tok  string
}

// sandboxLoopbackHosts are the only node hosts a call goes to.
var sandboxLoopbackHosts = map[string]bool{"127.0.0.1": true, "::1": true, "localhost": true}

// sandboxNode checks a node address: http or https on 127.0.0.1, ::1 or
// localhost. It answers the base URL and the address for messages.
func sandboxNode(raw string) (base, addr string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", false
	}
	if !sandboxLoopbackHosts[strings.ToLower(u.Hostname())] {
		return "", "", false
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "", "", false
		}
	}
	addr = scheme + "://" + u.Host
	return addr + strings.TrimRight(u.EscapedPath(), "/"), addr, true
}

// SandboxNodeIsLoopback reports whether a node address is one a sandbox call
// may go to: http or https on 127.0.0.1, ::1 or localhost.
func SandboxNodeIsLoopback(nodeURL string) bool {
	_, _, ok := sandboxNode(nodeURL)
	return ok
}

func (c *SandboxClient) target() (sandboxTarget, error) {
	tok := strings.TrimSpace(c.o.AppToken)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv(SandboxAppTokenEnv))
	}
	if tok == "" {
		return sandboxTarget{}, &SandboxError{Code: SandboxErrNoAppToken, Message: "No app token: a person mints one for this app with `observer apps sandbox token mint <name>` (or on the dashboard), and the app reads it from " + SandboxAppTokenEnv + "."}
	}
	n := strings.TrimSpace(c.o.NodeURL)
	if n == "" {
		n = strings.TrimSpace(os.Getenv(SandboxNodeEnv))
	}
	if n == "" {
		n = DefaultSandboxNode
	}
	base, addr, ok := sandboxNode(n)
	if !ok {
		return sandboxTarget{}, &SandboxError{Code: SandboxErrNodeNotLoopback, Message: "The sandbox node must be this machine (http or https on 127.0.0.1, ::1 or localhost), so the app token never leaves it; " + scrubToken(n, tok) + " is not."}
	}
	return sandboxTarget{base: base, addr: addr, tok: tok}, nil
}

// scrubToken hides the token in a text bound for an error message.
func scrubToken(s, tok string) string {
	if tok == "" {
		return s
	}
	return strings.ReplaceAll(s, tok, "[app token]")
}

func sandboxHTTP(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport:     transportFor(true),
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func sandboxAnswerError(t sandboxTarget, status int, raw []byte) *SandboxError {
	var env struct {
		Error   *string `json:"error"`
		Message string  `json:"message"`
	}
	if json.Unmarshal(raw, &env) == nil && env.Error != nil {
		return &SandboxError{Code: *env.Error, Status: status, Message: scrubToken(env.Message, t.tok)}
	}
	if status == http.StatusNotFound {
		return &SandboxError{Code: SandboxErrUnsupported, Status: status, Message: "The node at " + t.addr + " has no sandbox routes: an older Observer or a build without the apps.sandbox component."}
	}
	msg := strings.TrimSpace(string(raw))
	if len(msg) > 500 {
		msg = msg[:500]
	}
	return &SandboxError{Code: fmt.Sprintf("http_%d", status), Status: status, Message: scrubToken(msg, t.tok)}
}

// timeoutErr is the SDK's own timeout firing on a call to t.
func timeoutErr(t sandboxTarget, d time.Duration, err error) *SandboxError {
	return &SandboxError{Code: SandboxErrTimeout, Message: fmt.Sprintf("The Observer node at %s did not finish the call within the SDK's %s timeout.", t.addr, d), err: err}
}

// classify turns a transport error into a SandboxError: the caller's own
// deadline passed (timeout), cancelled by the caller, the SDK's own
// timeout, or the node not answering (unreach) or cutting the answer off.
// A caller's error unwraps to its context error.
func classify(ctx, cctx context.Context, t sandboxTarget, d time.Duration, err error, unreach bool) *SandboxError {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return &SandboxError{Code: SandboxErrTimeout, Message: "The sandbox call ran past its context's deadline before the Observer node at " + t.addr + " finished it.", err: ctx.Err()}
	case ctx.Err() != nil:
		return &SandboxError{Code: "canceled", Message: "The sandbox call was cancelled.", err: ctx.Err()}
	case errors.Is(cctx.Err(), context.DeadlineExceeded):
		return timeoutErr(t, d, err)
	case unreach:
		return &SandboxError{Code: SandboxErrNodeUnreachable, Message: "The Observer node at " + t.addr + " did not answer. Start Observer with `observer start`.", err: err}
	}
	return &SandboxError{Code: "transport", Message: "The answer of the node at " + t.addr + " was cut off.", err: err}
}

// callTimeout is a call's own timeout (calls that are neither a create nor
// a run).
func (c *SandboxClient) callTimeout() time.Duration {
	if c.o.Timeout > 0 {
		return c.o.Timeout
	}
	return 2 * time.Minute
}

// createTimeout bounds a create: SandboxCreateTimeout, or the caller's
// Timeout when longer.
func (c *SandboxClient) createTimeout() time.Duration {
	return max(SandboxCreateTimeout, c.o.Timeout)
}

// runTimeout bounds a run of wall limit l.
func runTimeout(l SandboxLimits) time.Duration {
	wall := SandboxDefaultWall
	if l.WallMS > 0 {
		wall = time.Duration(l.WallMS) * time.Millisecond
	}
	return wall + SandboxRunMargin
}

// sent is a 2xx answer, open, with what classifies a later read error.
type sent struct {
	resp    *http.Response
	t       sandboxTarget
	ctx     context.Context
	cctx    context.Context
	timeout time.Duration
	cancel  context.CancelFunc
}

// send does one request bounded by timeout; a 2xx answer is returned open.
func (c *SandboxClient) send(ctx context.Context, method, path string, body any, timeout time.Duration, stream bool) (*sent, error) {
	t, err := c.target()
	if err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, &SandboxError{Code: "bad_request", Message: "The call's body could not be encoded: " + err.Error(), err: err}
		}
		rd = bytes.NewReader(raw)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	req, err := http.NewRequestWithContext(cctx, method, t.base+path, rd)
	if err != nil {
		cancel()
		return nil, &SandboxError{Code: "bad_request", Message: "The call could not be built: " + scrubToken(err.Error(), t.tok), err: err}
	}
	if stream {
		req.Header.Set("Accept", "application/x-ndjson, application/json")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+t.tok)
	resp, err := sandboxHTTP(0).Do(req)
	if err != nil {
		se := classify(ctx, cctx, t, timeout, err, true)
		cancel()
		return nil, se
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		cancel()
		return nil, sandboxAnswerError(t, resp.StatusCode, raw)
	}
	return &sent{resp: resp, t: t, ctx: ctx, cctx: cctx, timeout: timeout, cancel: cancel}, nil
}

// close closes the answer and its timeout.
func (a *sent) close() {
	_ = a.resp.Body.Close()
	a.cancel()
}

func (c *SandboxClient) call(ctx context.Context, method, path string, body any, out any, timeout time.Duration) error {
	a, err := c.send(ctx, method, path, body, timeout, false)
	if err != nil {
		return err
	}
	defer a.close()
	raw, err := io.ReadAll(io.LimitReader(a.resp.Body, 64<<20))
	if err != nil {
		return classify(a.ctx, a.cctx, a.t, a.timeout, err, false)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &SandboxError{Code: "bad_answer", Status: a.resp.StatusCode, Message: "The answer of the node at " + a.t.addr + " is not the sandbox JSON.", err: err}
	}
	return nil
}

// envWire checks env lightly (a name is not empty and holds no '=' or NUL)
// and answers it for the body, nil when empty.
func envWire(env map[string]string) (map[string]string, error) {
	if len(env) == 0 {
		return nil, nil
	}
	for k, v := range env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return nil, &SandboxError{Code: "bad_request", Message: fmt.Sprintf("The environment name %q is not one a command can take.", k)}
		}
	}
	return env, nil
}

func createWire(o SandboxCreateOptions) map[string]any {
	m := map[string]any{}
	if o.Profile != "" {
		m["profile"] = o.Profile
	}
	if o.MinIsolation != "" {
		m["min_isolation"] = o.MinIsolation
	}
	if o.Network != "" {
		m["network"] = o.Network
	}
	if o.TTLSeconds != 0 {
		m["ttl_seconds"] = o.TTLSeconds
	}
	if o.RunID != "" {
		m["run_id"] = o.RunID
	}
	return m
}

func filesWire(fs []SandboxFile) []map[string]any {
	out := make([]map[string]any, 0, len(fs))
	for _, f := range fs {
		m := map[string]any{"path": f.Path}
		if f.Bytes != nil {
			m["content_b64"] = base64.StdEncoding.EncodeToString(f.Bytes)
		} else {
			m["content"] = f.Text
		}
		if f.Mode != 0 {
			m["mode"] = f.Mode
		}
		out = append(out, m)
	}
	return out
}

func limitsWire(l SandboxLimits) map[string]any {
	m := map[string]any{}
	if l.WallMS > 0 {
		m["wall_ms"] = l.WallMS
	}
	if l.OutputBytes > 0 {
		m["output_bytes"] = l.OutputBytes
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

func normalRun(r *SandboxRunResult) {
	if r.Granted == nil {
		r.Granted = map[string]int64{}
	}
	if r.Used == nil {
		r.Used = map[string]int64{}
	}
}

// Status answers where this app stands on the node: its status, quota and
// box lifetime.
func (c *SandboxClient) Status(ctx context.Context) (SandboxStatus, error) {
	var out SandboxStatus
	err := c.call(ctx, http.MethodGet, SandboxPrefix+"/status", nil, &out, c.callTimeout())
	return out, err
}

// Create creates a box. It waits at least SandboxCreateTimeout, since the
// node gives a create up to 5 minutes.
func (c *SandboxClient) Create(ctx context.Context, o SandboxCreateOptions) (*SandboxBox, error) {
	var out struct {
		Box SandboxBoxInfo `json:"box"`
	}
	if err := c.call(ctx, http.MethodPost, SandboxPrefix+"/boxes", createWire(o), &out, c.createTimeout()); err != nil {
		return nil, err
	}
	return &SandboxBox{c: c, Info: out.Box}, nil
}

// Box is a handle on a box created earlier; nothing is sent.
func (c *SandboxClient) Box(id string) *SandboxBox {
	return &SandboxBox{c: c, Info: SandboxBoxInfo{ID: id}}
}

// RunCode runs one piece of code in a one-shot box (created, used and
// deleted by the node). On an error the result's ExitCode is -1.
func (c *SandboxClient) RunCode(ctx context.Context, code string, o SandboxRunCodeOptions) (SandboxRunResult, error) {
	body := map[string]any{"code": code}
	if o.Runtime != "" {
		body["runtime"] = o.Runtime
	}
	for k, v := range createWire(o.SandboxCreateOptions) {
		body[k] = v
	}
	if len(o.Files) > 0 {
		body["files"] = filesWire(o.Files)
	}
	if l := limitsWire(o.Limits); l != nil {
		body["limits"] = l
	}
	env, err := envWire(o.Env)
	if err != nil {
		return noExit(), err
	}
	if env != nil {
		body["env"] = env
	}
	var out struct {
		Result SandboxRunResult `json:"result"`
	}
	out.Result.ExitCode = -1
	if err := c.call(ctx, http.MethodPost, SandboxPrefix+"/run", body, &out, c.createTimeout()+runTimeout(o.Limits)); err != nil {
		return noExit(), err
	}
	normalRun(&out.Result)
	return out.Result, nil
}

// SandboxBox is one sandbox: write files, run, read files, extend, stop. A
// SandboxBox is not safe for concurrent Extend calls (Extend updates Info).
type SandboxBox struct {
	c *SandboxClient
	// Info is the box as the node last described it.
	Info SandboxBoxInfo
}

// ID is the box's id.
func (b *SandboxBox) ID() string { return b.Info.ID }

func (b *SandboxBox) path(rest string) string {
	return SandboxPrefix + "/boxes/" + url.PathEscape(b.Info.ID) + rest
}

// WriteFiles writes files into the box's workspace; answers how many.
func (b *SandboxBox) WriteFiles(ctx context.Context, files []SandboxFile) (int, error) {
	var out struct {
		Written int `json:"written"`
	}
	err := b.c.call(ctx, http.MethodPut, b.path("/files"), map[string]any{"files": filesWire(files)}, &out, b.c.callTimeout())
	return out.Written, err
}

// ReadFile reads a whole file out of the box. max (0: the node's default,
// 4 MiB, also its ceiling) bounds it: a larger file is refused with code
// too_large and status 413, never cut.
func (b *SandboxBox) ReadFile(ctx context.Context, path string, max int) (SandboxFileContent, error) {
	q := url.Values{"path": {path}}
	if max > 0 {
		q.Set("max", strconv.Itoa(max))
	}
	var out struct {
		Path       string `json:"path"`
		ContentB64 string `json:"content_b64"`
		Size       int64  `json:"size"`
	}
	if err := b.c.call(ctx, http.MethodGet, b.path("/files?"+q.Encode()), nil, &out, b.c.callTimeout()); err != nil {
		return SandboxFileContent{}, err
	}
	data, err := base64.StdEncoding.DecodeString(out.ContentB64)
	if err != nil {
		return SandboxFileContent{}, &SandboxError{Code: "bad_answer", Message: "The file's content is not base64.", err: err}
	}
	return SandboxFileContent{Path: out.Path, Data: data, Size: out.Size}, nil
}

// Extend extends the box's life and answers the box as the node now
// describes it (ExpiresAt moved, at most to MaxExpiresAt). Info is updated.
func (b *SandboxBox) Extend(ctx context.Context, o SandboxExtendOptions) (SandboxBoxInfo, error) {
	body := map[string]any{}
	if o.TTLSeconds != 0 {
		body["ttl_seconds"] = o.TTLSeconds
	}
	var out struct {
		Box SandboxBoxInfo `json:"box"`
	}
	if err := b.c.call(ctx, http.MethodPost, b.path("/extend"), body, &out, b.c.callTimeout()); err != nil {
		return SandboxBoxInfo{}, err
	}
	b.Info = out.Box
	return out.Box, nil
}

func execBody(cmd SandboxCommand, o SandboxRunOptions, stream bool) (map[string]any, error) {
	m := map[string]any{}
	if cmd.argv != nil {
		m["argv"] = cmd.argv
	} else {
		m["code"] = cmd.code
		if cmd.runtime != "" {
			m["runtime"] = cmd.runtime
		}
	}
	env, err := envWire(o.Env)
	if err != nil {
		return nil, err
	}
	if env != nil {
		m["env"] = env
	}
	if stream {
		m["stream"] = true
	}
	if l := limitsWire(o.Limits); l != nil {
		m["limits"] = l
	}
	return m, nil
}

// Run runs a command or code and answers the whole result. It waits the
// run's wall_ms (600000 when not given) plus SandboxRunMargin. On an error
// the result's ExitCode is -1.
func (b *SandboxBox) Run(ctx context.Context, cmd SandboxCommand, o SandboxRunOptions) (SandboxRunResult, error) {
	body, err := execBody(cmd, o, false)
	if err != nil {
		return noExit(), err
	}
	var out struct {
		Result SandboxRunResult `json:"result"`
	}
	out.Result.ExitCode = -1
	if err := b.c.call(ctx, http.MethodPost, b.path("/exec"), body, &out, runTimeout(o.Limits)); err != nil {
		return noExit(), err
	}
	normalRun(&out.Result)
	return out.Result, nil
}

// RunStream runs a command or code, calling fn (when not nil) with each
// event as it comes, and answers the result (stdout and stderr filled from
// the events). An error event answers a SandboxError with status 0; a
// stream that ends without its exit answers code stream_ended. On an error
// the result's ExitCode is -1.
func (b *SandboxBox) RunStream(ctx context.Context, cmd SandboxCommand, o SandboxRunOptions, fn func(SandboxRunEvent)) (SandboxRunResult, error) {
	body, err := execBody(cmd, o, true)
	if err != nil {
		return noExit(), err
	}
	a, err := b.c.send(ctx, http.MethodPost, b.path("/exec"), body, runTimeout(o.Limits), true)
	if err != nil {
		return noExit(), err
	}
	defer a.close()
	var out, errb strings.Builder
	sc := bufio.NewScanner(a.resp.Body)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev struct {
			Type    string            `json:"type"`
			Data    string            `json:"data"`
			Result  *SandboxRunResult `json:"result"`
			Error   string            `json:"error"`
			Message string            `json:"message"`
		}
		if err := json.Unmarshal(line, &ev); err != nil {
			return noExit(), &SandboxError{Code: "bad_answer", Message: "A line of the run's stream is not JSON.", err: err}
		}
		switch ev.Type {
		case "stdout", "stderr":
			if ev.Type == "stdout" {
				out.WriteString(ev.Data)
			} else {
				errb.WriteString(ev.Data)
			}
			if fn != nil {
				fn(SandboxRunEvent{Type: ev.Type, Data: ev.Data})
			}
		case "exit":
			r := noExit()
			if ev.Result != nil {
				r = *ev.Result
			}
			normalRun(&r)
			if r.Stdout == "" {
				r.Stdout = out.String()
			}
			if r.Stderr == "" {
				r.Stderr = errb.String()
			}
			if fn != nil {
				fn(SandboxRunEvent{Type: "exit", Result: &r})
			}
			return r, nil
		case "error":
			code := ev.Error
			if code == "" {
				code = "error"
			}
			return noExit(), &SandboxError{Code: code, Message: scrubToken(ev.Message, a.t.tok)}
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.EOF) {
		se := classify(a.ctx, a.cctx, a.t, a.timeout, err, false)
		if se.Code == "transport" {
			se.Message = "The run's stream from the node at " + a.t.addr + " broke."
		}
		return noExit(), se
	}
	return noExit(), &SandboxError{Code: "stream_ended", Message: "The run's stream ended before its exit."}
}

// Stop deletes the box; answers whether the node deleted it.
func (b *SandboxBox) Stop(ctx context.Context) (bool, error) {
	var out struct {
		Deleted bool `json:"deleted"`
	}
	err := b.c.call(ctx, http.MethodDelete, b.path(""), nil, &out, b.c.callTimeout())
	return out.Deleted, err
}
