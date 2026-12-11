package sdksandbox

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/sdkapptoken"
)

// APIVersion is the wire version every answer carries.
const APIVersion = 1

// The network words a box may ask for. None is the default: a box reaches
// nothing unless the app asks for the internet; a box from a profile gets
// the profile's own network.
const (
	NetworkNone     = "none"
	NetworkInternet = "internet"
)

// Workspace is where a box's relative paths live.
const Workspace = "/workspace"

// Bounds of one request.
const (
	MinTTL         = time.Minute
	MaxFiles       = 64
	MaxFileBytes   = 4 << 20
	MaxTotalBytes  = 16 << 20
	MaxReadBytes   = 4 << 20
	MaxPathBytes   = 256
	MaxArgv        = 256
	MaxCodeBytes   = 256 << 10
	DefaultWallMS  = 60_000
	MaxWallMS      = 10 * 60_000
	DefaultOutput  = 1 << 20
	MaxOutputBytes = 4 << 20
	MaxEnv         = 64
	MaxEnvBytes    = 64 << 10
)

// The refusal codes (the error member of the envelope).
const (
	CodeBadRequest        = "bad_request"
	CodeBrowserRefused    = "browser_refused"
	CodeSandboxOff        = "sandbox_off"
	CodeNoBackend         = "no_backend"
	CodeQuotaExceeded     = "quota_exceeded"
	CodeLifetimeCap       = "lifetime_cap"
	CodeProfileNotAllowed = "profile_not_allowed"
	CodeConsentRequired   = "consent_required"
	CodeIsolationRefused  = "isolation_refused"
	CodeExecRefused       = "exec_refused"
	CodeNotFound          = "not_found"
	CodeUnavailable       = "sandbox_unavailable"
	CodeBackendError      = "backend_error"
	CodeTooLarge          = "too_large"
)

// Refusal is a refused call: an HTTP status, a closed code and one plain
// sentence (never a key, a token, code or output).
type Refusal struct {
	Status  int    `json:"-"`
	Code    string `json:"error"`
	Message string `json:"message"`
}

// Error makes a Refusal an error.
func (r *Refusal) Error() string { return r.Code + ": " + r.Message }

// Refuse builds a refusal with a formatted sentence.
func Refuse(status int, code, format string, a ...any) *Refusal {
	return &Refusal{Status: status, Code: code, Message: fmt.Sprintf(format, a...)}
}

// BadRequest is a 400 with a plain sentence.
func BadRequest(format string, a ...any) *Refusal {
	return Refuse(400, CodeBadRequest, format, a...)
}

// Off is the answer while the component is off.
func Off() *Refusal {
	return Refuse(404, CodeSandboxOff, "Sandboxes for AI apps are off on this machine. Turn on the apps.sandbox component (observer components add apps.sandbox) and a sandbox backend that can hold app boxes.")
}

// SwitchedOff is the refusal of a new box, or an extension, while the
// machine's sandbox switch ([terminal.sandbox].enabled) is off: app boxes
// follow the switch sandboxed terminals follow, with the same wording.
func SwitchedOff() *Refusal {
	return Refuse(503, CodeSandboxOff, "[terminal.sandbox].enabled is false, so no app box is made or extended; turn sandboxed terminals on in Terminals > Settings > Sandbox isolation (app boxes follow the same switch).")
}

// ---- the backend pick --------------------------------------------------------

// BackendRow is one sandbox backend as the pick sees it, in the order of
// [terminal.sandbox].backends (rows not listed come after, Listed false).
type BackendRow struct {
	ID string
	// AppBoxes is the registry capability: the row can hold an AI app's
	// boxes (sandboxbackend.Capability.AppBoxes).
	AppBoxes bool
	// Listed: the row is in [terminal.sandbox].backends.
	Listed bool
	// Selected: the row's driver component is active in this build.
	Selected bool
}

// pickRules judge a configured backend ([terminal.sandbox.apps].backend),
// top-down; the first refusal answers.
var pickRules = []struct {
	name string
	bad  func(r BackendRow, found bool) bool
	why  string
}{
	{"unknown", func(_ BackendRow, found bool) bool { return !found }, "[terminal.sandbox.apps].backend names %q, which is not a sandbox backend."},
	{"no app boxes", func(r BackendRow, _ bool) bool { return !r.AppBoxes }, "The sandbox backend %q cannot hold an app's boxes; set [terminal.sandbox.apps].backend to one that can, or leave it empty."},
	{"not listed", func(r BackendRow, _ bool) bool { return !r.Listed }, "The sandbox backend %q is not in [terminal.sandbox].backends; add it there to use it for app boxes."},
	{"not selected", func(r BackendRow, _ bool) bool { return !r.Selected }, "The sandbox backend %q is off in this build or its component is not selected."},
}

// PickBackend picks the backend an app's boxes go to: the configured one
// when every rule passes, else (nothing configured) the first listed row
// that can hold app boxes and is selected. No backend is a 503 no_backend.
func PickBackend(configured string, rows []BackendRow) (string, *Refusal) {
	configured = strings.TrimSpace(configured)
	if configured != "" {
		var row BackendRow
		found := false
		for _, r := range rows {
			if r.ID == configured {
				row, found = r, true
				break
			}
		}
		for _, rule := range pickRules {
			if rule.bad(row, found) {
				return "", Refuse(503, CodeNoBackend, rule.why, configured)
			}
		}
		return configured, nil
	}
	for _, r := range rows {
		if r.AppBoxes && r.Listed && r.Selected {
			return r.ID, nil
		}
	}
	return "", Refuse(503, CodeNoBackend, "No sandbox backend on this machine can hold an app's boxes: list one in [terminal.sandbox].backends and connect it.")
}

// ---- lifetime ----------------------------------------------------------------

// Lifetime is the box lifetime ruling: a box starts with Step and is
// extended, never past Max counted from its create.
type Lifetime struct {
	Step time.Duration
	Max  time.Duration
}

// Fill puts the defaults into unset fields (15 minutes, 24 hours) and keeps
// Max at or above Step.
func (l Lifetime) Fill() Lifetime {
	if l.Step <= 0 {
		l.Step = 15 * time.Minute
	}
	if l.Step < MinTTL {
		l.Step = MinTTL
	}
	if l.Max <= 0 {
		l.Max = 24 * time.Hour
	}
	l.Max = max(l.Max, l.Step)
	return l
}

// grant is the lifetime one create or extension asks for: 0 is the step,
// otherwise lowered to the step and raised to MinTTL.
func (l Lifetime) grant(seconds int) (time.Duration, *Refusal) {
	switch {
	case seconds < 0:
		return 0, BadRequest("A box lifetime cannot be negative.")
	case seconds == 0:
		return l.Step, nil
	}
	d := time.Duration(seconds) * time.Second
	return min(max(d, MinTTL), l.Step), nil
}

// Extension is a planned extension: the box's new deadline and the
// box-minutes it adds.
type Extension struct {
	Deadline   time.Time
	AddMinutes int
}

// PlanExtend plans an extension of a box created at created whose deadline
// is deadline: the new deadline is now plus the grant, never past created
// plus Max. A box at its cap is refused (lifetime_cap); a grant that would
// not move the deadline changes nothing.
func (l Lifetime) PlanExtend(created, deadline, now time.Time, seconds int) (Extension, *Refusal) {
	l = l.Fill()
	g, ref := l.grant(seconds)
	if ref != nil {
		return Extension{}, ref
	}
	limit := created.Add(l.Max)
	if !deadline.Before(limit) {
		return Extension{}, Refuse(409, CodeLifetimeCap, "The box has reached its longest life (%d seconds from its start). Create a new box.", int(l.Max/time.Second))
	}
	want := now.Add(g)
	if want.After(limit) {
		want = limit
	}
	if !want.After(deadline) {
		return Extension{Deadline: deadline}, nil
	}
	return Extension{Deadline: want, AddMinutes: Minutes(want.Sub(deadline))}, nil
}

// Minutes rounds a duration up to whole minutes.
func Minutes(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return int((d + time.Minute - 1) / time.Minute)
}

// ---- create ------------------------------------------------------------------

// CreateRequest is POST /boxes.
type CreateRequest struct {
	// Profile names a profile kept on the backend ("" = its default).
	Profile string `json:"profile,omitempty"`
	// MinIsolation is the weakest isolation class the app accepts
	// (process, container, userspace_kernel, hw_vm; "" = no floor of its
	// own).
	MinIsolation string `json:"min_isolation,omitempty"`
	// Network is none (the default) or internet.
	Network string `json:"network,omitempty"`
	// TTLSeconds is the box's first lifetime (default and most: the step,
	// 900 seconds unless configured; at least 60).
	TTLSeconds int `json:"ttl_seconds,omitempty"`
	// RunID names the app's run (labels and the run list), optional.
	RunID string `json:"run_id,omitempty"`
}

// ExtendRequest is POST /boxes/{id}/extend.
type ExtendRequest struct {
	// TTLSeconds is how long from now the box should live (default and
	// most: the step; never past the cap counted from the create).
	TTLSeconds int `json:"ttl_seconds,omitempty"`
}

// Box is a box as the app sees it: its id and what it got, never a
// credential.
type Box struct {
	ID           string `json:"id"`
	Profile      string `json:"profile,omitempty"`
	Isolation    string `json:"isolation,omitempty"`
	Network      string `json:"network"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	MaxExpiresAt string `json:"max_expires_at,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	Backend      string `json:"backend"`
	// ProfileNote is what the host list in force left out of the box's
	// profile network, in plain words; omitted when nothing was.
	ProfileNote string `json:"profile_note,omitempty"`
}

var (
	runIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	envRE   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// Created is a checked CreateRequest.
type Created struct {
	Profile      string
	MinIsolation vocab.IsoClass
	Network      string
	TTL          time.Duration
	RunID        string
}

// CheckCreate checks and fills a create under the lifetime ruling.
func CheckCreate(r CreateRequest, life Lifetime) (Created, *Refusal) {
	life = life.Fill()
	out := Created{Profile: strings.TrimSpace(r.Profile), RunID: strings.TrimSpace(r.RunID)}
	if out.Profile == sdkapptoken.DefaultProfileKey {
		out.Profile = ""
	}
	if out.Profile != "" {
		if err := sdkapptoken.CheckProfileName(out.Profile); err != nil {
			return Created{}, BadRequest("%s.", upper(err.Error()))
		}
	}
	if out.RunID != "" && !runIDRE.MatchString(out.RunID) {
		return Created{}, BadRequest("The run id is not 1 to 128 letters, digits or . _ : -.")
	}
	switch n := strings.ToLower(strings.TrimSpace(r.Network)); n {
	case "", NetworkNone:
		out.Network = NetworkNone
	case NetworkInternet:
		out.Network = NetworkInternet
	default:
		return Created{}, BadRequest("The network %q is not none or internet.", r.Network)
	}
	if m := strings.TrimSpace(r.MinIsolation); m != "" {
		c := vocab.IsoClass(m)
		if !c.Valid() || c == vocab.ClassNone {
			return Created{}, BadRequest("The isolation %q is not one of process, container, userspace_kernel or hw_vm.", m)
		}
		out.MinIsolation = c
	}
	ttl, ref := life.grant(r.TTLSeconds)
	if ref != nil {
		return Created{}, ref
	}
	out.TTL = ttl
	return out, nil
}

// ProfileRefusal refuses a box on a profile a person did not allow the app.
func ProfileRefusal(app, profile string) *Refusal {
	what := "the profile " + profile
	if profile == "" {
		what = "the backend's default profile"
	}
	return Refuse(403, CodeProfileNotAllowed, "The app %q was not allowed %s. A person allows it when minting the token (observer apps sandbox token mint --profile).", app, what)
}

// Floor is the isolation a box must get: the strongest of what the app
// asks, this machine's floor ([terminal.sandbox] min_isolation) and the
// organization's floor. "" means no floor.
func Floor(classes ...vocab.IsoClass) vocab.IsoClass {
	var best vocab.IsoClass
	for _, c := range classes {
		if c == "" || !c.Valid() || c == vocab.ClassNone {
			continue
		}
		if best == "" || c.Rank() > best.Rank() {
			best = c
		}
	}
	return best
}

// Tier is the network tier a box is created at. A named profile's own
// network decides (the internet tier sends no network of its own with a
// profile, so the backend applies the profile's); with no profile it is the
// app's word, none unless it asks for the internet. A person allowed the
// profile for the app at mint, so its network is the person's choice.
func Tier(profile, network string) vocab.Tier {
	if profile != "" || network == NetworkInternet {
		return vocab.TierInternet
	}
	return vocab.TierNone
}

// NetworkWord is the network word the app sees: none when the backend says
// the box got none, internet when it got a limited or open network, and the
// app's ask when the backend did not say.
func NetworkWord(got, asked string) string {
	switch got {
	case "":
		return asked
	case NetworkNone:
		return NetworkNone
	}
	return NetworkInternet
}

// ---- files -------------------------------------------------------------------

// FileIn is one file to write: a path relative to the box's workspace and
// its content (text, or base64 in ContentB64).
type FileIn struct {
	Path       string `json:"path"`
	Content    string `json:"content,omitempty"`
	ContentB64 string `json:"content_b64,omitempty"`
	Mode       uint32 `json:"mode,omitempty"`
}

// WriteFilesRequest is PUT /boxes/{id}/files.
type WriteFilesRequest struct {
	Files []FileIn `json:"files"`
}

// File is a checked file: the path in the box and its bytes.
type File struct {
	BoxPath string
	Mode    uint32
	Data    []byte
}

// BoxPath maps a path relative to the workspace onto the box. An absolute
// path, a path with .., an empty path or a path with a control character
// is refused.
func BoxPath(rel string) (string, *Refusal) {
	p := strings.TrimSpace(rel)
	switch {
	case p == "":
		return "", BadRequest("A file needs a path.")
	case len(p) > MaxPathBytes:
		return "", BadRequest("The path is longer than %d bytes.", MaxPathBytes)
	case strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\"):
		return "", BadRequest("The path %q is absolute; paths are relative to the box's workspace.", p)
	case strings.ContainsAny(p, "\\\x00") || strings.IndexFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0:
		return "", BadRequest("The path has a character a path in the box cannot hold.")
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return "", BadRequest("The path %q leaves the box's workspace.", p)
		}
	}
	clean := path.Clean(p)
	if clean == "." {
		return "", BadRequest("The path %q names the workspace itself, not a file.", p)
	}
	return Workspace + "/" + clean, nil
}

// CheckFiles checks a write: paths, counts and sizes. decode turns
// ContentB64 into bytes (the caller's base64 decoder).
func CheckFiles(in []FileIn, decode func(string) ([]byte, error)) ([]File, *Refusal) {
	if len(in) == 0 {
		return nil, BadRequest("Name at least one file to write.")
	}
	if len(in) > MaxFiles {
		return nil, BadRequest("%d files is more than the %d one call writes.", len(in), MaxFiles)
	}
	total := 0
	seen := map[string]bool{}
	out := make([]File, 0, len(in))
	for _, f := range in {
		bp, ref := BoxPath(f.Path)
		if ref != nil {
			return nil, ref
		}
		if seen[bp] {
			return nil, BadRequest("The path %q is named twice.", f.Path)
		}
		seen[bp] = true
		var data []byte
		switch {
		case f.ContentB64 != "" && f.Content != "":
			return nil, BadRequest("The file %q has both content and content_b64; send one.", f.Path)
		case f.ContentB64 != "":
			b, err := decode(f.ContentB64)
			if err != nil {
				return nil, BadRequest("The content_b64 of %q is not base64.", f.Path)
			}
			data = b
		default:
			data = []byte(f.Content)
		}
		if len(data) > MaxFileBytes {
			return nil, BadRequest("The file %q is %d bytes, over the %d bytes one file may hold.", f.Path, len(data), MaxFileBytes)
		}
		total += len(data)
		if total > MaxTotalBytes {
			return nil, BadRequest("The files are over the %d bytes one call writes.", MaxTotalBytes)
		}
		mode := f.Mode & 0o777
		if mode == 0 {
			mode = 0o644
		}
		out = append(out, File{BoxPath: bp, Mode: mode, Data: data})
	}
	return out, nil
}

// ---- runs --------------------------------------------------------------------

// ExecRequest is POST /boxes/{id}/exec: argv, or code in a runtime.
type ExecRequest struct {
	Argv    []string         `json:"argv,omitempty"`
	Code    string           `json:"code,omitempty"`
	Runtime string           `json:"runtime,omitempty"`
	Stream  bool             `json:"stream,omitempty"`
	Limits  map[string]int64 `json:"limits,omitempty"`
	// Env is extra environment for the command.
	Env map[string]string `json:"env,omitempty"`
}

// RunCodeRequest is POST /run: a one-shot box for one piece of code.
type RunCodeRequest struct {
	CreateRequest
	Code    string           `json:"code"`
	Runtime string           `json:"runtime,omitempty"`
	Files   []FileIn         `json:"files,omitempty"`
	Limits  map[string]int64 `json:"limits,omitempty"`
	// Env is extra environment for the code.
	Env map[string]string `json:"env,omitempty"`
}

// ExecResult is what a run answers (the last event of a stream, or the
// whole body of a non-streamed run).
type ExecResult struct {
	ExitCode        int              `json:"exit_code"`
	Outcome         string           `json:"outcome"`
	Stdout          string           `json:"stdout,omitempty"`
	Stderr          string           `json:"stderr,omitempty"`
	StdoutTruncated bool             `json:"stdout_truncated,omitempty"`
	StderrTruncated bool             `json:"stderr_truncated,omitempty"`
	Granted         map[string]int64 `json:"granted,omitempty"`
	Used            map[string]int64 `json:"used,omitempty"`
	ExecID          string           `json:"exec_id,omitempty"`
	Detail          string           `json:"detail,omitempty"`
}

// The stream event types (one JSON object per line, NDJSON).
const (
	EventStdout = "stdout"
	EventStderr = "stderr"
	EventExit   = "exit"
	EventError  = "error"
)

// Event is one line of a streamed run.
type Event struct {
	Type string `json:"type"`
	Data string `json:"data,omitempty"`
	// Result is set on the exit event.
	Result *ExecResult `json:"result,omitempty"`
	// Error and Message are set on an error event.
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

// Runtime is how a runtime runs a code file: its code is written to
// CodePath (one file per execution, so two runs in one box at once never
// overwrite each other's code).
type Runtime struct {
	File string
	Argv []string
}

// runtimes is the runtime table: the code is written to File in the
// workspace and run with Argv plus the file's path.
var runtimes = map[string]Runtime{
	"python": {File: ".sbo-run/main.py", Argv: []string{"python3"}},
	"node":   {File: ".sbo-run/main.js", Argv: []string{"node"}},
	"bash":   {File: ".sbo-run/main.sh", Argv: []string{"bash"}},
	"sh":     {File: ".sbo-run/main.sh", Argv: []string{"sh"}},
}

// DefaultRuntime is the runtime a code run without one uses.
const DefaultRuntime = "python"

// Runtimes returns the runtime names, sorted.
func Runtimes() []string { return []string{"bash", "node", "python", "sh"} }

// CodePath is where an execution's code file lives in the box: under the
// workspace's .sbo-run, in a folder of its own named by the execution id.
func (r Runtime) CodePath(execID string) string {
	return Workspace + "/" + path.Dir(r.File) + "/" + execID + "/" + path.Base(r.File)
}

// RuntimeFor returns a runtime's row.
func RuntimeFor(name string) (Runtime, *Refusal) {
	if name == "" {
		name = DefaultRuntime
	}
	r, ok := runtimes[name]
	if !ok {
		return Runtime{}, BadRequest("The runtime %q is not one of %s.", name, strings.Join(Runtimes(), ", "))
	}
	return r, nil
}

// Exec is a checked run.
type Exec struct {
	Argv    []string
	Code    []byte
	Runtime string
	Limits  map[string]int64
	Env     map[string]string
	Stream  bool
}

// The run limits an app may lower (the rest are the backend's).
const (
	LimitWallMS      = "wall_ms"
	LimitOutputBytes = "output_bytes"
)

// CheckExec checks a run: argv or code (not both), the runtime, the
// environment (names and size) and the limits (wall_ms and output_bytes,
// positive; lowered to the bounds; others refused).
func CheckExec(r ExecRequest) (Exec, *Refusal) {
	out := Exec{Stream: r.Stream, Runtime: r.Runtime}
	switch {
	case len(r.Argv) > 0 && r.Code != "":
		return Exec{}, BadRequest("A run takes argv or code, not both.")
	case len(r.Argv) == 0 && r.Code == "":
		return Exec{}, BadRequest("A run needs argv or code.")
	case len(r.Argv) > MaxArgv:
		return Exec{}, BadRequest("argv has %d words, over %d.", len(r.Argv), MaxArgv)
	case len(r.Code) > MaxCodeBytes:
		return Exec{}, BadRequest("The code is %d bytes, over %d.", len(r.Code), MaxCodeBytes)
	}
	if len(r.Argv) > 0 {
		n := 0
		for _, a := range r.Argv {
			n += len(a)
			if strings.ContainsRune(a, 0) {
				return Exec{}, BadRequest("An argv word holds a NUL byte.")
			}
		}
		if n > MaxCodeBytes {
			return Exec{}, BadRequest("argv is %d bytes, over %d.", n, MaxCodeBytes)
		}
		if r.Runtime != "" {
			return Exec{}, BadRequest("A runtime goes with code, not with argv.")
		}
		out.Argv = append([]string(nil), r.Argv...)
	} else {
		if _, ref := RuntimeFor(r.Runtime); ref != nil {
			return Exec{}, ref
		}
		if out.Runtime == "" {
			out.Runtime = DefaultRuntime
		}
		out.Code = []byte(r.Code)
	}
	if len(r.Env) > MaxEnv {
		return Exec{}, BadRequest("%d environment variables is more than %d.", len(r.Env), MaxEnv)
	}
	size := 0
	for k, v := range r.Env {
		if !envRE.MatchString(k) {
			return Exec{}, BadRequest("%q is not an environment variable name.", k)
		}
		if strings.ContainsRune(v, 0) {
			return Exec{}, BadRequest("The value of %s holds a NUL byte.", k)
		}
		size += len(k) + len(v)
	}
	if size > MaxEnvBytes {
		return Exec{}, BadRequest("The environment is %d bytes, over %d.", size, MaxEnvBytes)
	}
	if len(r.Env) > 0 {
		out.Env = make(map[string]string, len(r.Env))
		for k, v := range r.Env {
			out.Env[k] = v
		}
	}
	lim, ref := CheckLimits(r.Limits)
	if ref != nil {
		return Exec{}, ref
	}
	out.Limits = lim
	return out, nil
}

// CheckLimits fills the two limits an app may set: each defaulted, lowered
// to its bound, and refused when not positive or unknown.
func CheckLimits(in map[string]int64) (map[string]int64, *Refusal) {
	out := map[string]int64{LimitWallMS: DefaultWallMS, LimitOutputBytes: DefaultOutput}
	bounds := map[string]int64{LimitWallMS: MaxWallMS, LimitOutputBytes: MaxOutputBytes}
	for k, v := range in {
		b, ok := bounds[k]
		if !ok {
			return nil, BadRequest("%q is not a limit an app sets (wall_ms or output_bytes).", k)
		}
		if v <= 0 {
			return nil, BadRequest("The limit %s must be a positive number.", k)
		}
		out[k] = min(v, b)
	}
	return out, nil
}

// ---- quota -------------------------------------------------------------------

// Quota is one app's sandbox quota.
type Quota struct {
	BoxesAtOnce      int `json:"boxes_at_once"`
	RunsPerMinute    int `json:"runs_per_minute"`
	BoxMinutesPerDay int `json:"box_minutes_per_day"`
}

// DefaultQuota is what a newly minted app gets unless configured.
var DefaultQuota = Quota{BoxesAtOnce: 2, RunsPerMinute: 30, BoxMinutesPerDay: 240}

// Fill puts the defaults into unset fields.
func (q Quota) Fill() Quota {
	if q.BoxesAtOnce <= 0 {
		q.BoxesAtOnce = DefaultQuota.BoxesAtOnce
	}
	if q.RunsPerMinute <= 0 {
		q.RunsPerMinute = DefaultQuota.RunsPerMinute
	}
	if q.BoxMinutesPerDay <= 0 {
		q.BoxMinutesPerDay = DefaultQuota.BoxMinutesPerDay
	}
	return q
}

// Usage is what an app is using now.
type Usage struct {
	OpenBoxes int `json:"open_boxes"`
	// RunsLastMinute counts the runs started in the last 60 seconds.
	RunsLastMinute int `json:"runs_last_minute"`
	// BoxMinutesToday counts the box-minutes booked today (UTC).
	BoxMinutesToday int `json:"box_minutes_today"`
}

// minutesLeft is what is left of the app's day.
func (q Quota) minutesLeft(u Usage) int { return q.Fill().BoxMinutesPerDay - u.BoxMinutesToday }

// PlanBox decides a create against the quota: the box's first lifetime,
// lowered to what is left of the day's box-minutes, or a refusal.
func (q Quota) PlanBox(app string, u Usage, ttl time.Duration) (time.Duration, *Refusal) {
	q = q.Fill()
	if u.OpenBoxes >= q.BoxesAtOnce {
		return 0, Refuse(429, CodeQuotaExceeded, "The app %q already has %d boxes open, its limit. Stop one before you create another.", app, u.OpenBoxes)
	}
	left := q.minutesLeft(u)
	if left < int(MinTTL/time.Minute) {
		return 0, q.dayRefusal(app, u)
	}
	return min(ttl, time.Duration(left)*time.Minute), nil
}

// PlanExtendMinutes lowers an extension's minutes to what is left of the
// app's day; none left is a refusal.
func (q Quota) PlanExtendMinutes(app string, u Usage, minutes int) (int, *Refusal) {
	left := q.minutesLeft(u)
	if left <= 0 {
		return 0, q.dayRefusal(app, u)
	}
	return min(minutes, left), nil
}

func (q Quota) dayRefusal(app string, u Usage) *Refusal {
	return Refuse(429, CodeQuotaExceeded, "The app %q has used %d of its %d box-minutes today. It can use boxes again tomorrow (UTC).", app, u.BoxMinutesToday, q.Fill().BoxMinutesPerDay)
}

// CheckRun decides a run against the quota.
func (q Quota) CheckRun(app string, u Usage) *Refusal {
	q = q.Fill()
	if u.RunsLastMinute >= q.RunsPerMinute {
		return Refuse(429, CodeQuotaExceeded, "The app %q started %d runs in the last minute, its limit. Wait a moment and try again.", app, u.RunsLastMinute)
	}
	return nil
}

// RunsInLastMinute counts the times within a minute before now and returns
// them, dropping older ones.
func RunsInLastMinute(times []time.Time, now time.Time) (int, []time.Time) {
	keep := times[:0]
	for _, t := range times {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	return len(keep), keep
}

// ---- labels ------------------------------------------------------------------

// The label keys every box carries, beside the backend's run label.
const (
	LabelApp    = "observer-app"
	LabelSDKRun = "observer-sdk-run"
	// RunPrefix starts the run label of every SDK box, so the leftover list
	// and the sweep tell an app's box from a terminal's.
	RunPrefix = "sdk-"
)

// RunLabel is a box's run label: the SDK prefix, the app and a sequence.
func RunLabel(appID string, seq uint64) string {
	return fmt.Sprintf("%s%s-%d", RunPrefix, strings.TrimPrefix(appID, "app_"), seq)
}

// IsSDKRun reports whether a run label is an SDK box's.
func IsSDKRun(label string) bool { return strings.HasPrefix(label, RunPrefix) }

// Labels are the labels of a box (runKey is the backend's run label key).
func Labels(runKey, runLabel, appID, runID string) map[string]string {
	l := map[string]string{runKey: runLabel, LabelApp: appID}
	if runID != "" {
		l[LabelSDKRun] = runID
	}
	return l
}

// ---- helpers -------------------------------------------------------------------

// Sentence makes a message one plain sentence: trimmed, first letter
// upper-cased, ending with a full stop.
func Sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "Something went wrong."
	}
	s = upper(s)
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "?") && !strings.HasSuffix(s, "!") {
		s += "."
	}
	return s
}

func upper(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
