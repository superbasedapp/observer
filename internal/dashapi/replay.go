package dashapi

import (
	"context"
	"time"
)

// Replay is the seam the agent-run security assessments' "Replay in a clean
// box" (lane A2) reaches the machine through: whether a clean box can be built
// here, and the one function that starts one. cmd builds it
// (cmd/observer/security_assess_replay_wire.go); the dashboard package starts no
// process and opens no socket of its own. Every type here is a plain value.
//
// A nil Options.Replay (a build without the security module, or a dashboard
// that was not wired) reads as "this machine cannot replay": the route says so
// and nothing starts.
type Replay struct {
	// Ctx is the daemon-lifetime context a replay runs under: a daemon stop ends
	// it, and the replay's record is closed as stopped.
	Ctx context.Context
	// Platform reports why a clean box cannot be started here (nil: it can). It
	// is cheap and cached by the wiring.
	Platform func(ctx context.Context) *ReplayFailure
	// Start makes the box and waits until the app answers. The box it returns
	// is the caller's to close.
	Start func(ctx context.Context, spec ReplaySpec) (ReplayBox, *ReplayFailure)
}

// ReplayFailure is a reason a box could not be started: a code of the replay
// reasons table (internal/secassess.ReplayReasons) and a detail that follows
// its sentence.
type ReplayFailure struct {
	Code   string
	Detail string
}

// ReplaySpec is what a box is started from.
type ReplaySpec struct {
	Workspace string
	Argv      []string
	Cwd       string
	Prepare   [][]string
	Port      int
	// More are the further addresses of a run of several, started in the same
	// box beside the first.
	More         []ReplayApp
	ReadyWait    time.Duration
	CopyMaxBytes int64
}

// ReplayApp is one further program of a box (what ReplaySpec says for the first).
type ReplayApp struct {
	Argv    []string
	Cwd     string
	Prepare [][]string
	Port    int
}

// ReplayRequest is one request sent to the app in the box.
type ReplayRequest struct {
	Host string
	// Port is the port of the app the request goes to (0: the first address).
	Port    int
	Method  string
	Path    string
	Headers [][2]string
	Body    string
}

// ReplayAnswer is what the app answered.
type ReplayAnswer struct {
	Status        int
	Headers       [][2]string
	Body          []byte
	BodyTruncated bool
	MS            int
}

// ReplayBox is a running clean box.
type ReplayBox struct {
	// Mode says how the workspace was laid out in the box: "overlay" or "copy".
	Mode string
	// ReadyMS is how long the app took to answer.
	ReadyMS int
	// Do sends one request to the app.
	Do func(ctx context.Context, req ReplayRequest) (ReplayAnswer, error)
	// Close kills everything the box started and removes what it made.
	Close func() error
}
