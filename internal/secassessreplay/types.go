package secassessreplay

import (
	"context"
	"strings"
	"time"
)

// Spec is what a box is started from.
type Spec struct {
	// Workspace is the project's folder on the host.
	Workspace string
	// Argv and Cwd are the start command and its project-relative folder.
	Argv []string
	Cwd  string
	// Prepare are the preparation steps to run first (only when ticked).
	Prepare [][]string
	// Port is the port the app answers on inside the box.
	Port int
	// More are the further addresses of a run of several: each is started in the
	// same box beside the first and answers on a port of its own. The box is
	// ready only when every app answers.
	More         []App
	ReadyWait    time.Duration
	CopyMaxBytes int64
}

// App is one further program of a box: what Spec says for the first.
type App struct {
	Argv    []string
	Cwd     string
	Prepare [][]string
	Port    int
}

// Failure is a reason the box could not be started or used: a code of the
// replay reasons table (internal/secassess.ReplayReasons) and a detail that
// follows its sentence.
type Failure struct {
	Code   string
	Detail string
}

// Error implements error.
func (f *Failure) Error() string { return "secassessreplay: " + f.Code + ": " + f.Detail }

// Request is one request sent to the app in the box.
type Request struct {
	// Host is the host name the request carries (the run's target host).
	Host string
	// Port is the port of the app the request goes to; 0 is the first address.
	Port    int
	Method  string
	Path    string
	Headers [][2]string
	Body    string
}

// Answer is what the app answered.
type Answer struct {
	Status        int
	Headers       [][2]string
	Body          []byte
	BodyTruncated bool
	MS            int
}

// Limits of one answer.
const (
	// MaxAnswerBody is how much of a response body is read.
	MaxAnswerBody = 64 << 10
	// RequestTimeout bounds one request.
	RequestTimeout = 20 * time.Second
)

// Starter starts boxes; Boxer is the real one.
type Starter interface {
	// Platform reports why a clean box cannot be started here (nil: it can).
	Platform(ctx context.Context) *Failure
	// Start makes the box and waits until the app answers.
	Start(ctx context.Context, spec Spec) (*Session, *Failure)
}

// PlatformTools are the probes of the platform check, handed to a PlatformProbe:
// data and funcs only, so the ladder that reads them stays pure and this package
// does not import the isolation component's package.
type PlatformTools struct {
	// GOOS is the daemon's OS.
	GOOS string
	// LookBwrap finds the bubblewrap binary.
	LookBwrap func() (string, error)
	// Version returns the raw output of `bwrap --version`.
	Version func() (string, error)
	// Canary and NetCanary run bubblewrap's fixed smoke commands (the second
	// with a private network namespace). They return bubblewrap's own stderr
	// beside the error, for a reason that names the real cause.
	Canary    func() (stderr string, err error)
	NetCanary func() (stderr string, err error)
}

// PlatformVerdict is what a platform check says.
type PlatformVerdict struct {
	// Available: a box with a private network namespace can be made here.
	Available bool
	// UnsupportedPlatform: this machine's OS has no bubblewrap at all.
	UnsupportedPlatform bool
	// Reason names the gap in plain words when it is not available.
	Reason string
	// BackendVersion is bubblewrap's version number ("0.11.0"), "" when it
	// could not be read. 0.10 and newer can lay a temporary overlay over the
	// project, so the replay does not have to copy it.
	BackendVersion string
}

// PlatformProbe walks the platform ladder over the tools. The daemon injects
// the product's one ladder (internal/sandbox.Probe, in cmd/observer); a Boxer
// with none uses a minimal ladder that fails closed.
type PlatformProbe func(tools PlatformTools) PlatformVerdict

// minimalPlatformProbe is the ladder used when none was injected: Linux only,
// bubblewrap found, and both canaries (with and without a private network
// namespace) clear. Any rung it cannot clear says so.
func minimalPlatformProbe(t PlatformTools) PlatformVerdict {
	if t.GOOS != "linux" {
		return PlatformVerdict{UnsupportedPlatform: true, Reason: "bubblewrap needs a Linux daemon (including WSL2)"}
	}
	if t.LookBwrap == nil {
		return PlatformVerdict{Reason: "no bubblewrap lookup was provided"}
	}
	if p, err := t.LookBwrap(); err != nil || p == "" {
		return PlatformVerdict{Reason: "bwrap was not found on PATH; install bubblewrap"}
	}
	for _, c := range []func() (string, error){t.Canary, t.NetCanary} {
		if c == nil {
			return PlatformVerdict{Reason: "the bubblewrap smoke check was not provided"}
		}
		if stderr, err := c(); err != nil {
			why := strings.TrimSpace(stderr)
			if len(why) > 200 {
				why = why[:200]
			}
			if why == "" {
				why = err.Error()
			}
			return PlatformVerdict{Reason: "bubblewrap could not make a box with a private network: " + why}
		}
	}
	version := ""
	if t.Version != nil {
		if raw, err := t.Version(); err == nil {
			if f := strings.Fields(raw); len(f) > 0 {
				version = f[len(f)-1]
			}
		}
	}
	return PlatformVerdict{Available: true, BackendVersion: version}
}

// Config configures a Boxer.
type Config struct {
	// SelfExe is the observer binary the box runs as its relay ("" is
	// os.Executable()).
	SelfExe string
	// Bwrap is the bubblewrap binary ("" is the first bwrap on PATH).
	Bwrap string
	// TempDir is where throwaway folders go ("" is os.TempDir()).
	TempDir string
	// Probe is the platform ladder (nil is the minimal one in this package).
	Probe PlatformProbe
}
