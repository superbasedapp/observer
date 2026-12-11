package sandboxremote

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// provider.go is the one seam between the remote drivers and a vendor's
// wire client (CLAUDE.md rule 2): the cmd layer speaks Client, each of the
// e2b, modal and vercel packages implements it, and no vendor type leaks
// past it.

// The wire-client errors the drivers branch on.
var (
	// ErrNotFound: the vendor no longer has the box (delete confirmed, or a
	// lost create proved absent).
	ErrNotFound = errors.New("remote box not found")
	// ErrNotSupported: the vendor documents no such operation (reattach on
	// Modal and Vercel).
	ErrNotSupported = errors.New("not supported by this provider")
	// ErrRateLimited: the vendor answered 429 after the client's own bounded
	// retries.
	ErrRateLimited = errors.New("provider rate limit")
	// ErrFull: the provider has no room for the box right now and said
	// when to try again (SandHold: 503 with Retry-After); no box was made.
	// Not a refusal: the same launch may succeed shortly.
	ErrFull = errors.New("full right now, try again shortly")
	// ErrCreateUnknown: the create call's outcome is unknown (the response
	// was lost); the box may exist under its label.
	ErrCreateUnknown = errors.New("create outcome unknown")
	// ErrTemplateUnavailable: the vendor refused the create because the
	// template, image or runtime it was given is not one it can start (no
	// box was made).
	ErrTemplateUnavailable = errors.New("template not available")
	// ErrRefused: the provider (or the organization in front of it)
	// refused the call with one of its closed reasons: the run's own end,
	// a revoke, a drain. A stream that ends with it was ended on purpose,
	// never a transport cut (FX3-A3).
	ErrRefused = errors.New("refused by the provider")
	// ErrTooLarge: ReadFile found the file over the max it was given and
	// returned none of it. A row that holds app boxes wraps it, so the app
	// is told the file is too large rather than that the node failed.
	ErrTooLarge = errors.New("file over the read limit")
)

// LabelKey is the metadata key every box carries, valued with the run id.
const LabelKey = "observer-run"

// BoxSpec is what a create asks for.
type BoxSpec struct {
	RunID string
	// Labels are set as vendor metadata or tags (LabelKey always).
	Labels map[string]string
	// Template is the vendor template, image or runtime the user named
	// ("" for the vendor default).
	Template string
	// TimeoutSeconds is the vendor's own box timeout (never zero).
	TimeoutSeconds int
	Tier           vocab.Tier
	// DenyCIDRs are the ranges the create asks the vendor to refuse on the
	// internet tier (PrivateRangeDeny's CIDRs; empty sends no deny). A wire
	// client renders them in its vendor's documented field, or refuses a
	// create it cannot render them for (never a silent open box).
	DenyCIDRs []string
	Region    string
	// Isolation is the class the launch asks a SeveralIsolations vendor for
	// ("" lets the vendor choose); the wire client refuses, and deletes, a
	// box the vendor reports with less.
	Isolation vocab.IsoClass
	// Env is the box's base environment (never a provider credential of the
	// sandbox vendor; a model credential only under an in-box custody).
	Env map[string]string
	// AllowHosts, when AllowHostsSet, are the only hosts the box's own
	// network may reach: the wire client asks the vendor for a network
	// limited to exactly that list, reads back what the box got and refuses
	// (deleting) a box that got more. An empty list is refused (a vendor may
	// read it as no list at all). Only a row whose driver registers a box
	// network policy sets them, on the internet tier, from the host list in
	// force; the gateway model route adds the gateway host to the list on
	// any tier with egress (one list for the create, its read-back and every
	// recheck). StrictNetwork asks the vendor to refuse a create it cannot
	// give the asked network rather than give another one; the gateway route
	// always sets it.
	AllowHosts    []string
	AllowHostsSet bool
	StrictNetwork bool
	// RouteOnlyHosts says AllowHosts holds only the hosts the gateway model
	// route added: no host list was in force for the launch. A box from a
	// profile then gets the profile's network with those hosts added; the
	// zero value reads AllowHosts as a list in force, which only narrows.
	RouteOnlyHosts bool
	// FromProfile says Template names a profile the launch or the app
	// chose: a vendor whose templates are setups (SandHold) reads it before
	// the create and gives the box the profile's derived network, narrowed
	// by the list in force. False keeps a configured template on its own
	// path: the vendor starts it as it stands.
	FromProfile bool
	// Credentials are credentials the vendor holds bound to hosts, on a
	// Vendor.BoundCredentials row only (the gateway model route): the box
	// sees a placeholder in the credential's environment variable, never
	// the value; the vendor may swap the placeholder for the value anywhere
	// in a request to a bound host, the body included, so the receiving
	// host must redact it (SANDHOLD-GW-4). Every bound host is in
	// AllowHosts (AllowHostsSet). A wire client that cannot render them
	// refuses the create.
	Credentials []BoundCredential
}

// BoundCredential is one credential a sandbox vendor holds bound to hosts.
// Its value goes only into the create call's body: String and GoString
// never print it, and it is never written to a record, a log or a file.
type BoundCredential struct {
	// Name is the environment variable the box sees the placeholder in.
	Name string
	// Value is the credential (the per-run gateway key).
	Value string
	// Hosts are the hosts the value is put in for.
	Hosts []string
}

// String names the credential and its hosts, never its value.
func (c BoundCredential) String() string {
	return c.Name + " bound to " + strings.Join(c.Hosts, ",") + " ([redacted])"
}

// GoString is String (a %#v never prints the value either).
func (c BoundCredential) GoString() string { return c.String() }

// BoundPlaceholderExtra prefixes a BoxInfo.Extra key naming a bound
// credential's placeholder in the box ("bound_placeholder.<NAME>"). A
// placeholder is not a secret; the hosted core takes these keys out before
// it records the box.
const BoundPlaceholderExtra = "bound_placeholder."

// BoundSecrets are the values of creds, for Redact.
func BoundSecrets(creds []BoundCredential) []string {
	out := make([]string, 0, len(creds))
	for _, c := range creds {
		if c.Value != "" {
			out = append(out, c.Value)
		}
	}
	return out
}

// BoxInfo is what a vendor says about one box.
type BoxInfo struct {
	ID     string
	Region string
	// Running is false once the vendor reports the box stopped.
	Running bool
	Labels  map[string]string
	// Extra carries vendor identifiers other than the id, and vendor state
	// words such as status and a redacted failure (never a secret).
	Extra    map[string]string
	Deadline time.Time
	// Described is how the vendor says the box runs, in its own words with
	// control characters removed ("" when it says nothing); the run says it
	// on the terminal and never claims more.
	Described string
	// ProfileNote is, for a box from a profile (BoxSpec.FromProfile), what
	// the list in force or the gateway model route left out of the profile's
	// network, in plain words ("" when nothing was): the run says it on the
	// terminal and an app box's answer carries it.
	ProfileNote string
	// AskedHosts is the host list the create asked the vendor for and
	// checked the box against (AskedHostsSet false when it asked for none).
	// It differs from BoxSpec.AllowHosts when the vendor fitted the box to
	// a profile (SandHold: the profile's hosts beside the gateway model
	// route's), so every later recheck of the box's network uses this list,
	// never the spec's.
	AskedHosts    []string
	AskedHostsSet bool
	// EnvdToken is a per-box access secret the vendor returned (E2B); the
	// cmd layer writes it owner-only and deletes it at teardown.
	EnvdToken string
}

// ExecSpec is one process in the box.
type ExecSpec struct {
	Argv []string
	Env  map[string]string
	Cwd  string
	// PTY asks the vendor for a terminal (only when the vendor documents a
	// resize; otherwise the guest helper owns the PTY).
	PTY        bool
	Rows, Cols uint16
	// Stdin: the process reads a streaming stdin.
	Stdin bool
	// AsRoot runs the process as the box's root user (E2B's root user,
	// Vercel's sudo; Modal runs as root): used only for the setup step that
	// creates the workspace path and hands it to the box user.
	AsRoot bool
	// Stderr, when set, receives a non-PTY process's stderr (nil discards
	// it, as before). The relay process's stderr reaches the run's kept
	// relay log through it (lane SBX-UPD, finding H1).
	Stderr io.Writer
	// StdinData is a one-shot stdin, sent whole with the request (lane G4:
	// an UploadViaExec vendor's file parts). Only with Stdin false; a vendor
	// bounds its size (the org-hosted row: openshellorg.MaxOneShotStdin).
	StdinData []byte
	// PacedStdin (lane G4): the process is the in-box paced-stdin wrapper,
	// which reports its consumption as credit lines on stderr, so a
	// streaming stdin can be flow-controlled. A BoundedStdin vendor refuses
	// a streaming, non-PTY stdin without it.
	PacedStdin bool
}

// tokenPurposeKey keys a call's token purpose in a context.
type tokenPurposeKey struct{}

// WithTokenPurpose returns ctx carrying the purpose a MintedCredential
// vendor's call needs its token minted for (lane G4: create, attach,
// return, teardown, resume). The source reads it (TokenPurpose).
func WithTokenPurpose(ctx context.Context, purpose string) context.Context {
	return context.WithValue(ctx, tokenPurposeKey{}, purpose)
}

// TokenPurpose returns the purpose ctx carries ("" when none).
func TokenPurpose(ctx context.Context) string {
	p, _ := ctx.Value(tokenPurposeKey{}).(string)
	return p
}

// Process is one running process in a box. Read returns its output (stdout
// and, for a PTY, the terminal; stderr of a non-PTY process is discarded
// by the client unless it says otherwise), Write feeds its stdin or
// terminal. A vendor stream has no deadlines: the relay wraps it in a
// deadline adapter.
type Process interface {
	io.Reader
	io.Writer
	// PID is the vendor's process handle (for a reattach).
	PID() string
	// Resize changes the terminal size (ErrNotSupported without a
	// documented resize).
	Resize(ctx context.Context, rows, cols uint16) error
	// Wait returns the exit code once the process ends.
	Wait(ctx context.Context) (int, error)
	// Kill ends the process.
	Kill(ctx context.Context) error
	// Close releases the stream (the process keeps running where the vendor
	// keeps it).
	Close() error
}

// UploadFile is one file to write into a box.
type UploadFile struct {
	// Path is absolute in the box.
	Path string
	Mode uint32
	Size int64
	// Open returns the content (called once, closed by the client).
	Open func() (io.ReadCloser, error)
}

// Extender is a wire client that can give a running box a new lifetime
// (SandHold: POST /v1/sandboxes/{id}/timeout). The hosted core keeps an
// active run's box alive through it, up to the row's maximum lifetime; a
// client without it keeps the lifetime its create asked for. It is an
// optional capability, read by a type assertion, never by vendor id.
type Extender interface {
	// Extend asks the vendor to end the box seconds from now and returns the
	// new deadline the vendor reports. A refusal comes back as the vendor's
	// own words (never hidden). A definite answer wraps ErrNotFound (the box
	// is gone) or ErrRefused (the vendor said no); any other error (a lost
	// answer, a server error, a rate limit) may pass, and the keep-alive
	// retries it until the box's deadline.
	Extend(ctx context.Context, id string, seconds int) (time.Time, error)
}

// ErrNetworkWider marks an extension the client turned down because the
// box, read back again, could reach more hosts than its host list asked
// for: the client ended the box (it wraps ErrRefused too).
var ErrNetworkWider = errors.New("the box could reach more hosts than asked")

// NetworkRechecker is an Extender that rereads, before each extension, what
// a box with a host list can reach, and ends the box (ErrNetworkWider) when
// it is wider than hosts. A reread that fails does not end the box by
// itself: the extension goes ahead and the next one reads again. The hosted
// core tells it the list once per run (a run adopted by a later process
// included). An optional capability, read by a type assertion, never by
// vendor id.
type NetworkRechecker interface {
	RecheckNetwork(id string, hosts []string)
}

// Posture is what a vendor says a running box really has, read from the box
// after it was created (not from the request, and not from the create answer).
type Posture struct {
	// Network is the network the vendor reports: "none", "limited" (an allow list)
	// or "open"; "" when it says nothing.
	Network string
	// Hosts are the hosts a limited network reaches, and HostsKnown says the vendor
	// reported them.
	Hosts      []string
	HostsKnown bool
	// Isolation is the isolation class the vendor reports ("" when it says
	// nothing).
	Isolation vocab.IsoClass
	// Described is how the vendor says the box runs, control characters removed.
	Described string
}

// PostureReader is a wire client that can read a running box's real network and
// isolation back (SandHold: GET /v1/sandboxes/{id}). The box assessment reads it
// after the create and before any file is uploaded, and deletes a box that got
// more than asked. It is an optional capability, read by a type assertion, never
// by vendor id; a client without it cannot be used for the box assessment.
type PostureReader interface {
	Posture(ctx context.Context, id string) (Posture, error)
}

// Client is one vendor's wire client over one credential.
type Client interface {
	Create(ctx context.Context, spec BoxSpec) (BoxInfo, error)
	Get(ctx context.Context, id string) (BoxInfo, error)
	ListByLabel(ctx context.Context, key, value string) ([]BoxInfo, error)
	Delete(ctx context.Context, id string) error
	WriteFiles(ctx context.Context, id string, files []UploadFile) error
	ReadFile(ctx context.Context, id, path string, max int64) ([]byte, error)
	Exec(ctx context.Context, id string, spec ExecSpec) (Process, error)
	// Reattach reconnects to a running process by its PID (ErrNotSupported
	// where the vendor documents none).
	Reattach(ctx context.Context, id, pid string) (Process, error)
}
