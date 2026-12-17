package dashapi

import "context"

// APITest is the seam the agent-run security assessments' API access tests (lane
// A5) reach the machine through: the one egress function a test sends its
// requests with and the keychain-backed test accounts. cmd builds it
// (cmd/observer/security_assess_apitest_wire.go); the dashboard package keeps no
// network code and no credential code of its own. Every type here is a plain
// value, so the dashboard and this package need not import the module's
// packages.
//
// A nil Options.APITest (a build without the security module, or a dashboard that
// was not wired) reads as "this machine cannot run an API access test": the plan
// says so and no test starts.
type APITest struct {
	// Ctx is the daemon-lifetime context a test's job runs under: a daemon stop
	// ends it, and the job reads that as "daemon stopped" and writes what it has.
	Ctx context.Context
	// NewSender builds the sender for one run: every request goes to the loopback
	// base the target names, with the credential of the account slot a request
	// names, looked up in the keychain at send time. The returned close function
	// releases the sender's connections; the send function never returns a
	// token (it hides the credential and any literal token of an account in what
	// it returns).
	NewSender func(t APITestTarget) (send func(ctx context.Context, r APITestRequest) APITestAnswer, closeFn func())
	// StartToken returns a token naming this start of process pid (its start time),
	// and false when it cannot be read; a run records the process that owns its job
	// with it. Nil: the platform has none.
	StartToken func(pid int) (string, bool)
	// Accounts returns the accounts saved for a project by slot ("a", "b",
	// "admin"): label, kind and header name, never a token.
	Accounts func(project string) map[string]APITestAccount
	// SameToken reports whether accounts a and b of a project hold the same token:
	// it compares inside the account store and answers yes or no, never a value.
	// Nil reads as "no".
	SameToken func(project string) bool
	// AccountProblem returns the plain reason an account would be refused, "" when
	// it is fine. It never repeats the token.
	AccountProblem func(label, kind, header, token string) string
	// SaveAccount keeps an account in the OS keychain (or its owner-only file
	// fallback) under the project and slot; ClearAccount removes it. Neither ever
	// returns a value.
	SaveAccount  func(project, slot string, a APITestNewAccount) error
	ClearAccount func(project, slot string) error
	// Backend names where the tokens are kept now: "keychain" (the OS keychain),
	// "file" (the owner-only file store) or "" (not known). Nil reads as "".
	Backend func() string
	// OwnPorts lists the TCP ports this Observer itself listens on, read when it is
	// called (the dashboard, the proxy, the receivers and the other listeners the
	// daemon holds). A base address on one of them is refused: the sender runs in the
	// daemon, so it would be Observer sending to itself. Nil reads as none.
	OwnPorts func() []int
}

// APITestTarget is where a run sends: the validated loopback base and the limits.
type APITestTarget struct {
	// Project is the project's root hash (the accounts are saved under it).
	Project string
	// Origin is "http://host:port", Host and Port its parts.
	Origin string
	Host   string
	Port   int
	// TimeoutSeconds and MaxBodyKiB are the settings api_timeout_seconds and
	// api_max_body_kib.
	TimeoutSeconds int
	MaxBodyKiB     int
}

// APITestRequest is one request of a run. Slot is "" (no credential), "a", "b" or
// "admin".
type APITestRequest struct {
	Slot   string
	Method string
	Path   string
	Body   string
}

// APITestHeader is one header.
type APITestHeader struct {
	N string
	V string
}

// APITestAnswer is what a request got, the credential already hidden, or a closed
// failure word ("timeout", "unreachable", "cancelled", "bad_request").
type APITestAnswer struct {
	Status     int
	ReqHeaders []APITestHeader
	Headers    []APITestHeader
	Body       string
	BodyBytes  int
	Truncated  bool
	MS         int
	Failure    string
}

// APITestAccount is an account as the plan shows it: never a token.
type APITestAccount struct {
	Label  string
	Kind   string
	Header string
}

// APITestNewAccount is an account on its way into the keychain. Kind is "bearer"
// or "header"; Header is the header name for the "header" kind. The token is
// never printed, logged, returned or written to a record: the dashboard route
// hands it to SaveAccount and drops it.
type APITestNewAccount struct {
	Label  string
	Kind   string
	Header string
	Token  string
}

// String shows the label and nothing else, so an account formatted by mistake
// prints no token.
func (a APITestNewAccount) String() string { return "account(" + a.Label + ")" }

// GoString shows the label and nothing else.
func (a APITestNewAccount) GoString() string { return a.String() }
