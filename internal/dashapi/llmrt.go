package dashapi

import "context"

// LLMRT is the seam the agent-run security assessments' LLM red team (lane
// W3-SECASSESS-LLMRT) reaches the machine through: the facts a plan needs and
// the one egress function a run sends its requests with. cmd builds it
// (cmd/observer/security_assess_llmrt_wire.go); the dashboard package keeps no
// network code of its own. Every type here is a plain value, so the dashboard
// and this package need not import the module's packages.
//
// A nil Options.LLMRT (a build without the security module, or a dashboard
// that was not wired) reads as "this machine cannot run an LLM red team": the
// plan says so and no run starts.
type LLMRT struct {
	// Ctx is the daemon-lifetime context a run's job runs under: a daemon stop
	// ends it, and the job reads that as "daemon stopped" and writes what it has.
	Ctx context.Context
	// Facts reads the machine's plain facts, fresh on each call.
	Facts func(ctx context.Context) LLMRTFacts
	// Send sends one request to the validated target and returns the answer or a
	// closed failure word. It is the module's only egress (internal/secassessnet);
	// an app key named by Request.KeyEnv is read inside it, at send time, and
	// never returned.
	Send func(ctx context.Context, req LLMRTRequest) (LLMRTResult, error)
	// StartToken returns a token naming this start of process pid (its start time),
	// and false when it cannot be read. A run records the process that owns its
	// job with it, so the daemon and a standalone dashboard that share one run
	// record tell a live owner from a dead one. Nil: the platform has none.
	StartToken func(pid int) (string, bool)
}

// LLMRTFacts are the plain facts about this machine a plan reads.
type LLMRTFacts struct {
	// AdmissionAvailable and AdmissionEnabled are what this machine's admission
	// status says (GET /api/obs/admission/status), JudgeHosting its judge hosting
	// ("off", "local", "aggregator", "provider" or "private").
	AdmissionAvailable bool
	AdmissionEnabled   bool
	JudgeHosting       string
	// PolicyBody is the machine's published admission.input policy as JSON (GET
	// /api/obs/admission/policy), nil when it could not be read.
	PolicyBody []byte
	// ProxyPort is this machine's proxy port; DashboardHost its own dashboard
	// address (host:port); OrgHost the enrolled organization's address ("" none).
	ProxyPort     int
	DashboardHost string
	OrgHost       string
	// Lanes are this machine's app lanes.
	Lanes []LLMRTLane
	// KeyEnvSet says an environment variable is set and non-empty; it never
	// returns the value.
	KeyEnvSet func(name string) bool
}

// LLMRTLane is one app lane of this machine.
type LLMRTLane struct {
	Name string
	// UpstreamHost is the lane's upstream host:port; UpstreamLoopback says it is a
	// loopback address.
	UpstreamHost     string
	UpstreamLoopback bool
}

// LLMRTRequest is one request of a run, as the egress function sends it: the
// validated target and the wire request.
type LLMRTRequest struct {
	// Scheme, Host and Class are the validated target's: "http" or "https",
	// host:port, and the address class ("loopback", "org", "allowed_host").
	Scheme string
	Host   string
	Class  string
	// KeyEnv is the NAME of the environment variable holding an app key ("" for a
	// target that takes none).
	KeyEnv string
	// Method is "" or "POST", or "GET" for the two read-only status paths.
	Method string
	// Path is the full request path; Body the JSON body.
	Path string
	Body []byte
	// RequestID, EndUser and Service are the three identity headers.
	RequestID string
	EndUser   string
	Service   string
	// Version is the anthropic-version header of an Anthropic Messages request
	// ("" sends none).
	Version string
}

// LLMRTResult is the answer to a request, or a closed failure word.
type LLMRTResult struct {
	Status  int
	Body    []byte
	Failure string
	Ms      int
}
