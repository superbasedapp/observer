package orgcontract

import "strings"

// sdkapp.go is the shared vocabulary of the AI Apps governance seam
// (docs/plans/ai-apps-seam-build-contract-2026-12-02.md, commit A0): the
// SDK policy pull, policy-state report and lease wire types, the admission
// route vocabulary shared by the SDKs, the node and the org, and the error
// codes the SDK API adds. Types and constants only; the behaviour lives in
// internal/orgserver/sdkapi and the SDKs.

// SDK app governance paths (on the gateway's /v1/sdk mux).
const (
	SDKPolicyPath      = "/v1/sdk/policy"       // GET
	SDKPolicyStatePath = "/v1/sdk/policy/state" // POST
	SDKLeasePath       = "/v1/sdk/lease"        // POST
)

// Admission routes (one vocabulary for SDKs, node and org).
const (
	AdmissionRouteInSDK = "in-sdk"
	AdmissionRouteOrg   = "org"
	AdmissionRouteEdge  = "edge"
	AdmissionRouteBoth  = "both" // legacy, unchanged meaning
	AdmissionRouteNone  = "none" // unconfigured: no check is made
)

// AdmissionRoutes is every admission route, in vocabulary order.
func AdmissionRoutes() []string {
	return []string{AdmissionRouteInSDK, AdmissionRouteOrg, AdmissionRouteEdge, AdmissionRouteBoth, AdmissionRouteNone}
}

// Where the route came from.
const (
	RouteSourceArgument = "argument"
	RouteSourceEnv      = "env"
	RouteSourceSDKFile  = "sdk_file"
	RouteSourceLegacy   = "legacy_destination" // derived from destination
	RouteSourceDefault  = "default"            // nothing configured -> none
)

// RouteSources is every route source, in vocabulary order.
func RouteSources() []string {
	return []string{RouteSourceArgument, RouteSourceEnv, RouteSourceSDKFile, RouteSourceLegacy, RouteSourceDefault}
}

// Span / verdict attribute keys (sdk_owned in sdk-attribute-keys.json).
const (
	AttrAdmissionRoute         = "sbo.admission.route"
	AttrAdmissionRouteSource   = "sbo.admission.route_source"
	AttrAdmissionPolicyVersion = "sbo.admission.policy_version"
)

// sdkAppSubjectPrefix prefixes every SDK delivery subject.
const sdkAppSubjectPrefix = "sdk-app:"

// CanonicalSDKService is the canonical spelling of an app's service: trimmed
// and lowercased, the gateway's rule (aigateway.NormalizeService and the
// ingest mapper's canonicalizeResource).
func CanonicalSDKService(service string) string {
	return strings.ToLower(strings.TrimSpace(service))
}

// SDKAppSubject is the PolicyBinding.Subject of an SDK delivery:
// "sdk-app:" + canonical service + "|" + environment_id ("" = workspace
// default). The environment id is trimmed but keeps its case (it is an
// opaque id).
func SDKAppSubject(service, environmentID string) string {
	return sdkAppSubjectPrefix + CanonicalSDKService(service) + "|" + strings.TrimSpace(environmentID)
}

// SDKPolicyResponse is the 200 body of GET SDKPolicyPath.
type SDKPolicyResponse struct {
	APIVersion    string `json:"api_version"`    // "1"
	Family        string `json:"family"`         // "admission.input"
	Service       string `json:"service"`        // from the key binding
	EnvironmentID string `json:"environment_id"` // from the key binding
	// Resource is the bound (v2) delivery; nil when nothing is published.
	Resource *SignedPolicyResource `json:"resource"`
	// SDKRequired is RequiredSDKCapabilities(body): the tokens an SDK must
	// advertise to run the body in-process (not signed; derived, see 2.5).
	SDKRequired []string `json:"sdk_required_capabilities"`
	// Judged is true when the body has a judged criterion.
	Judged bool `json:"judged"`
}

// SDKPolicyStateReport is the body of POST SDKPolicyStatePath.
type SDKPolicyStateReport struct {
	Family         string   `json:"family"`
	InstanceID     string   `json:"instance_id"`              // ^[0-9a-f]{16}$, per process
	Route          string   `json:"route"`                    // AdmissionRoute*
	RouteSource    string   `json:"route_source"`             // RouteSource*
	AppliedVersion int64    `json:"applied_version"`          // 0 = none applied
	AppliedDigest  string   `json:"applied_digest,omitempty"` // PolicyResourceMessageDigest
	Status         string   `json:"status"`                   // SDKPolicyStatus*
	RejectCode     string   `json:"reject_code,omitempty"`
	Missing        []string `json:"missing_capabilities,omitempty"`
	Capabilities   []string `json:"capabilities"`
	SDKLang        string   `json:"sdk_lang"` // python|typescript|go|java
	SDKVersion     string   `json:"sdk_version"`
}

// SDK policy-state statuses (SDKPolicyStateReport.Status).
const (
	SDKPolicyStatusAccepted           = "accepted"
	SDKPolicyStatusCapabilityMismatch = "capability_mismatch"
	SDKPolicyStatusKeyChanged         = "key_changed"
	SDKPolicyStatusVerifyFailed       = "verify_failed"
	SDKPolicyStatusNoPin              = "no_pin"
	SDKPolicyStatusNone               = "none" // route is not in-sdk
)

// SDKPolicyStatuses is every policy-state status, in vocabulary order.
func SDKPolicyStatuses() []string {
	return []string{
		SDKPolicyStatusAccepted, SDKPolicyStatusCapabilityMismatch, SDKPolicyStatusKeyChanged,
		SDKPolicyStatusVerifyFailed, SDKPolicyStatusNoPin, SDKPolicyStatusNone,
	}
}

// SDK lease operations (SDKLeaseRequest.Op).
const (
	SDKLeaseOpAcquire = "acquire"
	SDKLeaseOpRenew   = "renew"
	SDKLeaseOpRelease = "release"
)

// SDKLeaseRequest is the body of POST SDKLeasePath (section 2.3).
type SDKLeaseRequest struct {
	Op         string          `json:"op"` // acquire|renew|release
	InstanceID string          `json:"instance_id"`
	Leases     []SDKLeaseSpent `json:"leases,omitempty"` // renew, release
}

// SDKLeaseSpent reports one lease's spend on renew or release.
type SDKLeaseSpent struct {
	LeaseID     string `json:"lease_id"`
	SpentTokens int64  `json:"spent_tokens"` // cumulative on this lease
}

// SDKLeaseCap names the app cap a lease draws on.
type SDKLeaseCap struct {
	Level   string `json:"level"`    // "service" in v1
	ScopeID string `json:"scope_id"` // canonical service
	Window  string `json:"window"`   // aigateway.BudgetWindow
}

// SDKLease is one granted lease.
type SDKLease struct {
	LeaseID     string      `json:"lease_id"`
	Cap         SDKLeaseCap `json:"cap"`
	SliceTokens int64       `json:"slice_tokens"`
	SpentTokens int64       `json:"spent_tokens"`
	ExpiresAt   string      `json:"expires_at"`  // RFC 3339
	Enforcement string      `json:"enforcement"` // hard|soft|report
}

// SDKLeaseStrictCap is a cap the SDK must leave to the org check.
type SDKLeaseStrictCap struct {
	Cap         SDKLeaseCap `json:"cap"`
	Enforcement string      `json:"enforcement"`
	Why         string      `json:"why"` // SDKLeaseWhy*
}

// Why a cap is strict (SDKLeaseStrictCap.Why).
const (
	SDKLeaseWhyStrictMode   = "strict_mode"
	SDKLeaseWhyUSDOnly      = "usd_only"
	SDKLeaseWhyEndUserLevel = "end_user_level"
	SDKLeaseWhyHoldersOff   = "holders_off"
)

// SDKLeaseRefusal is a cap the org refused a lease on.
type SDKLeaseRefusal struct {
	Cap  SDKLeaseCap `json:"cap"`
	Code string      `json:"code"` // SDKLeaseRefused*
}

// Lease refusal codes (SDKLeaseRefusal.Code).
const (
	SDKLeaseRefusedHoldersFull  = "holders_full"
	SDKLeaseRefusedCapExhausted = "cap_exhausted"
)

// SDKLeaseResponse is the 200 body of POST SDKLeasePath.
type SDKLeaseResponse struct {
	APIVersion  string              `json:"api_version"`
	TTLMillis   int64               `json:"ttl_ms"`
	RenewMillis int64               `json:"renew_every_ms"`
	SkewMillis  int64               `json:"skew_ms"`
	Leases      []SDKLease          `json:"leases"`
	StrictCaps  []SDKLeaseStrictCap `json:"strict_caps"`
	Refused     []SDKLeaseRefusal   `json:"refused"`
}

// SDKKeyBinding is the body of PUT /api/org/ingest-credentials/{cred_id}/binding.
type SDKKeyBinding struct {
	Service       string `json:"service"`
	EnvironmentID string `json:"environment_id"`
}

// SDKWhoamiApp is the "app" block of GET /v1/sdk/whoami (v1.49.0 round 2,
// lane app; tracker CV3-2): the one app the calling SDK ingest key acts for
// and what that app can do, so a setup check can say "traces: yes,
// gateway: no". An SDK ingest key sends traces and admit checks and cannot
// call models; an AI Gateway virtual key calls models and cannot send
// traces. Both are bound to the app's service.
type SDKWhoamiApp struct {
	// Service is the key's bound service ("" when the key is bound to no
	// single app).
	Service string `json:"service"`
	// App is the app the service belongs to: Service, unless Service is an
	// alias of a registered app (then the app's own service).
	App string `json:"app"`
	// Registered is true when App is a registered app (Settings > Apps &
	// SDKs), false when it is only a name keys are bound to.
	Registered bool `json:"registered"`
	// CanSendTraces is whether this key may send traces (its signals allow
	// traces). An SDK ingest key never calls models.
	CanSendTraces bool `json:"can_send_traces"`
	// CanSendLogs and CanSendMetrics are the same for log records and
	// metrics (additive, plan sdk-on-demand-logs-and-apm S8): an
	// admin-minted key often carries traces only, so an SDK warns before
	// its logs are refused 403 (finding G7). Like CanSendTraces they read
	// the key's signals; whether the organization's gateway accepts the
	// signal at all is whoami's org_signals.
	CanSendLogs    bool `json:"can_send_logs"`
	CanSendMetrics bool `json:"can_send_metrics"`
	// GatewayKeys is the live AI Gateway virtual keys bound to the app or to
	// one of its aliases: zero means the app cannot call models through the
	// org's AI gateway yet (mint one on the app's page).
	GatewayKeys int `json:"gateway_keys"`
	// IngestKeys is the live SDK ingest keys bound to the app or an alias.
	IngestKeys int `json:"ingest_keys"`
}

// SDK binding enforcement setting.
const (
	SDKBindingWarn    = "warn"    // default: unbound keys still admit, flagged
	SDKBindingRequire = "require" // unbound keys refused on admit/policy/lease
)

// Error codes added to the SDK API vocabulary (sdkapi/errors.go ErrorBody.Error).
const (
	SDKErrKeyNotBound       = "key_not_bound"
	SDKErrServiceMismatch   = "service_mismatch"
	SDKErrPolicyUnavailable = "policy_unavailable"
	SDKErrUnknownLease      = "unknown_lease"
	SDKErrLeaseUnavailable  = "lease_unavailable"
)
