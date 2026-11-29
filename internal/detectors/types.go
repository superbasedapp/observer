package detectors

import "time"

// Kind names one adapter row (one external detector type). The vocabulary is
// closed: Lookup reports false for anything else, and the store refuses it.
type Kind string

// The adapter kinds. Every one is a row of the adapter table (Adapters).
const (
	// KindBedrockGuardrail is Amazon Bedrock ApplyGuardrail: content
	// filters, denied topics, word filters, sensitive information (PII,
	// including health identifiers) and, where the guardrail has it,
	// contextual grounding (part of gap row N5).
	KindBedrockGuardrail Kind = "bedrock_guardrail"
	// KindAzureContentSafety is Azure AI Content Safety text:analyze
	// (hate, sexual, violence, self-harm severities).
	KindAzureContentSafety Kind = "azure_content_safety"
	// KindAzureLanguagePHI is Azure AI Language PII entity recognition in
	// the health domain (domain=phi): the PHI entities rules cannot cover
	// (gap row B9, model tier).
	KindAzureLanguagePHI Kind = "azure_language_phi"
	// KindOpenAIModeration is the OpenAI moderation endpoint.
	KindOpenAIModeration Kind = "openai_moderation"
	// KindLlamaGuard is a Llama Guard model the organization serves behind
	// one of its own gateway upstreams, called as a chat completion.
	KindLlamaGuard Kind = "llama_guard"
	// KindPromptGuard is a Prompt Guard (injection / jailbreak classifier)
	// model behind one of the organization's own upstreams.
	KindPromptGuard Kind = "prompt_guard"
	// KindUpstreamPHI is a PHI-extraction prompt to a model behind one of
	// the organization's own upstreams (gap row B9, model tier).
	KindUpstreamPHI Kind = "upstream_phi"
	// KindWebhook is the generic detector webhook: the organization's own
	// HTTPS endpoint returns findings in this package's webhook shape.
	KindWebhook Kind = "webhook"
	// KindCustomHook is the custom hook of gap row N3: the organization's
	// own HTTPS endpoint, signed, as a detector (findings) or a transformer
	// (replacement text for named segments).
	KindCustomHook Kind = "custom_hook"
	// KindSemantic is the semantic similarity check of gap row N6: the
	// request's embedding against examples the organization wrote, through
	// the organization's own embeddings (contract E-1).
	KindSemantic Kind = "semantic"
)

// Transport is how a detector's requests leave the org server. Each value is
// one egress class (tests/invariant/server_egress_lanes_test.go and
// internal/components/catalog_server.go name each).
type Transport string

// The transports.
const (
	// TransportVendorAWS is an AWS regional service endpoint
	// (bedrock-runtime.<region>.amazonaws.com), SigV4-signed.
	TransportVendorAWS Transport = "vendor_aws"
	// TransportVendorOpenAI is api.openai.com.
	TransportVendorOpenAI Transport = "vendor_openai"
	// TransportCustomerURL is an HTTPS URL an org admin typed (an Azure
	// resource endpoint, a webhook, a custom hook): dialed through the
	// public-only dialer with no redirects, a connect and total timeout and
	// a response-size cap (review F-15, decision D-32).
	TransportCustomerURL Transport = "customer_url"
	// TransportUpstream is one of the organization's own AI gateway
	// upstreams, called as a chat completion: no new provider and no new
	// host (the gateway's existing upstream lane).
	TransportUpstream Transport = "org_upstream"
	// TransportEmbedder is the organization's own embeddings, through the
	// Embedder contract E-1 (W2-CACHE's gwembed, over an org upstream).
	TransportEmbedder Transport = "org_embedder"
)

// SignKind names how detectorsnet authenticates a Request. The builder never
// sees the credential; it only says which kind applies.
type SignKind string

// The sign kinds.
const (
	// SignNone sends the request as built.
	SignNone SignKind = ""
	// SignSigV4 is AWS Signature Version 4 with an access key (and an
	// optional session token), over Request.AWSService and AWSRegion.
	SignSigV4 SignKind = "sigv4"
	// SignAzureKey is the Ocp-Apim-Subscription-Key header.
	SignAzureKey SignKind = "azure_key"
	// SignAzureToken is a managed-identity bearer token for
	// Request.AzureResource.
	SignAzureToken SignKind = "azure_token"
	// SignBearer is Authorization: Bearer <api key>.
	SignBearer SignKind = "bearer"
	// SignHookHMAC is the custom hook's signature (HookSignature) with the
	// hook's own secret, plus an optional bearer key.
	SignHookHMAC SignKind = "hook_hmac"
)

// PricingUnit is the unit an adapter's usage is counted in. A unit has a
// price only when the price book prices it (Meter); this package carries no
// price value.
type PricingUnit string

// The pricing units.
const (
	// UnitAzureTextRecord is Azure's text record: up to 1,000 characters.
	UnitAzureTextRecord PricingUnit = "azure_text_record"
	// UnitBedrockTextUnit is Bedrock Guardrails' text unit: up to 1,000
	// characters (counted per policy by AWS; reported as returned).
	UnitBedrockTextUnit PricingUnit = "bedrock_text_unit"
	// UnitRequest is one vendor request.
	UnitRequest PricingUnit = "request"
	// UnitTokens is model tokens (input plus output) on an org upstream.
	UnitTokens PricingUnit = "tokens"
	// UnitCall is one call to an endpoint the organization runs.
	UnitCall PricingUnit = "call"
)

// Capabilities is what an adapter can do. Callers branch on these, never on
// a Kind.
type Capabilities struct {
	// Block: the detector returns a verdict of its own (intervened,
	// flagged, unsafe), not only scored categories.
	Block bool
	// Categories: findings name a category.
	Categories bool
	// Scores: findings carry a score in [0, 1], so a threshold applies.
	Scores bool
	// Spans: findings carry byte offsets into the segment.
	Spans bool
	// Grounding: the detector can check text against a grounding source
	// (Input.Grounding).
	Grounding bool
	// PHI: the detector finds health-information entities the rule tier
	// cannot (gap row B9, model tier).
	PHI bool
	// Transform: the detector may return replacement text for a segment.
	Transform bool
	// Batch: one request covers every segment; otherwise one request per
	// segment.
	Batch bool
	// Content: the detector receives request content. Every adapter that
	// sends text to a third party sets it; the admin UI names the
	// recipient beside it (review F-15, subprocessor wording).
	Content bool
}

// Config is one configured detector of an organization (one gw_detector
// row's body). It holds no credential: the store keeps a sealed reference
// beside it, and detectorsnet resolves it at call time.
type Config struct {
	// ID is the detector's id within the organization, the value an
	// external criterion's definition names. ValidID's shape.
	ID string `json:"id"`
	// Kind selects the adapter row.
	Kind Kind `json:"kind"`
	// Name is a display name.
	Name string `json:"name,omitempty"`
	// Enabled: a disabled detector is never called; an external criterion
	// naming it is unavailable (its fail mode applies).
	Enabled bool `json:"enabled"`
	// Endpoint is the HTTPS URL for a customer-URL transport: the Azure
	// resource endpoint (https://<resource>.cognitiveservices.azure.com),
	// the webhook or the custom hook.
	Endpoint string `json:"endpoint,omitempty"`
	// Region is the AWS region of a Bedrock guardrail.
	Region string `json:"region,omitempty"`
	// GuardrailID and GuardrailVersion name the Bedrock guardrail.
	GuardrailID      string `json:"guardrail_id,omitempty"`
	GuardrailVersion string `json:"guardrail_version,omitempty"`
	// UpstreamID is the org's own gateway upstream an upstream-transport
	// adapter (or the embedder) calls.
	UpstreamID string `json:"upstream_id,omitempty"`
	// Model is the model an upstream-transport adapter or the embedder
	// asks for.
	Model string `json:"model,omitempty"`
	// Threshold is the score at or above which a scored finding counts
	// (0 is the adapter's default). For a semantic check it is the cosine
	// similarity.
	Threshold float64 `json:"threshold,omitempty"`
	// Categories narrow the findings that count to these categories
	// (lowercase); empty means every category.
	Categories []string `json:"categories,omitempty"`
	// TimeoutMillis is the detector's own deadline; 0 is the adapter's
	// default. An external criterion's timeout_ms wins over it.
	TimeoutMillis int `json:"timeout_ms,omitempty"`
	// FailMode ("", open, closed) is the detector's default fail mode; an
	// external criterion's fail_mode wins over it, and "" on both is the
	// policy's strict.
	FailMode string `json:"fail_mode,omitempty"`
	// HookMode is a custom hook's mode: detect (findings) or transform
	// (replacement text). "" is detect.
	HookMode string `json:"hook_mode,omitempty"`
	// AuthMode selects the credential form where an adapter has two: Azure
	// key or managed_identity. "" is the adapter's default.
	AuthMode string `json:"auth_mode,omitempty"`
}

// The custom hook modes.
const (
	HookModeDetect    = "detect"
	HookModeTransform = "transform"
)

// The Azure auth modes.
const (
	AuthModeKey             = "key"
	AuthModeManagedIdentity = "managed_identity"
)

// The fail modes (the admission family's vocabulary).
const (
	FailModeOpen   = "open"
	FailModeClosed = "closed"
)

// Grounding is the source and query a grounding check compares text against
// (Bedrock contextual grounding).
type Grounding struct {
	Source string
	Query  string
}

// Input is what one detector call examines.
type Input struct {
	// Segments are the texts to examine, in the engine's segment order
	// (the request's text segments, then its tool results).
	Segments []string
	// Grounding, when set and the adapter has Capabilities.Grounding, is
	// the grounding source and query.
	Grounding *Grounding
}

// Request is one request an adapter builds: everything detectorsnet needs to
// send it except the credential.
type Request struct {
	// Method is the HTTP method (POST for every row today).
	Method string
	// URL is the absolute URL for the vendor and customer-URL transports;
	// empty for the upstream and embedder transports.
	URL string
	// Header holds the request headers other than authentication.
	Header map[string]string
	// Body is the exact body.
	Body []byte
	// Sign is how detectorsnet authenticates the request.
	Sign SignKind
	// AWSService and AWSRegion scope a SigV4 signature.
	AWSService string
	AWSRegion  string
	// AzureResource is the managed-identity token resource.
	AzureResource string
	// Segments are the Input.Segments indexes this request covers, in the
	// order the request carries them.
	Segments []int
}

// Span is a byte range [Start, End) in one segment.
type Span struct {
	Start, End int
}

// Finding is one detector finding.
type Finding struct {
	// Segment indexes Input.Segments.
	Segment int
	// Category is the detector's category, lowercased (for example
	// "hate", "violence", "prompt_attack", "phi:medicalrecordnumber",
	// "grounding"). Never the matched text.
	Category string
	// Score is in [0, 1]; negative when the detector gave none.
	Score float64
	// Span is the match's offsets, when the detector gave them.
	Span *Span
	// Blocked is the detector's own block decision for this finding.
	Blocked bool
}

// Verdict is one detector call's parsed answer.
type Verdict struct {
	// Findings are the detector's findings, whatever their score.
	Findings []Finding
	// Blocked is the detector's own overall decision (intervened, flagged,
	// unsafe) when it gives one.
	Blocked bool
	// Units is the usage in the adapter's PricingUnit, as the vendor
	// reported it (0 when it reports none; the caller then counts one
	// request or call).
	Units int64
	// Replacements maps a segment index to its replacement text (a custom
	// hook in transform mode).
	Replacements map[int]string
}

// Adapter is one row of the adapter table.
type Adapter struct {
	Kind      Kind
	Transport Transport
	// Sign is the default sign kind (Config.AuthMode may change it through
	// the row's Build).
	Sign SignKind
	// Unit is the pricing unit the row's usage is counted in.
	Unit PricingUnit
	// DefaultTimeout is the deadline when neither the criterion nor the
	// detector sets one.
	DefaultTimeout time.Duration
	// DefaultThreshold is the score threshold when Config.Threshold is 0.
	DefaultThreshold float64
	// MaxSegmentBytes is the largest segment the vendor takes in one
	// request; a longer segment is not sent and the call is a failure
	// (its fail mode applies), never silently truncated. 0 is no limit
	// beyond MaxInputBytes.
	MaxSegmentBytes int
	// Caps are the row's capabilities.
	Caps Capabilities
	// Recipient names who receives the content, for the admin UI's
	// third-party wording ("Amazon Web Services", "your own endpoint").
	Recipient string
	// Fields names the Config fields the row reads (the json names, for
	// example "region", "guardrail_id"), so the admin UI shows only those.
	Fields []string
	// AuthModes are the Config.AuthMode values the row accepts, the
	// default first; nil when the row has one credential form.
	AuthModes []string
	// Credential names the credential fields the row needs ("api_key",
	// "access_key_id", "secret_access_key", "session_token",
	// "hook_secret"); nil when it needs none (an org upstream, the
	// embedder, managed identity).
	Credential []string
	// Validate checks the row's own Config fields (beyond ValidateConfig's
	// shared rules); nil means none.
	Validate func(Config) error
	// Build builds the row's requests for one call; nil for the embedder
	// transport, which detectorsnet runs through the Embedder.
	Build func(Config, Input) ([]Request, error)
	// Parse reads one response (status and bounded body) into a Verdict;
	// nil for the embedder transport.
	Parse func(Config, Request, int, []byte) (Verdict, error)
}

// MaxInputBytes bounds the total text of one call; more is a failure (the
// fail mode applies), never truncated.
const MaxInputBytes = 1 << 20

// MaxResponseBytes bounds a detector response body detectorsnet reads.
const MaxResponseBytes = 1 << 20
