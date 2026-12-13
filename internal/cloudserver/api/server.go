package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/cloudmetrics"
	clouddb "github.com/marmutapp/superbased-observer/internal/cloudserver/db"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/identity"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/jobs"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/oidcissuer"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/oidcissuer/oidchttp"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// maxBodyBytes bounds request bodies (the largest is an evidence envelope).
const maxBodyBytes = 2 << 20 // 2 MiB

// Options configures a Server.
type Options struct {
	Store    *store.Store
	Queue    jobs.Queue
	Verifier identity.Verifier // broker token verifier (dev-auth or WorkOS)
	PoP      PoPVerifier       // nil ⇒ CloudPoPVerifier
	Now      func() time.Time  // nil ⇒ time.Now
	Logger   *slog.Logger
	// ClockSkew feeds BOTH halves of the cloudpop iat window: how far in the
	// past (MaxAge) and how far in the future (MaxSkew) a proof's iat may be.
	ClockSkew time.Duration
	NonceTTL  time.Duration
	TokenTTL  time.Duration
	// DeviceRenewIdle is the browser-connected sign-in renewal's idle limit
	// (POST /v1/auth/renew, renew.go; SBCI_DEVICE_RENEW_IDLE): a token that
	// expired longer ago than this is not renewed. Zero means
	// connectflow.DefaultRenewIdle (30 days).
	DeviceRenewIdle time.Duration
	// DeviceRenewOff turns renewal off (SBCI_DEVICE_RENEW_IDLE=off): the
	// route answers 503 renewal_unavailable and connect deliveries stop
	// advertising renewal. The incident switch; machines keep their tokens
	// until they expire.
	DeviceRenewOff bool
	// ExternalBaseURL is the absolute externally-visible origin (scheme +
	// host[:port], no trailing slash or path) this server is reachable at.
	// It is the ONLY source for htu reconstruction — the request path is
	// appended to it verbatim. The server never trusts Host or
	// X-Forwarded-* headers for this (a Cloudflare-fronted prod deployment
	// revisits this at launch; see cmd/observer-cloud's SBCI_EXTERNAL_BASE_URL).
	ExternalBaseURL string
	// PortalBaseURL is the absolute externally-visible origin (scheme +
	// host[:port], no trailing slash or path) the PORTAL is reachable at, when
	// the deployment splits the two surfaces across two names (R5:
	// app.superbased.app for /portal/*, cloud.superbased.app for /v1/*).
	//
	// EMPTY ⇒ it falls back to ExternalBaseURL, which is the single-host
	// staging posture and is byte-identical to the pre-split behaviour.
	//
	// It is the origin the browser sign-in leg is anchored to: the OAuth
	// redirect_uri is PortalBaseURL + the callback path (minted at start,
	// re-checked at callback), and it is the origin whose scheme decides the
	// portal cookie shape (see cmd/observer-cloud, which derives
	// PortalSecureCookie from THIS base). ExternalBaseURL keeps its own job —
	// reconstructing the device API's proof-of-possession htu — and the two
	// must not be conflated once the hosts differ.
	PortalBaseURL string
	// PortalSecureCookie selects the portal session-cookie shape: true ⇒ the
	// hardened `__Host-sbci` name with the Secure attribute (https origins);
	// false ⇒ the unprefixed, non-Secure `sbci_session` fallback that is the
	// only thing that works over plain http (local dev). It is a stable
	// server-level property, NOT derived per-request from r.TLS (behind
	// Cloudflare, TLS terminates at the edge and r.TLS is nil), so set it from
	// the external origin's scheme (see cmd/observer-cloud).
	PortalSecureCookie bool
	// PortalSPA is the http.Handler that serves the embedded webcloud SPA under
	// /portal/. Nil ⇒ portal UI routes 404 (BFF endpoints still work), which is
	// the pre-build state.
	PortalSPA http.Handler
	// RateLimit is the per-IP/device/account rate-limit policy (plan §6 CI-P6).
	// Nil ⇒ load it from the SBCI_RATELIMIT_* environment (with sane defaults) —
	// the production wiring path, which needs no change in cmd/observer-cloud.
	// A non-nil pointer (even the zero value, which disables every dimension) is
	// used verbatim: tests pass &RateLimitConfig{} to opt out.
	RateLimit *RateLimitConfig

	// TelemetryNewInstallsPerHour caps first-sight installs on the pseudonymous
	// telemetry lane across the whole service (0042). 0 ⇒ the
	// SBCI_TELEMETRY_NEW_INSTALLS_PER_HOUR env value, else 1000; negative
	// disables the cap (tests only).
	TelemetryNewInstallsPerHour int
	// TelemetryLane turns on what the private fork's usage-telemetry lane
	// adds (SBCI_TELEMETRY_LANE=1; telemetry.go): linked machines, view
	// tokens, /me/telemetry/ and /machines/ on the customer handler, the
	// tier ceiling (TelemetryMaxTier) and config's "features", and the
	// Telemetry screen on the staff console. Off by default: those routes are
	// absent (404) and the seven device routes this cloud served before the
	// lane merged (config, exchange, ingest, consent, the self view and
	// delete, revoke) answer exactly as they did; the operator kill switch,
	// not this switch, pauses them.
	TelemetryLane bool
	// TelemetryMaxTier is the highest tier an anonymous telemetry install may
	// hold (SBCI_TELEMETRY_MAX_TIER; private fork, decision 2026-12-11 as the
	// one sharing ladder: anonymous installs have only the baseline rung).
	// "" or an unknown value is baseline; "off" admits nothing above off.
	// Exchange answers, ingest and consent are capped at it while
	// TelemetryLane is on; with the lane off there is no ceiling, as before
	// the lane merged.
	TelemetryMaxTier string
	// SharedRateLimiter is the atomic cross-replica counter backend. Production
	// normally lets New discover the Postgres implementation on Store; this
	// field is useful for tests and alternate shared backends. RateLimit controls
	// policy only and does not select a local counter when a Store implements the
	// shared contract.
	SharedRateLimiter RateLimiter
	// Edge is the origin/Cloudflare trust boundary. When enabled, all routes
	// except /healthz require a trusted proxy hop and exactly one canonical
	// client identity in the private X-SBCI-Client-IP header (the Worker copies
	// the inbound Cloudflare visitor IP into it; the reserved CF-Connecting-IP
	// is never trusted). Leaving it disabled is the local/direct-origin posture;
	// forwarded headers are ignored there.
	Edge EdgeConfig
	// Attestor + Credentials drive the admission-time policy check (FA6): §2.2
	// requires a fresh matching attestation + credential posture at ENQUEUE as
	// well as at execution. handleSubmitJob resolves the exact route and verifies
	// a fresh attestation + present credential BEFORE reserving allowance or
	// storing evidence — so an unbound route, a stale/unhealthy canary, or an
	// absent credential refuses the job up front instead of taking custody of
	// user evidence for a job the worker will only park.
	//
	// The gate is FAIL-CLOSED: if EITHER is nil, every job is refused with 503
	// provider_policy_unverified and NO evidence is stored. A credential-absent
	// staging server (cmd/observer-cloud `serve` wires chooseAttestor +
	// chooseCredentials, the latter resolving to AbsentCredentials pre-approval)
	// therefore refuses jobs while still exercising the full auth/PoP/digest path.
	// Never leave these nil for a server intended to accept jobs.
	Attestor    jobs.ProviderAttestor
	Credentials jobs.CredentialSource

	// --- WorkOS browser sign-in leg (plan §3 W1) ---
	//
	// RelayEnabled turns on the sealed cloud-session relay (lane CCP-C,
	// SBCI_RELAY=1; relay.go). Off by default: every relay route is absent.
	RelayEnabled bool
	// RelayHost, when set, is the one host the relay's put route
	// (/relay/...) is served on (SBCI_RELAY_HOST, relay.superbased.app), the
	// R5 host fence. Empty leaves the put route unfenced (dev, staging).
	RelayHost string
	// RelayPutsPerMinute overrides cloudrelay.PutsPerMinute (tests; 0 ⇒ the
	// default).
	RelayPutsPerMinute int

	// PortalWorkOSEnabled is the ACTIVATION GATE (SBCI_PORTAL_WORKOS=1). It is
	// false by default and every /portal/auth/workos/* route answers an honest
	// 501 while it is: browser sign-in stays dev-auth-only until the R7 exposure
	// gates are green, so the leg can never ship by deploy accident.
	PortalWorkOSEnabled bool
	// WorkOSClientID is the public AuthKit client id (WORKOS_CLIENT_ID) — the
	// same value the identity verifier binds tokens to.
	WorkOSClientID string
	// WorkOSAPIKey is the WorkOS client secret (WORKOS_API_KEY). It is used ONLY
	// for the server-side authorization-code exchange and never leaves this
	// process; the browser never sees it.
	WorkOSAPIKey string
	// WorkOSAuthorizeURL / WorkOSTokenURL locate the AuthKit endpoints. Empty ⇒
	// the WorkOS production URLs; tests inject a local fake.
	WorkOSAuthorizeURL string
	WorkOSTokenURL     string
	// WorkOSHTTPClient overrides the HTTP client used for the token exchange.
	// Nil ⇒ a 10-second-timeout client.
	WorkOSHTTPClient *http.Client
	// WorkOSWebhookSecret (WORKOS_WEBHOOK_SECRET) is the shared secret the
	// account-lifecycle webhook's `WorkOS-Signature` HMAC is verified against.
	// EMPTY ⇒ POST /portal/webhooks/workos answers 501 and reads nothing: an
	// unauthenticated route that verified nothing would be an
	// account-revocation lever for anyone who can reach the origin, so the
	// unconfigured state fails closed rather than open.
	WorkOSWebhookSecret string

	// PortalSessionTTL / PortalSessionIdleTTL are the portal browser-session
	// ABSOLUTE and IDLE lifetimes (Wave C, gap 2.4 residual (a); operator
	// ruling 2026-09-11: 24h absolute, 2h idle with rolling refresh on
	// authenticated activity — see store.DefaultBrowserSessionTTL /
	// store.DefaultBrowserSessionIdleTTL). Zero (the default) ⇒ those
	// constants; env-overridable in cmd/observer-cloud via
	// SBCI_PORTAL_SESSION_TTL / SBCI_PORTAL_SESSION_IDLE_TTL. Both halves are
	// threaded through every PortalLogin/IntrospectBrowserSession call site so
	// they never disagree about which idle window a session was minted under
	// versus what a later roll advances it by.
	PortalSessionTTL     time.Duration
	PortalSessionIdleTTL time.Duration

	// PaddleWebhookSecret (SBCI_PADDLE_WEBHOOK_SECRET) is the CURRENT secret the
	// W9 billing webhook's `Paddle-Signature` HMAC is verified against. EMPTY
	// (with PaddleWebhookSecrets also empty) ⇒ POST /portal/webhooks/paddle
	// answers 501 and reads nothing (fail-closed: an unverified billing webhook
	// would be a plan-escalation lever). Dark until the operator provisions the
	// Paddle account + secret.
	PaddleWebhookSecret string
	// PaddleWebhookSecrets holds ADDITIONAL accepted secrets — e.g. the
	// previous secret during a rotation window (SBCI_PADDLE_WEBHOOK_SECRET_
	// PREVIOUS) — composed with PaddleWebhookSecret so every currently-valid
	// secret authenticates a delivery (A3 / gap 1.7: a secret rotation must
	// never be an outage).
	PaddleWebhookSecrets []string
	// PaddleCheckout is the validated portal checkout catalogue (A4/A5/A6 —
	// environment, client token, prices, trial length) GET /portal/api/billing
	// exposes. Zero value ⇒ Available() is false, the honest dark posture.
	PaddleCheckout PaddleCheckout
	// PaddlePortal mints Paddle customer portal sessions (wave 17,
	// paddle_portal.go): a *paddleapi.Client built from SBCI_PADDLE_API_KEY_FILE
	// for SBCI_PADDLE_ENV's API. nil ⇒ the portal-session routes answer 501.
	PaddlePortal PaddlePortalAPI
	// PaddlePastDueGrace is the dunning window the console's org plan view
	// applies (W16-D5, SBCI_PADDLE_PAST_DUE_GRACE_DAYS; 0: the default 14
	// days), the same value the worker's plan source gets.
	PaddlePastDueGrace time.Duration
	// Credits is usage credits (portal_credits.go). Nil: the portal's credits
	// API answers 501 and no partner billing route is mounted. Set it only to
	// a service that runs, never to a nil pointer.
	Credits UsageCredits
	// BillingUpstreamClients are the registered billing clients' public
	// keys.
	BillingUpstreamClients map[string]ed25519.PublicKey

	// --- Canonical hosts (plan §2 R5) ---
	//
	// PortalHost / APIHost are the exact public names that serve /portal/* and
	// /v1/* respectively (e.g. "app.superbased.app" and "cloud.superbased.app").
	// A request for one of those prefixes arriving on any OTHER Host is answered
	// 421 Misdirected Request.
	//
	// Both are OPTIONAL and independent: empty ⇒ that surface is unenforced,
	// which is the single-host staging/dev deployment. /healthz is host-agnostic
	// in every configuration. Values are normalized (lowercased, port stripped)
	// at New, so configuring "App.Example:443" still matches a plain
	// "app.example" Host.
	PortalHost string
	APIHost    string

	// --- Root redirect (bare-domain Paddle domain-review fix) ---
	//
	// RootRedirectURL selects the marketing base that /terms, /privacy,
	// /refund-policy and /pricing redirect under (and "/" too, but only on a
	// server without PortalSPA; with the SPA mounted "/" always goes to
	// /portal/). nil ⇒ resolved from SBCI_ROOT_REDIRECT_URL,
	// defaulting to https://superbased.app/ when that env var is unset too
	// (see rootRedirectURLFromEnv in rootredirect.go — the same
	// nil-means-load-from-env / non-nil-means-verbatim convention RateLimit
	// uses above). A non-nil pointer is used exactly as given, so passing a
	// pointer to "" deliberately disables the redirect and keeps the bare
	// 404 (tests use this to pin the disabled posture). The resolved value is
	// validated at New (absolute http(s) URL with a host); a malformed value
	// fails closed by disabling the redirect rather than serving a broken
	// one, and logs the rejection.
	RootRedirectURL *string

	// OIDCIssuer is the platform OIDC issuer (managed-SaaS M6.2). Nil (the
	// default) leaves the /oauth2 routes unmounted. Its identifier must be
	// the portal origin plus oidcissuer.IssuerPath (see oidcroutes.go).
	OIDCIssuer *oidcissuer.Issuer
	// TenantDomain is the parent domain tenant dashboards live under
	// (`<slug>.<TenantDomain>`, "superbased.app" in production). It is the
	// only input to the GET /portal/api/me/orgs CORS decision; EMPTY means no
	// cross-origin caller is ever allowed (fail closed). See meorgs.go.
	TenantDomain string
	// TeamCreateAllowlist turns on the team create allow-list (W17,
	// portal_teamallowlist.go; SBCI_TEAM_CREATE_ALLOWLIST): a TEAM org may
	// then be created only by an allow-listed account or verified email
	// domain. A personal org is never checked. On by default on the
	// production kit until GO-3 (deploy/saas-ovh/cloud-app).
	TeamCreateAllowlist bool
	// PortalWebAuthn verifies the portal's passkey second factor (C2,
	// portalmfa.go): the staff console's verifier, reused with the portal's
	// own relying party (the portal host). Nil means staffauth.Unavailable:
	// the passkey routes answer 501 not_available, and no account can enrol.
	PortalWebAuthn staffauth.Verifier
	// PortalSecurityNotifier tells the account holder when a recovery code is
	// used and when recovery-code entry locks (FR-24). Nil: audit rows only.
	// The mail-backed implementation is wired by the cloud binary (it owns the
	// SMTP egress lane); implementations must not block.
	PortalSecurityNotifier PortalSecurityNotifier

	// --- Staff console (managed-SaaS M6.8; staff.go) ---
	//
	// These configure StaffHandler only, which the separate staff process
	// serves (`observer-cloud staff serve`); Handler mounts no staff route.
	//
	// StaffWebAuthn verifies staff passkey ceremonies; the staff process
	// wires staffauth/passkey. Nil means staffauth.Unavailable: the
	// /staff/auth/webauthn/* routes answer 501 not_available and no staff
	// session can be minted.
	StaffWebAuthn staffauth.Verifier
	// StaffHost is the canonical host of /staff; empty means the host of
	// StaffBaseURL.
	StaffHost string
	// StaffBaseURL is the staff console's exact origin, the one a WebAuthn
	// clientDataJSON must carry; its host name is the relying-party id (never
	// a parent domain, ruling A3) and its scheme selects the cookie shape.
	// Empty means DefaultStaffBaseURL (https://staff.superbased.app).
	StaffBaseURL string
	// StaffSessionTTL / StaffSessionIdleTTL are the staff session's absolute
	// and idle lives; zero means store.DefaultStaffSessionTTL (8h) and
	// store.DefaultStaffSessionIdleTTL (30m).
	StaffSessionTTL     time.Duration
	StaffSessionIdleTTL time.Duration
	// StaffSupportIssuer is the platform OIDC issuer's identifier (the
	// portal origin plus /oauth2) the staff console writes support codes
	// for (M7a.2, staffsupport.go); empty leaves GET /staff/oauth2/authorize
	// answering not_available. StaffSupportStore overrides the store seam
	// (tests); nil means the Store's StaffOIDC seam.
	StaffSupportIssuer string
	StaffSupportStore  oidcissuer.SupportCodeStore
	// StaffSPA serves the staff console's SPA (webcloud.StaffHandler) under
	// /staff/ on the staff handler. Nil mounts no UI (the API still works).
	StaffSPA http.Handler
	// StaffAvailabilityExceptReach allows the availability envelope's
	// except reach in the staff preview and the per-org toggles
	// (availcompose.Options.ExceptReach, availcompose.EnvExceptReach; off by
	// default: a host built before it refuses the whole envelope). The
	// worker reads the same switch for the envelopes it signs.
	StaffAvailabilityExceptReach bool

	// PersonalPlane is the personal-plane retirement switch
	// (SBCI_PERSONAL_PLANE, D-IND-7; retired.go): PersonalPlaneServing (the
	// default, also for "") or PersonalPlaneRetired. cmd/observer-cloud
	// refuses to start on any other value (ParsePersonalPlane); New logs one
	// and keeps serving.
	PersonalPlane string

	// EnsurePersonalOnSignIn creates the account's personal dashboard (its
	// personal org) in the background after every browser sign-in, idempotent
	// (Getting started v2; personal_signin.go). cmd/observer-cloud turns it on
	// unless SBCI_PERSONAL_ON_SIGNIN is "off"; the zero value leaves sign-in
	// as it was, so a test that counts orgs is unaffected.
	EnsurePersonalOnSignIn bool

	// CentralBilling is where sign-up records go: SandHold's billing client,
	// which cmd/observer-cloud's private centralbilling.go wires (nil while
	// SBCI_CENTRAL_BILLING_URL is unset, the default, and always on a build
	// without central billing). With it set, a new account's sign-up record
	// (the documents accepted, the network prefix and browser family) is
	// queued and sent in the background (signup.go); nil sends nothing and
	// keeps no prefix. Observer's Paddle path is unaffected either way.
	CentralBilling CentralBilling

	// AttachGrantKey signs the one-step attach grant an approved connect
	// request with a target carries (connect_grant.go, internal/attachgrant;
	// docs/security.md ONB-8). cmd/observer-cloud loads it from
	// SBCI_ATTACH_GRANT_KEY_FILE (a hex Ed25519 seed); nil hands out no grant,
	// and the machine falls back to the dashboard's own sign-in.
	AttachGrantKey ed25519.PrivateKey

	// SDKKeyGrantKey signs the key grant an approved SDK key connect request
	// hands its SDK (connect_keygrant.go, internal/sdkkeygrant; the SDK
	// quickstart plan section 3.6, ruling R13; docs/security.md SDKQS-2). It
	// is a SECOND platform key, never the attach grant's: a compromise of one
	// does not let its holder sign the other's documents. cmd/observer-cloud
	// loads it from SBCI_SDK_KEY_GRANT_KEY_FILE (a hex Ed25519 seed); nil
	// takes no SDK key requests (the create answers invalid_purpose).
	SDKKeyGrantKey ed25519.PrivateKey

	// Metrics is the serve process's counter registry (cloudmetrics; the
	// separate SBCI_METRICS_LISTEN listener serves it). nil counts nothing.
	// audit() and the Paddle webhook wrapper are its only feeds (metrics.go).
	Metrics *cloudmetrics.Registry
}

// Production AuthKit endpoints (the same pair internal/cloudclient uses for the
// CLI's loopback PKCE flow).
const (
	defaultWorkOSAuthorizeURL = "https://api.workos.com/user_management/authorize"
	defaultWorkOSTokenURL     = "https://api.workos.com/user_management/authenticate" //nolint:gosec // G101: public WorkOS endpoint URL, not a credential
)

// Server holds the wired dependencies.
type Server struct {
	store              *store.Store
	queue              jobs.Queue
	verifier           identity.Verifier
	pop                PoPVerifier
	now                func() time.Time
	log                *slog.Logger
	clockSkew          time.Duration
	nonceTTL           time.Duration
	tokenTTL           time.Duration
	renewIdle          time.Duration
	renewOff           bool
	externalBaseURL    string
	portalBaseURL      string
	portalSecureCookie bool
	portalSPA          http.Handler
	rl                 *rateLimiters
	edge               edgeConfig
	attestor           jobs.ProviderAttestor
	credentials        jobs.CredentialSource

	relayEnabled bool
	relayHost    string
	relayPutRate int

	portalWorkOSEnabled bool
	workOSClientID      string
	workOSAPIKey        string
	workOSAuthorizeURL  string
	workOSTokenURL      string
	workOSHTTP          *http.Client
	workOSWebhookSecret string
	// workOSCheck is the startup self-check verdict (RunWorkOSSelfCheck),
	// reported by GET /healthz; never consulted on a request path.
	workOSCheck          workOSCheckState
	paddleWebhookSecrets []string
	paddleCheckout       PaddleCheckout
	paddlePortal         PaddlePortalAPI
	paddlePastDueGrace   time.Duration
	credits              UsageCredits
	upstreamClients      map[string]ed25519.PublicKey

	portalSessionTTL     time.Duration
	portalSessionIdleTTL time.Duration

	// Normalized canonical hosts; "" ⇒ that surface is unenforced.
	portalHost string
	apiHost    string

	// rootRedirectURL is the validated "/" redirect target; "" ⇒ the route is
	// not registered and "/" stays 404 (see rootredirect.go).
	rootRedirectURL string

	telemetryNewInstallsPerHour int
	// telemetryLane is Options.TelemetryLane; telemetryGuard is the lane's
	// failed sign-in guard (telemetryguard.go), nil while the lane is off.
	telemetryLane  bool
	telemetryGuard *telemetryGuard
	// telemetryMaxTier is Options.TelemetryMaxTier, normalized.
	telemetryMaxTier string

	// oidc serves the platform OIDC issuer; nil ⇒ /oauth2 is not mounted.
	oidc *oidchttp.Handler

	// tenantDomain is the normalized Options.TenantDomain; "" means me/orgs
	// CORS is off.
	tenantDomain string
	// teamCreateAllowlist is Options.TeamCreateAllowlist.
	teamCreateAllowlist bool
	// ensurePersonalOnSignIn is Options.EnsurePersonalOnSignIn.
	ensurePersonalOnSignIn bool
	// centralBilling is Options.CentralBilling (nil: off).
	centralBilling CentralBilling
	// attachGrantKey is Options.AttachGrantKey (nil: no grant).
	attachGrantKey ed25519.PrivateKey
	// sdkKeyGrantKey is Options.SDKKeyGrantKey (nil: no SDK key requests).
	sdkKeyGrantKey ed25519.PrivateKey
	// background tracks the goroutines a request starts and does not wait
	// for (personal_signin.go); WaitBackground waits for them.
	background sync.WaitGroup
	// portalMFA is the portal second factor's configuration (portalmfa.go).
	portalMFA portalMFAConfig
	// orgLister is the membership read behind GET /portal/api/me/orgs; New
	// wires the store, an in-package test injects a fake.
	orgLister myOrgLister

	// staff is the staff console's configuration (staff.go).
	staff staffConfig

	// personalPlane is PersonalPlaneServing or PersonalPlaneRetired
	// (retired.go).
	personalPlane string

	// metrics is Options.Metrics (nil: count nothing); auditLimit is the
	// per-source audit-row limit (auditlimit.go; zero value ready).
	metrics    *cloudmetrics.Registry
	auditLimit auditLimiter
}

// New builds a Server, applying defaults.
func New(o Options) *Server {
	s := &Server{
		store: o.Store, queue: o.Queue, verifier: o.Verifier, pop: o.PoP,
		now: o.Now, log: o.Logger, clockSkew: o.ClockSkew, nonceTTL: o.NonceTTL, tokenTTL: o.TokenTTL,
		renewIdle: o.DeviceRenewIdle, renewOff: o.DeviceRenewOff,
		externalBaseURL:    strings.TrimRight(o.ExternalBaseURL, "/"),
		portalBaseURL:      strings.TrimRight(strings.TrimSpace(o.PortalBaseURL), "/"),
		portalSecureCookie: o.PortalSecureCookie,
		portalSPA:          o.PortalSPA,
		edge:               parseEdgeConfig(o.Edge),
		attestor:           o.Attestor,
		credentials:        o.Credentials,

		relayEnabled: o.RelayEnabled,
		relayHost:    NormalizeHost(o.RelayHost),
		relayPutRate: o.RelayPutsPerMinute,

		portalWorkOSEnabled:  o.PortalWorkOSEnabled,
		workOSClientID:       strings.TrimSpace(o.WorkOSClientID),
		workOSAPIKey:         strings.TrimSpace(o.WorkOSAPIKey),
		workOSAuthorizeURL:   strings.TrimSpace(o.WorkOSAuthorizeURL),
		workOSTokenURL:       strings.TrimSpace(o.WorkOSTokenURL),
		workOSHTTP:           o.WorkOSHTTPClient,
		workOSWebhookSecret:  strings.TrimSpace(o.WorkOSWebhookSecret),
		paddleWebhookSecrets: composePaddleWebhookSecrets(o.PaddleWebhookSecret, o.PaddleWebhookSecrets),
		paddleCheckout:       o.PaddleCheckout,
		paddlePortal:         o.PaddlePortal,
		paddlePastDueGrace:   o.PaddlePastDueGrace,
		credits:              o.Credits,
		upstreamClients:      o.BillingUpstreamClients,

		portalSessionTTL:     o.PortalSessionTTL,
		portalSessionIdleTTL: o.PortalSessionIdleTTL,

		telemetryNewInstallsPerHour: telemetryInstallCap(o.TelemetryNewInstallsPerHour),
		telemetryLane:               o.TelemetryLane,

		portalHost: NormalizeHost(o.PortalHost),
		apiHost:    NormalizeHost(o.APIHost),

		metrics: o.Metrics,
	}
	// The portal origin defaults to the API origin: one host serves both, which
	// is the staging shape and keeps this landing behaviour-preserving there.
	if s.portalBaseURL == "" {
		s.portalBaseURL = s.externalBaseURL
	}
	if s.workOSAuthorizeURL == "" {
		s.workOSAuthorizeURL = defaultWorkOSAuthorizeURL
	}
	if s.workOSTokenURL == "" {
		s.workOSTokenURL = defaultWorkOSTokenURL
	}
	if s.workOSHTTP == nil {
		s.workOSHTTP = &http.Client{Timeout: 10 * time.Second}
	}
	if s.pop == nil {
		s.pop = CloudPoPVerifier{}
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.telemetryLane {
		s.telemetryGuard = newTelemetryGuard(s.now)
	}
	s.telemetryMaxTier = telemetryCeilingTier(o.TelemetryMaxTier)
	if s.clockSkew <= 0 {
		s.clockSkew = 60 * time.Second
	}
	if s.nonceTTL <= 0 {
		s.nonceTTL = store.DefaultNonceTTL
	}
	if s.tokenTTL <= 0 {
		s.tokenTTL = store.DefaultTokenTTL
	}
	// Rate limiting: nil ⇒ load from SBCI_RATELIMIT_* (defaults active); a
	// supplied config (even all-zero = fully disabled) is used verbatim. The
	// normal production path is shared: Store's implementation is discovered
	// through the narrow RateLimiter contract. An explicit backend always wins;
	// the process-local implementation is used only when a caller deliberately
	// supplies a policy without a Store/backend (test or single-process dev).
	rlCfg := o.RateLimit
	if rlCfg == nil {
		c := RateLimitConfigFromEnv()
		rlCfg = &c
	}
	backend := o.SharedRateLimiter
	if backend == nil && o.Store != nil {
		// Keep the store package free of an API import while allowing its
		// concrete Store to satisfy the contract. If the method is missing, use
		// the fail-closed sentinel below rather than silently reverting to local
		// counters in a horizontally-scaled deployment.
		if shared, ok := any(o.Store).(RateLimiter); ok {
			backend = shared
		}
	}
	if backend == nil {
		if o.RateLimit != nil {
			backend = NewInMemoryRateLimiter(s.now)
		} else {
			backend = unavailableRateLimiter{}
		}
	}
	s.rl = newRateLimitersWithBackend(*rlCfg, backend)

	// Root redirect: nil ⇒ SBCI_ROOT_REDIRECT_URL (default
	// https://superbased.app/); non-nil is used verbatim, including "" to
	// disable. Validated here so New never hands Handler a target that isn't
	// an absolute http(s) URL; a malformed value fails CLOSED (the marketing
	// redirects stay off) rather than serving a broken redirect.
	rawRootRedirect := rootRedirectURLFromEnv()
	if o.RootRedirectURL != nil {
		rawRootRedirect = *o.RootRedirectURL
	}
	rootRedirect, err := validateRootRedirectURL(rawRootRedirect)
	if err != nil {
		s.log.Error("cloudserver/api: invalid root redirect URL, the marketing redirects stay off", "err", err)
		rootRedirect = ""
	}
	s.rootRedirectURL = rootRedirect

	s.initOIDC(o.OIDCIssuer)
	s.initPortalMFA(o)

	s.tenantDomain = NormalizeHost(o.TenantDomain)
	s.teamCreateAllowlist = o.TeamCreateAllowlist
	s.ensurePersonalOnSignIn = o.EnsurePersonalOnSignIn
	s.centralBilling = o.CentralBilling
	if len(o.AttachGrantKey) == ed25519.PrivateKeySize {
		s.attachGrantKey = o.AttachGrantKey
	}
	if len(o.SDKKeyGrantKey) == ed25519.PrivateKeySize {
		s.sdkKeyGrantKey = o.SDKKeyGrantKey
	}
	if o.Store != nil {
		s.orgLister = o.Store
	}

	s.initStaff(o)

	plane, err := ParsePersonalPlane(o.PersonalPlane)
	if err != nil {
		s.log.Error("cloudserver/api: invalid personal plane mode, serving the personal plane", "err", err)
		plane = PersonalPlaneServing
	}
	s.personalPlane = plane

	return s
}

// Handler returns the routed http.Handler. Public routes (nonce, exchange,
// health) are unauthenticated; every device route is wrapped by authenticate.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public. healthz is unlimited (probes); the two auth-bootstrap endpoints
	// are the unauthenticated abuse points, so they carry the per-IP cap.
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.Handle("GET /v1/auth/nonce", s.rateLimitIP(http.HandlerFunc(s.handleNonce)))
	mux.Handle("POST /v1/auth/exchange", s.rateLimitIP(http.HandlerFunc(s.handleExchange)))
	// The browser-connected sign-in's renewal (renew.go): the stored token plus
	// a device-key proof, so it authenticates itself rather than through
	// authenticate (which refuses the expired token it exists to renew).
	mux.Handle("POST /v1/auth/renew", s.rateLimitIP(http.HandlerFunc(s.handleRenew)))

	// Device-authenticated (Bearer + PoP + jti replay).
	mux.Handle("GET /v1/devices", s.authenticate(http.HandlerFunc(s.handleListDevices)))
	mux.Handle("DELETE /v1/devices/{id}", s.authenticate(http.HandlerFunc(s.handleDeleteDevice)))
	mux.Handle("GET /v1/consents", s.authenticate(http.HandlerFunc(s.handleGetConsents)))
	mux.Handle("PUT /v1/consents", s.authenticate(http.HandlerFunc(s.handlePutConsents)))
	mux.Handle("POST /v1/consents/preview-confirmation", s.authenticate(http.HandlerFunc(s.handlePreviewConfirmation)))
	mux.Handle("POST /v1/intelligence/jobs", s.authenticate(http.HandlerFunc(s.handleSubmitJob)))
	mux.Handle("GET /v1/intelligence/jobs/{id}", s.authenticate(http.HandlerFunc(s.handleGetJob)))
	// Aliases: internal/cloudclient (client.go's Upload/Results callers) and
	// cmd/observer/cloud.go both hardcode "/v1/jobs" — a stale path that
	// predates this handler's move to "/v1/intelligence/jobs" (the route the
	// design doc and store.Job's GET comment both document as canonical).
	// Mount the same handlers under the client's actual path rather than
	// editing the client (out of this package's footprint, and not a
	// proof-of-possession format bug); the canonical route stays primary.
	mux.Handle("POST /v1/jobs", s.authenticate(http.HandlerFunc(s.handleSubmitJob)))
	mux.Handle("GET /v1/jobs/{id}", s.authenticate(http.HandlerFunc(s.handleGetJob)))
	// W2 structural-insights rail: one immutable per-device window per POST,
	// under the account's STANDING grant. Device PoP like every /v1 route.
	mux.Handle("POST /v1/structural-insights", s.authenticate(http.HandlerFunc(s.handleStructuralInsights)))
	mux.Handle("GET /v1/results", s.authenticate(http.HandlerFunc(s.handleResults)))
	// W6c (D12/R6): the node syncs a local override up as an ETag-guarded,
	// idempotent, append-only revision (source=node). Device PoP like every /v1.
	mux.Handle("PATCH /v1/results/{id}/correction", s.authenticate(http.HandlerFunc(s.handleResultCorrection)))
	mux.Handle("GET /v1/usage", s.authenticate(http.HandlerFunc(s.handleUsage)))
	// W5 own-percentile read surface (private community bands + own placement).
	mux.Handle("GET /v1/community/percentile", s.authenticate(http.HandlerFunc(s.handleCommunityPercentile)))
	// W5 contribution-upload path: one derived per-window value per POST, under
	// the account's STANDING community_cohort_benchmarking grant. Device PoP.
	mux.Handle("POST /v1/community/contribution", s.authenticate(http.HandlerFunc(s.handleCommunityContribution)))
	mux.Handle("POST /v1/deletion-requests", s.authenticate(http.HandlerFunc(s.handleDeletionRequest)))
	// W6d (D11): the device assembles a portable export of its own account data
	// (device PoP is the strong factor, like the device deletion path) and
	// downloads the encrypted-at-rest artifact within its ≤7-day TTL.
	mux.Handle("POST /v1/export", s.authenticate(http.HandlerFunc(s.handleExportRequest)))
	mux.Handle("GET /v1/exports/{id}", s.authenticate(http.HandlerFunc(s.handleExportDownload)))
	// D17: the device gives up its OWN bearer. Behind authenticate, so the token
	// it revokes is the verified one the middleware resolved — never a token id
	// named in a request body.
	mux.Handle("POST /v1/logout", s.authenticate(http.HandlerFunc(s.handleLogout)))
	// The node's org discovery (M8.7, D-IND-1): GET /v1/orgs and the lazy
	// personal org ensure (device_orgs.go).
	s.mountDeviceOrgs(mux)
	// T10 web/CLI parity: device twins of the console's account pages
	// (device_account.go), so `observer cloud` reaches them with the device's
	// own credential and the console handler's own checks.
	s.mountDeviceAccount(mux)
	// Getting started v2: the connect flow (connect.go, portal_connect.go):
	// create and poll a connect request, the approve and verify pages, and
	// the console's approval routes.
	s.mountConnect(mux)
	// Lane CCP-C: the sealed cloud-session relay (relay.go), dark unless
	// RelayEnabled.
	s.mountRelay(mux)

	// Pseudonymous baseline-telemetry lane (0042; telemetry plan Step 5.2;
	// telemetry.go): the device routes always, and the private fork's linked
	// machines, view tokens and the person's own pages only while
	// Options.TelemetryLane is on (SBCI_TELEMETRY_LANE=1).
	s.mountTelemetry(mux)

	// --- Portal (app.superbased.app) — the signed-in-free BROWSER surface.
	// Cookie-auth + double-submit CSRF (portalAuth), NOT the device PoP path.
	// login is public (no cookie yet) ⇒ per-IP capped; every other portal
	// endpoint is wrapped by portalAuth (which carries the per-account cap).
	mux.Handle("POST /portal/auth/login", s.rateLimitIP(http.HandlerFunc(s.handlePortalLogin)))
	mux.Handle("POST /portal/auth/logout", s.portalAuth(http.HandlerFunc(s.handlePortalLogout)))
	// The WorkOS leg is public (the start has no session yet, and the callback
	// arrives cross-site carrying only the Lax transaction cookie) ⇒ per-IP
	// capped, exactly like the other unauthenticated auth-bootstrap endpoints.
	// It is dark until PortalWorkOSEnabled (see portalWorkOSReady).
	mux.Handle("GET /portal/auth/workos/start", s.rateLimitIP(http.HandlerFunc(s.handleWorkOSStart)))
	// The sign-up page's one-time acceptance nonce (CLD-3): a start that
	// records a sign-up acceptance must carry it (signup_nonce.go).
	mux.Handle("POST /portal/auth/signup/acceptance", s.rateLimitIP(http.HandlerFunc(s.handleSignupAcceptance)))
	mux.Handle("GET "+workOSCallbackPath, s.rateLimitIP(http.HandlerFunc(s.handleWorkOSCallback)))
	// The signed-out bootstrap (F12): which sign-in surface should the SPA
	// render? It is deliberately unauthenticated — a browser holding no session
	// is exactly who needs the answer — and returns no account-scoped data at
	// all, only this deployment's own auth-mode configuration.
	mux.Handle("GET /portal/api/auth-config", s.rateLimitIP(http.HandlerFunc(s.handlePortalAuthConfig)))
	mux.Handle("GET /portal/api/session", s.portalAuth(http.HandlerFunc(s.handlePortalSession)))
	mux.Handle("GET /portal/api/overview", s.portalAuth(http.HandlerFunc(s.handlePortalOverview)))
	mux.Handle("GET /portal/api/usage", s.portalAuth(http.HandlerFunc(s.handlePortalUsage)))
	mux.Handle("GET /portal/api/digests", s.portalAuth(http.HandlerFunc(s.handlePortalDigests)))
	mux.Handle("GET /portal/api/devices", s.portalAuth(http.HandlerFunc(s.handlePortalDevices)))
	mux.Handle("DELETE /portal/api/devices/{id}", s.portalAuth(http.HandlerFunc(s.handlePortalRevokeDevice)))
	// "Sign out everywhere" (Wave C, gap 2.4 residual (b)): the browser-session
	// sibling of the device list above — same cookie-auth + CSRF discipline,
	// distinct credential (a portal session, not a device registration).
	mux.Handle("GET /portal/api/sessions/browser", s.portalAuth(http.HandlerFunc(s.handlePortalListBrowserSessions)))
	mux.Handle("POST /portal/api/sessions/browser/revoke-all", s.portalAuth(http.HandlerFunc(s.handlePortalRevokeAllBrowserSessions)))
	mux.Handle("GET /portal/api/consents", s.portalAuth(http.HandlerFunc(s.handlePortalConsents)))
	// W2 Overview v2 + Privacy (D19): the account-day materialization and the
	// standing-grant registrations. Both are READS of data the account's own
	// devices uploaded under its own grant — same session-cookie auth, same
	// CSRF discipline (GET is exempt), same per-account cap as every other
	// portal route.
	mux.Handle("GET /portal/api/insights", s.portalAuth(http.HandlerFunc(s.handlePortalInsights)))
	// W5 portal Community surface: own placement + the metric/cohort definitions.
	mux.Handle("GET /portal/api/community", s.portalAuth(http.HandlerFunc(s.handlePortalCommunity)))
	mux.Handle("GET /portal/api/community/metrics", s.portalAuth(http.HandlerFunc(s.handlePortalCommunityMetrics)))
	// M6.6: the console org chooser, the ONLY CORS-enabled route. OPTIONS is
	// answered before auth because a preflight carries no cookie (meorgs.go).
	mux.Handle("GET /portal/api/me/orgs", s.portalAuth(http.HandlerFunc(s.handlePortalMyOrgs)))
	// C2: the passkey second factor (portalmfa.go).
	mux.Handle("GET /portal/api/mfa", s.portalAuth(http.HandlerFunc(s.handlePortalMFA)))
	mux.Handle("POST /portal/api/mfa/passkeys/register/begin", s.portalAuth(http.HandlerFunc(s.handlePortalPasskeyRegisterBegin)))
	mux.Handle("POST /portal/api/mfa/passkeys/register/finish", s.portalAuth(http.HandlerFunc(s.handlePortalPasskeyRegisterFinish)))
	mux.Handle("DELETE /portal/api/mfa/passkeys/{id}", s.portalAuth(http.HandlerFunc(s.handlePortalPasskeyRemove)))
	mux.Handle("POST /portal/api/mfa/recovery-codes", s.portalAuth(http.HandlerFunc(s.handlePortalRecoveryCodes)))
	mux.Handle("POST /portal/api/mfa/assert/begin", s.portalAuth(http.HandlerFunc(s.handlePortalAssertBegin)))
	mux.Handle("POST /portal/api/mfa/assert/finish", s.portalAuth(http.HandlerFunc(s.handlePortalAssertFinish)))
	mux.Handle("POST /portal/api/mfa/recover", s.portalAuth(http.HandlerFunc(s.handlePortalRecover)))
	mux.Handle("POST /portal/api/mfa/devices/approve", s.portalAuth(http.HandlerFunc(s.handlePortalDeviceApprove)))
	mux.Handle("GET /portal/api/orgs/{id}/signin-policy", s.portalAuth(http.HandlerFunc(s.handlePortalOrgSigninPolicy)))
	mux.Handle("PUT /portal/api/orgs/{id}/signin-policy", s.portalAuth(http.HandlerFunc(s.handlePortalSetOrgSigninPolicy)))
	mux.Handle("OPTIONS /portal/api/me/orgs", s.rateLimitIP(http.HandlerFunc(s.handleMyOrgsPreflight)))
	// The console's org routes (M6.5, wave 14 lane front-door): create a
	// team, org detail and rename, billing per org (portal_orgs*.go).
	s.mountPortalOrgs(mux)
	s.mountPortalDeletion(mux) // M6.9 / M7a.1: org deletion and the account precheck
	// W9 portal Billing surface: current subscription + plan.
	mux.Handle("GET /portal/api/billing", s.portalAuth(http.HandlerFunc(s.handlePortalBilling)))
	// G2-07/F2 server-initiated checkout: mint a server-set custom_data + nonce.
	mux.Handle("POST /portal/api/billing/checkout", s.portalAuth(http.HandlerFunc(s.handlePortalCheckout)))
	// Wave 17: the Paddle customer portal (invoices, payment method), minted
	// per request for the payer (paddle_portal.go).
	mux.Handle("POST /portal/api/billing/portal-session", s.portalAuth(http.HandlerFunc(s.handlePortalBillingPortalSession)))
	mux.Handle("GET /portal/api/grants", s.portalAuth(http.HandlerFunc(s.handlePortalGrants)))
	// The browser consent screen's own state (F9). Distinct from
	// /portal/api/consents, which reports the NODE-authoritative consent
	// generation and granted purposes the device path records: this pair is the
	// PORTAL-plane preference store. See portalconsent.go's scope note.
	mux.Handle("GET /portal/api/consent", s.portalAuth(http.HandlerFunc(s.handlePortalConsentChoices)))
	mux.Handle("POST /portal/api/consent", s.portalAuth(http.HandlerFunc(s.handlePortalSetConsentChoices)))
	// W6c (D4/D12/R6): the portal Sessions surface — a paginated list of the
	// account's enriched sessions, per-session detail with each result's
	// immutable AI original + append-only revision history, and the portal-plane
	// edit path (source=portal). All READS are session-cookie-auth (CSRF-exempt
	// GET); the correction POST carries the double-submit CSRF like every portal
	// mutation.
	mux.Handle("GET /portal/api/sessions", s.portalAuth(http.HandlerFunc(s.handlePortalSessions)))
	mux.Handle("GET /portal/api/sessions/{id}", s.portalAuth(http.HandlerFunc(s.handlePortalSessionDetail)))
	mux.Handle("POST /portal/api/results/{id}/correction", s.portalAuth(http.HandlerFunc(s.handlePortalResultCorrection)))
	mux.Handle("POST /portal/api/deletion-requests", s.portalAuth(http.HandlerFunc(s.handlePortalDeletionRequest)))
	// W6d (D11): the portal export surface — the deletion flow offers "download
	// your data first". Assembly requires the Doc B §3.2 export reauth/step-up
	// (POST, CSRF-guarded); the list + download are session-authed reads.
	mux.Handle("POST /portal/api/exports", s.portalAuth(http.HandlerFunc(s.handlePortalExportRequest)))
	mux.Handle("GET /portal/api/exports", s.portalAuth(http.HandlerFunc(s.handlePortalExportList)))
	mux.Handle("GET /portal/api/exports/{id}/download", s.portalAuth(http.HandlerFunc(s.handlePortalExportDownload)))

	// The WorkOS account-lifecycle webhook (D18 phase 1). WorkOS calls it, so it
	// is deliberately NOT behind portalAuth (there is no cookie and no CSRF
	// token to present) — its credential is the HMAC over the raw body. It
	// answers 501 until a signing secret is configured.
	//
	// It carries its OWN per-IP bucket (F9), not the shared unauthenticated one:
	// WorkOS delivers from a small set of egress IPs, so a delivery burst on the
	// shared bucket would starve sign-in from those addresses, and conversely a
	// sign-in flood must never be able to make us drop lifecycle revocations.
	mux.Handle("POST /portal/webhooks/workos", s.rateLimitWebhook(http.HandlerFunc(s.handleWorkOSWebhook)))
	// W9 Paddle billing webhook (signature-verified; fail-closed when unconfigured).
	// observePaddleWebhook (metrics.go) counts each delivery and sets the
	// audit source the invalid-signature row limit keys on (auditlimit.go).
	mux.Handle("POST /portal/webhooks/paddle", s.observePaddleWebhook(s.rateLimitWebhook(http.HandlerFunc(s.handlePaddleWebhook))))
	// Usage credits: the portal's own wallet (portal_credits.go), and the
	// partner billing API on a build that has it.
	mountBillingUpstreamFn(s, mux)
	s.mountPortalCredits(mux)

	// The webcloud SPA is the catch-all under /portal/. Go 1.22 ServeMux gives
	// the specific /portal/api/* + /portal/auth/* patterns above precedence, so
	// this only serves UI routes and static assets. StripPrefix maps /portal/ to
	// the embedded dist root (index.html + /assets/*).
	if s.portalSPA != nil {
		mux.Handle("/portal/", http.StripPrefix("/portal", s.portalSPA))
	}

	// The bare origin root (see rootredirect.go). Exact "/" only, so it neither
	// touches nor precedes the /portal/ and /v1/* patterns above: it sends a
	// visitor to /portal/ when the SPA is mounted, else to the marketing base,
	// and registers nothing when neither applies.
	s.mountRootRedirect(mux)

	// The platform OIDC issuer under /oauth2 (M6.2; oidcroutes.go). Mounted
	// only when an issuer is configured.
	s.mountOIDC(mux)

	// No staff route: the staff console (M6.8; staff.go) is served by its own
	// process on its own host through StaffHandler (operator ruling A3), so a
	// customer request can never reach a staff handler, and the customer
	// serve login holds no staff role.

	// R5: the canonical-host fence wraps the WHOLE mux, so every route — present
	// and future — is covered by one decision point rather than per-handler
	// checks that a new route could forget. It is a no-op when neither host is
	// configured. securityHeaders (gap 3.3) wraps OUTSIDE that so the fence's
	// own 421 also carries the browser-defensive headers. The personal-plane
	// retirement switch (retired.go) sits inside the fence, around the mux:
	// a no-op while serving.
	return s.securityHeaders(s.enforceTrustedEdge(s.enforceCanonicalHost(s.retirePersonalPlane(mux))))
}

// --- JSON helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type errorBody struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{Error: msg, Code: code})
}

// healthzSchema is the "schema" slice of GET /healthz's body: the embedded
// migration head this binary was built with, the version actually applied to
// the connected database, and whether the two match. It reuses the exact
// same reads `observer-cloud schema-check` uses (clouddb.MaxEmbeddedVersion +
// clouddb.Version against the same store pool) so the two never disagree —
// one owner of "what schema does this binary expect."
type healthzSchema struct {
	Embedded int  `json:"embedded"`
	Deployed int  `json:"deployed"`
	OK       bool `json:"ok"`
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Pool().Ping(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "db_unreachable", "database unreachable")
		return
	}
	body := map[string]any{"status": "ok"}
	embedded, embErr := clouddb.MaxEmbeddedVersion()
	deployed, depErr := clouddb.Version(r.Context(), s.store.Pool())
	if embErr == nil && depErr == nil {
		body["schema"] = healthzSchema{Embedded: embedded, Deployed: deployed, OK: embedded == deployed}
	} else if s.log != nil {
		// Non-fatal: the DB already answered Ping above, so this is a
		// diagnostics gap, not an outage — the response still reports "ok".
		s.log.Warn("cloudserver/api: healthz schema read failed", "embedded_err", embErr, "deployed_err", depErr)
	}
	// route_default_missing: the features that currently have NO eligible
	// (active, non-plan-pinned) default route — see
	// store.classifyFeatureCoverage's doc comment for why this is report-only,
	// never a reason to answer anything but 200. A momentary gap here is the
	// EXPECTED shape of an in-progress route activation (the Sol runbook), not
	// necessarily an outage, so it rides on the existing "ok" response exactly
	// like the schema drift field above rather than flipping the status.
	if coverage, covErr := s.store.FeatureDefaultCoverage(r.Context()); covErr == nil {
		var missing []string
		for _, c := range coverage {
			if !c.HasDefault {
				missing = append(missing, c.Feature)
			}
		}
		if missing == nil {
			missing = []string{}
		}
		body["route_default_missing"] = missing
	} else if s.log != nil {
		s.log.Warn("cloudserver/api: healthz route coverage read failed", "err", covErr)
	}
	// workos_signin: the startup self-check verdict (T-964), report-only like
	// the two fields above. "misconfigured" means every browser sign-in will
	// fail until the WorkOS key is fixed; it never flips the 200, because the
	// device API keeps working without the browser leg.
	body["workos_signin"] = s.WorkOSSignInCheck()
	writeJSON(w, http.StatusOK, body)
}

// context key for the authenticated principal.
type ctxKey int

const principalKey ctxKey = 0

type principal struct {
	AccountID string
	DeviceID  string
	// TokenID is the api_tokens row the presented bearer resolved to. It is a
	// non-secret identifier (never the token itself), carried so a handler can
	// act on THIS credential — POST /v1/logout revokes exactly this row — without
	// the raw bearer secret being threaded any further than the middleware.
	TokenID    string
	Thumbprint string
}

func principalFrom(ctx context.Context) (principal, bool) {
	p, ok := ctx.Value(principalKey).(principal)
	return p, ok
}
