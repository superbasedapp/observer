package components

// catalog_server.go holds the org-side rows (plan section 3.4). In this plan
// the server offers exactly two coarse images, observer-org:<v> (full, as
// today) and observer-org:<v>-core (org.core plus org.oidc, operator ruling
// Q11 accepted under D-374). A server module is L1 only in the sense "absent
// from the core image"; choosing modules individually on the server is L2
// (config and role). Vendor enterprise API sources (org.vendorapi.*) are
// owned by lane ENTAPI and join this table as their own rows.

// img builds an image column set.
func img(full, core ImageDefault) map[Image]ImageDefault {
	return map[Image]ImageDefault{ImageFull: full, ImageCore: core}
}

func serverRows() []Component {
	// Lane MP-ORG (P6): l1Done rows compile out of the core image with their
	// sbo_omit_ tag (package and module absence proved by the invariant
	// tests) and are inert when deselected; l2Done rows are inert when
	// inactive (route guard plus config mask, internal/orgserver
	// server_components.go) but still compiled into the core image.
	l1Done := lv(l1l2l3, l1l2l3, "")
	l2OfL1 := lv(l2l3, l1l2l3, "P6")
	l2Done := lv(l2l3, l2l3, "")
	return []Component{
		{
			ID: "org.core", Class: ClassCore, Binary: BinaryOrg,
			Title:  "Org server core",
			About:  "API, ingest, rollup, retention, RBAC, local auth, the admin dashboard, budgets, pricing, the update mirror, policy rails, SQLite and PostgreSQL, the local object store and the embedded NATS log.",
			Levels: lv(onlyL0, onlyL0, ""),
			// The neutral hash-chain primitive is shared by the AI gateway's
			// gw_audit chain and Agent Access's audit chain (internal/mcpgw/audit,
			// lane W2-MCPARGS, M49), so it is core: an omit build of either
			// component still links it for the other.
			Packages: []string{
				"internal/hashchain",
				// The AI gateway's pure call-fact and receipt rules
				// (gwreceipts: CallFactsOf, MergeCalls, the receipt document)
				// and the call-facts seam (gwcallfacts) are core (v1.49.0
				// gate fix, lane boundary): rollup, turnjoin, turnstore and
				// sdktraceread serve without the gateway. gwcallfacts.Load
				// answers no calls until org.aigateway's wiring registers
				// gwadmin.LoadCallFacts.
				"internal/orgserver/gwreceipts", "internal/orgserver/gwcallfacts",
			},
			DirectModules: []string{
				"github.com/jackc/pgx/v5", "modernc.org/sqlite", "github.com/nats-io/nats-server/v2", "github.com/nats-io/nats.go",
				"github.com/parquet-go/parquet-go", "github.com/BurntSushi/toml", "github.com/spf13/cobra", "github.com/google/uuid",
				"golang.org/x/sys", "golang.org/x/crypto", "golang.org/x/text", "github.com/tailscale/hujson", "gopkg.in/yaml.v3",
				// internal/policy's network rules normalise hosts with
				// x/net/idna (NET-8, 2026-11-08).
				"golang.org/x/net",
				"github.com/oapi-codegen/runtime", "github.com/coder/websocket", "google.golang.org/grpc", "google.golang.org/protobuf",
				"go.opentelemetry.io/proto/otlp",
				// The neutral self-observability model (internal/selfobs/shape
				// builds OTel attribute values) is core (D-436).
				"go.opentelemetry.io/otel",
				// internal/orgserver/sdkapps (the AI Apps app inventory) uses
				// x/sync (v1.49.0 gate fix).
				"golang.org/x/sync",
				// internal/secscan/osvrecord: checks and repairs the OSV records the
				// organization mirrors, as the node does (L-517).
				"github.com/ossf/osv-schema/bindings/go",
			},
			Surface: Surface{
				Listeners: []Listener{{Proto: "tcp", Addr: ":8443", Auth: "SSO / local sign-in sessions", Trigger: TriggerAutomatic}},
				Egress: []Egress{
					// Lane W2-AUDIT2 (risk R13): each signed audit anchor pushed
					// to storage the organization controls; off until an org
					// admin adds a target, refused on a pooled server until D-32.
					{Host: "<org-added anchor export target>", Purpose: "Pushes each signed audit anchor to storage the organization controls", Gate: "an org admin's enabled anchor export target (single-org; pooled refused until D-32)", Trigger: TriggerOptIn},
					// Budget alert webhooks (lane W2-BUDSCOPE, gap row A16): the
					// evaluator (internal/orgserver/budget) is core.
					{
						Host:    "<admin-configured budget webhook URL>",
						Purpose: "Budget threshold alerts (the 60 s poll's and the AI gateway's settle-time ones), signed with HMAC-SHA256 under a per-URL secret sealed per org; public addresses only on a shared server, no redirect followed, connect and total timeouts, the answer read up to 64 KiB",
						Gate:    "config: a budget with an alert webhook URL; a pooled server sends the settle-time alerts only with [dashboard].budget_settle_webhooks_pooled (off by default)",
						Trigger: TriggerOptIn,
					},
				},
			},
			Stability: StabilityStable,
			Images:    img(ImageIn, ImageIn),
			Note:      "Embedded NATS is part of org.core: it is the default log engine (Q11).",
		},
		{
			ID: "org.oidc", Class: ClassServer, Binary: BinaryOrg,
			Title:  "OIDC sign-in",
			About:  "Authorization-code plus PKCE sign-in with Entra, Okta, Google or a generic OIDC provider.",
			Levels: l2OfL1, HostedIn: []string{"internal/orgserver/auth"},
			Routes:        []string{"/auth/oidc"},
			DirectModules: []string{"github.com/golang-jwt/jwt/v4"},
			Surface:       Surface{Egress: []Egress{{Host: "<configured OIDC issuer>", Purpose: "Discovery, JWKS and token exchange", Gate: "config", Trigger: TriggerOptIn}}},
			Stability:     StabilityStable,
			Images:        img(ImageIn, ImageIn),
		},
		{
			ID: "org.saml", Class: ClassServer, Binary: BinaryOrg,
			Title:  "SAML sign-in",
			About:  "SAML 2.0 service provider sign-in and single logout.",
			Levels: l1Done, HostedIn: []string{"internal/orgserver/auth"},
			Routes:        []string{"/saml"},
			DirectModules: []string{"github.com/crewjam/saml"},
			Surface:       Surface{Egress: []Egress{{Host: "<configured IdP metadata URL>", Purpose: "IdP metadata", Gate: "config", Trigger: TriggerOptIn}}},
			Stability:     StabilityStable,
			Images:        img(ImageIn, ImageOut),
		},
		{
			ID: "org.scim", Class: ClassServer, Binary: BinaryOrg,
			Title:  "SCIM provisioning",
			About:  "SCIM 2.0 user and group provisioning from the identity provider.",
			Levels: l1Done, Packages: []string{"internal/orgserver/scim"},
			Routes:        []string{"/scim"},
			DirectModules: []string{"github.com/elimity-com/scim", "github.com/scim2/filter-parser/v2", "github.com/jackc/pgx/v5"},
			Stability:     StabilityStable,
			Images:        img(ImageIn, ImageOut),
		},
		{
			ID: "org.log.kafka", Class: ClassServer, Binary: BinaryOrg,
			Title:  "Kafka log engine",
			About:  "Kafka as the durable telemetry log instead of embedded NATS.",
			Levels: l1Done, Packages: []string{"internal/telemetrylog/kafkalog"},
			DirectModules: []string{"github.com/twmb/franz-go", "github.com/twmb/franz-go/pkg/kmsg"},
			Surface:       Surface{Egress: []Egress{{Host: "<configured Kafka brokers>", Purpose: "Telemetry log", Gate: "config", Trigger: TriggerOptIn}}},
			Stability:     StabilityPreview,
			Images:        img(ImageOff, ImageOut),
		},
		{
			ID: "org.sor.s3", Class: ClassServer, Binary: BinaryOrg,
			Title:  "S3-compatible storage",
			About:  "Typed Parquet system of record on S3-compatible object storage.",
			Levels: l1Done, HostedIn: []string{"internal/orgserver/telemetry/object"},
			DirectModules: []string{"github.com/minio/minio-go/v7"},
			Surface:       Surface{Egress: []Egress{{Host: "<configured S3 endpoint>", Purpose: "System of record objects", Gate: "config", Trigger: TriggerOptIn}}},
			Stability:     StabilityStable,
			Images:        img(ImagePerDeploy, ImageOut),
		},
		{
			ID: "org.sor.azblob", Class: ClassServer, Binary: BinaryOrg,
			Title:  "Azure Blob storage",
			About:  "Typed Parquet system of record on Azure Blob Storage.",
			Levels: l1Done, HostedIn: []string{"internal/orgserver/telemetry/object"},
			DirectModules: []string{"github.com/Azure/azure-sdk-for-go/sdk/azcore", "github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"},
			Surface:       Surface{Egress: []Egress{{Host: "<configured storage account>", Purpose: "System of record objects", Gate: "config", Trigger: TriggerOptIn}}},
			Stability:     StabilityStable,
			Images:        img(ImagePerDeploy, ImageOut),
		},
		{
			ID: "org.analytics.clickhouse", Class: ClassServer, Binary: BinaryOrg,
			Title: "ClickHouse analytics",
			About: "Optional analytics plane fed from the system of record, over plain HTTP.",
			// L2 (T-686): inactive, the ClickHouse consumer worker is not
			// built, the telemetry bundle and the setup probe never dial it.
			Levels:    l2Done,
			Packages:  []string{"internal/orgserver/telemetry/clickhouse", "internal/orgserver/consumers/clickhouseworker"},
			Surface:   Surface{Egress: []Egress{{Host: "<configured ClickHouse>", Purpose: "Analytics writes and queries", Gate: "config", Trigger: TriggerOptIn}}},
			Stability: StabilityPreview,
			Images:    img(ImageOff, ImageOut),
		},
		{
			ID: "org.opamp", Class: ClassServer, Binary: BinaryOrg,
			Title:  "OpAMP collector management",
			About:  "Manages OpenTelemetry collectors over OpAMP.",
			Levels: l1Done, Packages: []string{"internal/orgserver/opamp"},
			Routes:        []string{"/api/org/opamp", "/v1/opamp"},
			DirectModules: []string{"github.com/open-telemetry/opamp-go", "google.golang.org/protobuf", "github.com/google/uuid"},
			Stability:     StabilityPreview,
			Images:        img(ImageIn, ImageOut),
		},
		{
			ID: "org.planea.gateway", Class: ClassServer, Binary: BinaryOrg,
			Title:  "AI Apps OTLP gateway",
			About:  "OTLP gRPC and HTTP ingest for the AI apps and agents an organization builds, with classification and the span convention.",
			Levels: l1Done,
			Routes: []string{"/api/org/gateway", "/api/agent/sdk-credential"},
			Packages: []string{
				"internal/orgserver/gateway", "internal/orgserver/gateway/convention",
				"internal/orgserver/consumers/otlpapplier",
				// AI Apps OTLP forwarding (lane W2-SPANS): the pure core, its store, the
				// guarded exporter, the durable-log forwarder and the admin routes. They
				// decode records through the gateway's codec, so they leave with it.
				"internal/orgserver/otelforward", "internal/orgserver/otelforward/forwardstore",
				"internal/orgserver/otelforward/exporter", "internal/orgserver/otelforward/consumer",
				"internal/orgserver/otelforward/admin",
				// The AI Apps gateway latency read (lane W2-SPANS).
				"internal/orgserver/obsgwlatency",
			},
			DirectModules: []string{"google.golang.org/grpc", "google.golang.org/protobuf", "go.opentelemetry.io/proto/otlp", "google.golang.org/genproto/googleapis/rpc"},
			Surface: Surface{
				Listeners: []Listener{{Proto: "tcp", Addr: ":4317", Auth: "machine identity credential", Trigger: TriggerOptIn}},
				// AI Apps OTLP forwarding (lane W2-SPANS): dialled through the
				// public-only guarded client, no redirects, bounded time and
				// response (internal/orgserver/otelforward/exporter).
				Egress: []Egress{
					{
						Host:    "<org-configured OTLP endpoint>",
						Purpose: "Forwards the organization's AI Apps spans (SDK and AI gateway spans; metadata only unless the admin chose content and the org's capture level holds it) to an OTLP/HTTP endpoint its admin names, a third party the customer chooses",
						Gate:    "config: an org admin added and enabled a forwarding target; pooled: also the operator switch [gateway.otel_forward] pooled_allowed",
						Trigger: TriggerOptIn,
					},
				},
			},
			Stability: StabilityPreview,
			Images:    img(ImageIn, ImageOut),
			Note:      "Compiled out by -tags sbo_omit_org_planea_gateway (lane MP-L1F): the wiring pairs server_gateway.go, clickhouseworker codec_otlp.go and recovery apply_otlp.go link their _off.go files, leaving the gateway, its span convention and the OTLP applier consumer out. Two packages it once listed are core: internal/orgserver/collector publishes node pushes as well as OTLP batches onto the durable log, and internal/orgserver/gateway/classify is the pure content classifier the insight runtime also uses. Without it the ClickHouse worker parks every OTLP record and a log replay stops at the first OTLP record.",
		},
		{
			ID: "org.aigateway", Class: ClassServer, Binary: BinaryOrg,
			Title: "AI gateway",
			About: "The org AI gateway with budget reservations and the rate card, in process or as the observer-aigateway image.",
			// L1 (lane MP-L1G, ruling D-504): -tags sbo_omit_org_aigateway
			// leaves out the serving gateway, its admin routes and runtime and
			// the Plane B admission wiring. The budget and rate-card projections
			// (internal/orgserver/gwprojection), the rate card types
			// (internal/aigateway/gwcore) and the gw_rate_card writer
			// (gwcore/ratecardstore) are core: budgets, pricing and access
			// grants own them.
			Levels: l1Done,
			Routes: []string{
				"/api/org/ai-gateway",
				// AI gateway wave 3, lane W3-WORKSPACES: the workspace admin
				// routes (internal/orgserver/workspaceadmin).
				"/api/org/workspaces",
				// /api/org/playground: the prompt playground (lane W3-PLAYGROUND,
				// own row), off with the gateway.
				"/api/org/playground",
				// v1.49.1 SandHold phase 3: the hosted-box gateway route's node
				// routes (per-run keys); its admin routes sit under
				// /api/org/ai-gateway (internal/orgserver/sandholdgw).
				"/api/agent/ai-gateway",
			},
			Packages: []string{
				"internal/aigateway", "internal/aigateway/providerext", "internal/aigateway/gwhttp", "internal/aigateway/gwstore",
				// The hosted-box gateway route: per-run keys for agents in
				// SandHold boxes (v1.49.1 SandHold phase 3).
				"internal/orgserver/sandholdgw",
				// The wave-1 extension registry and the /metrics stub (AI
				// gateway competitive build-out, lane W0.5-SEAMS).
				"internal/aigateway/gwext", "internal/aigateway/gwmetrics",
				// The gateway's metadata-only spans (lane W2-SPANS): the pure
				// span core, and its durable-log bridge, whose AI Apps half is
				// compiled out with org.planea.gateway (bridge_off.go). The
				// bridge imports internal/telemetrylog, so it lives under
				// internal/orgserver (ADR-0006, lead ruling L-233).
				"internal/aigateway/gwspans", "internal/orgserver/gwspanslog",
				// The response guard (seam S-2): its wire decoders (lane
				// W1-SGUARD), which aigateway's StreamMarkers imports, and
				// the pure guard core, which gwext's guard extension builds
				// each org's output guard from (lane W2-GUARD-WIRE).
				"internal/streamguard/wire", "internal/streamguard",
				// The admission redaction applied to the forwarded request:
				// the app gate's stash and the S-8 body rewrite (lane
				// W2-GUARD-WIRE), linked only by tagged files.
				"internal/redactbody",
				// internal/hashchain (the neutral hash-chain primitives, lane
				// W1-AUDIT) is no longer listed here: lane W2-AUDIT2's admin
				// audit chain (internal/orgserver/auditatomic/auditchain, server
				// core) imports it, so every org image links it (merge item
				// M49's shared home; W2-MCPARGS moves internal/mcpgw/audit onto
				// it).
				// The per-call receipt HTTP adapter (lane W2-AUDIT2): the
				// admin receipt route and the SDK receipt reader. Its pure
				// core internal/orgserver/gwreceipts is org.core (v1.49.0
				// gate fix): the call-fact rules rollup and turnjoin read.
				"internal/orgserver/gwreceipts/receipthttp",
				// The routing core and its admin routes (lane W1-ROUTE).
				"internal/aigateway/gwroute", "internal/orgserver/gwrouteadmin",
				// The end-user identity core, its JWKS fetcher and hooks, the
				// key identity admin routes and the PostgreSQL revocation feed
				// (lane W2-IDENT).
				"internal/aigateway/gwident", "internal/aigateway/gwidentnet", "internal/orgserver/gwkeyadmin",
				"internal/aigateway/gwcore/keyrevoke/revokefeed",
				// The lease ledger, the admission engine and the limits
				// admin routes (lane W2-LEASE).
				"internal/aigateway/lease", "internal/aigateway/lease/admit", "internal/orgserver/gwlimitsadmin",
				"internal/orgserver/gwlimitsadmin/admitcharge",
				// The response cache core and the embeddings client (lane
				// W2-CACHE) and the cache admin routes (mounted by the wave-2
				// merge step).
				"internal/respcache", "internal/aigateway/gwembed", "internal/orgserver/gwcacheadmin",
				// The external detectors: the pure core, the network side
				// and the store with its admin routes (lane W2-EXTDET).
				"internal/detectors", "internal/detectors/detectorsnet", "internal/orgserver/gwdetectors",
				"internal/orgserver/gwadmin", "internal/orgserver/gwmembers", "internal/orgserver/gwreconcile",
				// The per-key reconcile reads (lane W2-LEDGER, M50 / W1R-15),
				// imported only by the tagged reconcile handlers.
				"internal/orgserver/gwreconcile/keystore",
				"internal/orgserver/planebadmit", "internal/orgserver/gwcostjoin/gwaudit",
				// The pooled AI gateway's listener (lane L2): imported only by
				// tagged files, so an omit build already leaves it out; listed
				// so the omit fence checks it (L-177).
				"internal/orgserver/aigwpooled",
				// Cloud identity for upstreams (lane W2-PROV2, gap row N12):
				// the pure signer and its fixed-host fetchers, imported only by
				// tagged wiring files.
				"internal/aigateway/cloudauth", "internal/aigateway/cloudauth/cloudauthnet",
				// Lane W3-DEPLOY (own rows): the placement routing core (the
				// org's data control requirement and allowed regions, hook
				// H-9) and its admin routes (mounted by the wave 3 merge
				// step). No egress: a placement is a declaration.
				"internal/aigateway/gwplacement", "internal/orgserver/gwplacementadmin",
				// Lane W3-AUTOROUTE: the pure auto-model core gwroute plans
				// the `auto` virtual model with (gap rows E6, E8). Plane B's
				// internal/routing (proxy.routing) is ported, never imported.
				"internal/aigateway/autoroute",
				// Its F5 stretch: the opt-in app-traffic compression core the
				// xlate slot runs (the node's internal/compression is the node
				// component proxy.compression and is never imported).
				"internal/aigateway/gwcompress",
				// Format translation between provider wires for cross-shape
				// attempts (lane W2b-XLATE, gap row E2): the pure translator
				// behind the gateway's per-attempt hooks H-6 and H-7.
				"internal/wiretranslate",
				// The sandbox execution ledger (lane W3-EXECLEDGER, gap row
				// C11): the pure recorder and cost-per-task core, and its store
				// (exec_compute_rate, exec_usage). Linked by the run admin
				// routes and, through its composition root, observer-mcpgw.
				"internal/execledger", "internal/execledger/execstore",
				// The governed HTTP relay (lane W3-HTTPRELAY, own rows): the
				// pure relay core, its public-only dialer and the relay
				// target admin routes (mounted by the W3 merge step,
				// MP-HTTPRELAY-2).
				"internal/httprelay", "internal/httprelay/relaynet", "internal/orgserver/gwrelayadmin",
				// Realtime WebSocket sessions (lane W3-REALTIME, gap row E11):
				// the pure session core and its WebSocket I/O (the one package
				// that imports github.com/coder/websocket, an org.core direct
				// module), reached from gwhttp's realtime path (hook H-8).
				"internal/aigateway/realtime", "internal/aigateway/realtime/realtimenet",
				// Its per-org policy's admin routes (mounted single-org only by
				// the W3 merge step).
				"internal/orgserver/gwrealtimeadmin",
				// AI gateway wave 3, lane W3-WORKSPACES.
				// The pure workspace fence and workspace budget scope core,
				// imported by gwstore's workspace membership store.
				"internal/aigateway/gwworkspace",
				// The workspace admin routes, mounted by the W3 merge.
				"internal/orgserver/workspaceadmin",
				// The org dashboard's prompt playground (lane W3-PLAYGROUND,
				// own rows): its service and routes, the pure core, and the
				// one package that dials (the org's own gateway).
				"internal/orgserver/playground", "internal/orgserver/playground/core", "internal/orgserver/playground/gwcall",
			},
			DirectModules: []string{
				"github.com/google/uuid",
				// gwspanslog builds the OTLP export of the gateway's spans
				// (lane W2-SPANS).
				"go.opentelemetry.io/proto/otlp", "google.golang.org/protobuf",
				// revokefeed listens for key revocations on PostgreSQL
				// LISTEN/NOTIFY (lane W2-IDENT).
				"github.com/jackc/pgx/v5",
				// realtimenet dials and serves realtime WebSocket sessions
				// (lane W3-REALTIME; the module already in go.mod).
				"github.com/coder/websocket",
			},
			// The egress is the hosted provider allow-list (L-172, plan
			// hosted-ai-gateway 3.4, decision 3): on a pooled server an
			// upstream is one of these four kinds at its own host, and the
			// local and custom kinds are refused (ledger HGW-5). A
			// single-org server may also configure a custom or local
			// upstream, the last row.
			Surface: Surface{Egress: []Egress{
				{Host: "api.openai.com", Purpose: "Forwards gateway requests to OpenAI (upstream kind openai_compatible)", Gate: "config; pooled: org.aigateway on for the org and an upstream its admin added", Trigger: TriggerOptIn},
				{Host: "api.anthropic.com", Purpose: "Forwards gateway requests to Anthropic (upstream kind anthropic)", Gate: "config; pooled: org.aigateway on for the org and an upstream its admin added", Trigger: TriggerOptIn},
				{Host: "openrouter.ai", Purpose: "Forwards gateway requests to OpenRouter (upstream kind openrouter)", Gate: "config; pooled: org.aigateway on for the org and an upstream its admin added", Trigger: TriggerOptIn},
				{Host: "<resource>.openai.azure.com", Purpose: "Forwards gateway requests to Azure OpenAI (upstream kind azure_openai)", Gate: "config; pooled: org.aigateway on for the org and an upstream its admin added", Trigger: TriggerOptIn},
				{Host: "<configured upstream>", Purpose: "Forwards gateway requests to a custom or local upstream (single-org servers only; refused on a pooled server)", Gate: "config", Trigger: TriggerOptIn},
				// Realtime sessions (lane W3-REALTIME): the org's own upstream's
				// realtime WebSocket endpoint, dialled through gwhttp's guarded
				// client pool; no new host class.
				{Host: "<the org's own gateway upstream>", Purpose: "Relays a realtime WebSocket session (text, audio and control events) to the org's own upstream's realtime endpoint, metered one reservation per response; single-org servers only (a pooled server answers realtime_disabled)", Gate: "config: an org admin sets the org's realtime policy enabled (gw_realtime_policy, off by default); single-org only", Trigger: TriggerOptIn},
				// The response cache's embeddings calls (lane W2-CACHE, E-1):
				// the same org upstreams, never a new host.
				{Host: "<the org's own gateway upstream>", Purpose: "Asks the org's own upstream for an embedding of a request's text (the response cache's semantic tier); off unless the server enables it and an org admin sets an exact_semantic policy", Gate: "config: [aigateway.response_cache] enabled and semantic, and an org policy in mode exact_semantic", Trigger: TriggerOptIn},
				// The app admission gate's judge (hosted AI gateway lane
				// L6): the org's own provider tagged admission_judge, dialed
				// through internal/orgserver/llmprovider. On a pooled server
				// that client reaches public addresses only, and a loopback
				// base URL or allow_private_network is refused at save.
				// An app key's IdP key set (lane W2-IDENT, decision D-32):
				// the JWKS URL the org admin enters, fetched through the
				// public-only dialer with no redirects, a size cap and
				// timeouts (internal/aigateway/gwidentnet). Off for every key
				// until an admin sets verify or strict; refused on a pooled
				// server until the operator decides D-32.
				{Host: "<app key's IdP JWKS URL>", Purpose: "Reads the public keys of the identity provider an app key's end-user tokens are signed by, to verify those tokens; a GET with no request content and no end-user identity", Gate: "config: an admin sets an app key's identity mode to verify or strict (single-org servers; a pooled server refuses it until decision D-32)", Trigger: TriggerOptIn},
				{Host: "<org admission_judge provider>", Purpose: "Asks the org's own admission judge (its model provider tagged admission_judge) about an app key's request, under the org's published admission.input policy; a pooled server dials public addresses only", Gate: "config: a published admission.input policy with a judged criterion and a provider tagged admission_judge", Trigger: TriggerOptIn},
				// Cloud identity for upstreams (lane W2-PROV2, gap row N12):
				// an upstream whose sealed credential is an identity
				// descriptor mints a short-lived credential at a fixed host
				// (internal/aigateway/cloudauth/cloudauthnet). The metadata
				// lane is self-hosted only: a pooled server never builds it
				// and refuses every mode that borrows the host's identity.
				{Host: "sts.<region>.amazonaws.com", Purpose: "Mints temporary AWS credentials (STS AssumeRole, with the org's external id on a pooled server) for a Bedrock upstream whose credential is an identity descriptor", Gate: "config: an upstream with an aws_assume_role identity descriptor", Trigger: TriggerOptIn},
				{Host: "login.microsoftonline.com", Purpose: "Trades a platform client assertion for an Azure AD token (azure_federated); needs a platform principal, which no server wires by default", Gate: "config: an upstream with an azure_federated identity descriptor and an operator-supplied platform principal", Trigger: TriggerOptIn},
				{Host: "sts.googleapis.com", Purpose: "GCP workload identity federation token exchange (gcp_workload_identity); needs a platform principal, which no server wires by default", Gate: "config: an upstream with a gcp_workload_identity identity descriptor and an operator-supplied platform principal", Trigger: TriggerOptIn},
				{Host: "iamcredentials.googleapis.com", Purpose: "Impersonates the descriptor's service account with the federated token (generateAccessToken)", Gate: "config: a gcp_workload_identity descriptor naming a service_account_email", Trigger: TriggerOptIn},
				{Host: "169.254.169.254", Purpose: "Self-hosted only: the host's own AWS instance role (IMDSv2), Azure managed identity or GCP metadata.google.internal token, over a dialer that reaches this one address; never built on a pooled server", Gate: "config: an upstream with an aws_instance_role, aws_assume_role source instance, azure_managed_identity or gcp_metadata descriptor on a self-hosted server", Trigger: TriggerOptIn},
				// The prompt playground's runs (lane W3-PLAYGROUND, own row):
				// the org's OWN gateway, never a customer URL.
				{Host: "<the org's own AI gateway>", Purpose: "A prompt playground run (or a playground eval run's generation) is a real gateway call with the playground's server-held app key: loopback on a single-org server, the deployment's private network ([playground] gateway_urls) on a pooled one; no proxy, no redirects, timeouts and a relay cap", Gate: "an org admin turns the playground on (org_playground_key, off by default) and a member runs it", Trigger: TriggerOptIn},
				// The external detectors (lane W2-EXTDET, review F-15,
				// decision D-32): each sends the request text it examines
				// to the recipient named here, off until an org admin turns
				// the detector on and acknowledges that.
				{Host: "bedrock-runtime.<region>.amazonaws.com", Purpose: "Sends the request text an external detector examines to Amazon Web Services (Bedrock ApplyGuardrail, SigV4 with the org's own sealed AWS key)", Gate: "an org admin enabled a Bedrock guardrail detector and acknowledged that request content goes to Amazon Web Services; or ran its test-connection with a fixed sample", Trigger: TriggerOptIn},
				{Host: "api.openai.com", Purpose: "Sends the request text an external detector examines to OpenAI (the moderation endpoint, with the org's own sealed key)", Gate: "an org admin enabled an OpenAI moderation detector and acknowledged that request content goes to OpenAI; or ran its test-connection with a fixed sample", Trigger: TriggerOptIn},
				{Host: "<admin-configured detector URL>", Purpose: "Sends the request text an external detector examines to the URL an org admin typed (an Azure AI Content Safety or Azure AI Language resource endpoint, a detector webhook or a custom hook): public addresses only through the public-only dialer, no redirects, connect and total timeouts and a response-size cap", Gate: "an org admin enabled the detector and acknowledged that request content goes to that recipient; or ran its test-connection with a fixed sample", Trigger: TriggerOptIn},
				// The governed HTTP relay (lane W3-HTTPRELAY, review F-15,
				// decision D-32): a call on the relay path goes to the
				// target the org admin named, with its content and the org's
				// credential for that service.
				{Host: "<admin-configured relay target>", Purpose: "Relays an agent's or app's HTTP/API call (its body and allow-listed headers) to the https URL an org admin configured as a relay target, with the org's own sealed credential for that service: through the public-only dialer, no redirects, connect and total timeouts and a response-size cap; each call is priced, booked on the org's budgets and audited as metadata", Gate: "an org admin added the relay target and turned it on, acknowledging that request content and the org's credential go to that third party (single-org servers; a pooled server refuses it until decision D-32)", Trigger: TriggerOptIn},
			}},
			Stability: StabilityPreview,
			Images:    img(ImageOff, ImageOut),
			Note:      "Compiled out by -tags sbo_omit_org_aigateway (lane MP-L1G). Without it the budget caps and the rate card are still projected into gw_budget_cap and gw_rate_card (a standalone observer-aigateway reads them), the assistant's gateway tools refuse with the state, and a break-glass approval fails loudly because there is no upstream registry to seal from.",
		},
		{
			ID: "org.agentaccess", Class: ClassServer, Binary: BinaryOrg,
			Title: "Agent Access",
			About: "The control half of agent identity and the governed MCP gateway: admin, STS client, vault and audit. The data plane ships as the observer-mcpgw image.",
			// L1 (lanes MP-L1F, MP-L1G): -tags sbo_omit_org_agentaccess links
			// the _off.go halves of the wiring pairs (server boot and routes,
			// push MCP discovery, the relay ingest, the cmd verbs) and leaves
			// the tools.mcp_access compiler unregistered (policyfam's linked
			// family seam). The strict-class vocabulary the config validates
			// is core (internal/mcpaccess/strictvocab).
			Levels: l1Done,
			Routes: []string{"/api/org/agent-access", "/api/agent/agent-access", "/oauth2/authorize", "/oauth2/consent", "/connect"},
			Packages: []string{
				"internal/mcpgw/vault", "internal/mcpgw/vaultstore", "internal/mcpgw/audit", "internal/mcpgw/auditlease",
				"internal/mcpgw/sts", "internal/mcpgw/pdp", "internal/mcpgw/mcpgwstore", "internal/mcpgw/auditwriter",
				"internal/mcpgw/regstore", "internal/mcpgw/truststore", "internal/mcpgw/approvalstore", "internal/mcpgw/gwhttp",
				"internal/mcpgw/oauthstore", "internal/mcpgw/stswire", "internal/orgserver/agentaccesspurge",
				"internal/orgserver/agentaccessalert", "internal/orgserver/agentaccessdiag", "internal/orgserver/agentaccesswire",
				"internal/orgserver/agentaccessreapply", "internal/orgserver/mcpgwadmin", "internal/orgserver/mcpregistry",
				"internal/mcpaccess", "internal/mcpaccess/cedar", "internal/policyfam/mcpaccess", "internal/agentid/idstore", "internal/agentid/keyprovider",
				// Lane W3-CODEMODE (wave 3, gap row C7): the pure OpenAPI-to-MCP
				// converter and its network half (the admin's one-time fetch
				// through mcpregistry; observer-mcpgw's bridge calls). The
				// hosted stdio supervisor (internal/mcpgw/stdiohost) is linked
				// only by observer-mcpgw, so it is disclosed in Surface below,
				// not listed here (TestComponentsPackagesInClosure checks the
				// org binary).
				"internal/mcpgw/openapimcp", "internal/mcpgw/openapimcp/openapibridge",
			},
			Surface: Surface{
				// Lane W3-CODEMODE: observer-mcpgw's bridge role, default off and
				// started only when an enabled hosted-stdio row (with
				// [agent_access.hosted_stdio] enabled on a single-tenant
				// server) or an OpenAPI source exists.
				Listeners: []Listener{
					{Proto: "tcp", Addr: "127.0.0.1:<ephemeral> (one per bridged server)", Loopback: true, Auth: "a per-listener secret generated at bind, sent only by the hop (header x-sbo-bridge-secret, compared in constant time; any other request answers 401); reached only through the hop and its egress allow entry for that server", Trigger: TriggerOptIn},
					// Lane W3-CODEMODE: code mode's per-execution tool channel
					// (internal/sandboxexec/local), bound only while an
					// execute_code call runs and [agent_access.code_mode] is on.
					{Proto: "unix", Addr: "<code mode run dir>/output/tools.sock (one per execution)", Loopback: true, Auth: "owner-only (0600 in a 0700 directory), per-execution keyed frames", ConfigKey: "agent_access.code_mode.enabled", Trigger: TriggerOptIn},
				},
				Egress: []Egress{
					{
						Host:    "<admin-named OpenAPI document URL>",
						Purpose: "Fetches an OpenAPI document once, on the admin's action, through the SSRF-guarded mcpegress client under the server's own policy (public only unless allow_private_network; never link-local or metadata; no redirect; timeouts; 2 MiB)",
						Gate:    "an org admin's fetch of an openapi server's source (refused on a pooled server, plan decision D-32)",
						Trigger: TriggerUserTriggered,
					},
					{
						Host:    "<admin-stored OpenAPI base URL>",
						Purpose: "One request per governed tools/call to an OpenAPI server, from observer-mcpgw's bridge role, through the same guarded client (no redirect; connect and total timeouts; a 1 MiB response cap); a third party the customer chooses",
						Gate:    "[agent_access].enabled and an mcp_openapi_source row (refused on a pooled server, D-32)",
						Trigger: TriggerOptIn,
					},
				},
				Processes: []string{
					"the hosted stdio MCP server an org admin registered (an absolute program already on the server; started by observer-mcpgw's bridge role inside bwrap: no network, a read-only root, one writable directory)",
					"bwrap (the one-shot isolation profile every hosted stdio process runs in)",
					// Lane W3-CODEMODE: code mode (internal/sandboxexec/local).
					"bwrap and the configured Python interpreter (python3; MCP code mode's one-shot executions in observer-mcpgw: no network, a read-only root and project, one writable output directory; only while [agent_access.code_mode] is enabled)",
				},
			},
			// The audit writer's OTLP span sink (otlp_sdk.go) is built only by
			// observer-mcpgw; in observer-org the writer needs no exporter, so
			// org.selfobs is no longer required compiled (lane MP-L1F).
			DirectModules: []string{"cel.dev/cel-go", "go.opentelemetry.io/otel", "go.opentelemetry.io/otel/sdk", "go.opentelemetry.io/otel/trace", "golang.org/x/crypto", "github.com/google/uuid"},
			Stability:     StabilityPreview,
			Images:        img(ImageOff, ImageOut),
			Note:          "Off by default and inert when off in every deployment shape. Without it (-tags sbo_omit_org_agentaccess) a node push is still accepted by member key: its MCP relay rows are dropped with a counted, logged reason, never a 400 (ruling D-504), and a tools.mcp_access policy publish is refused because its compiler is not in the image.",
		},
		{
			// The org-hosted OpenShell gateway (tracker F-019,
			// docs/plans/openshell/build/g1-design.md, lane G2): the issuer,
			// device approval and grants, the mint, the box ledger and the
			// internal decision API the front calls. -tags
			// sbo_omit_org_openshell links server_openshell_off.go (no route,
			// no listener, an enabled config refuses the boot) and the cmd
			// verbs' off half. Lane G3 adds the validating front, the gateway
			// client and the sync, and the OpenShell Go SDK they link (the
			// tagged module's generated package, W9) as DirectModules.
			ID: "org.openshell", Class: ClassServer, Binary: BinaryOrg,
			Title:  "OpenShell (org-hosted)",
			About:  "The org-hosted OpenShell gateway: the token issuer, per-machine sign-in grants, the run-token mint, the box ledger, the validating front, the gateway sync with its reaper, drain and collect, and the admin surfaces.",
			Levels: l1Done,
			Routes: []string{"/api/agent/sandbox/openshell", "/sandbox/openshell", "/sandbox-idp", "/api/org/openshell"},
			Packages: []string{
				"internal/orgserver/openshellctl", "internal/orgserver/openshellidp", "internal/orgserver/openshellfront",
				"internal/orgserver/openshellgw", "internal/orgserver/openshellgw/gwclient",
			},
			DirectModules: []string{"github.com/NVIDIA/OpenShell/sdk/go", "google.golang.org/grpc", "google.golang.org/protobuf", "gopkg.in/yaml.v3"},
			Stability:     StabilityPreview,
			Images:        img(ImageOff, ImageOut),
			Note:          "Off by default ([openshell].enabled in the server config) and inert when off: no route, no listener, no goroutine. Without it (-tags sbo_omit_org_openshell) its routes answer not_in_image and a config that enables it refuses the boot.",
		},
		{
			// The managed sandbox pull's org half (sandbox plan v2 section
			// 8.2, lane SBX-P1C): the authoring API under /api/org/sandbox
			// and the node's signed pull GET /api/agent/sandbox. A row of its
			// own since wave 17 lane pooled-sandbox (plan 07), so the
			// availability envelope and the entitlements catalog can switch
			// it per org on a pooled host; before, its routes were core and
			// could not be refused. In both images and stable, so a single-org
			// server and the pooled floor serve it exactly as before. The
			// longer /api/agent/sandbox/openshell prefix stays org.openshell's.
			ID: "org.sandbox", Class: ClassServer, Binary: BinaryOrg,
			Title:     "Managed sandboxes (org)",
			About:     "The org half of managed sandboxed terminals: the admin's managed sandbox settings and per-node overrides, the fleet's seccomp and egress-refusal posture, and the signed managed pull that delivers the settings to managed nodes holding enforce.sandbox.",
			Levels:    l2Done,
			Routes:    []string{"/api/org/sandbox", "/api/agent/sandbox"},
			Packages:  []string{"internal/orgserver/sandboxmanaged"},
			Stability: StabilityStable,
			Reach:     ReachOf(StabilityStable),
			Images:    img(ImageIn, ImageIn),
			Note:      "Inert until the org's super admin publishes a body: an org that never authors one serves its nodes nothing (the pull's 404 not_supported). On a pooled host staff switch it per org with the availability envelope (reach off, named or cohort); every plan includes it.",
		},
		{
			// SandHold sandbox nodes (v1.49.1 lane SH-P3): joining a node,
			// its targets, the placement policy and the compute-time read.
			// The code is linked with Agent Access (its requests sign with
			// that key ring), so the row follows org.agentaccess's image
			// cells. A row of its own so a pooled host switches it per
			// tenant: preview reach, off in pooled until staff name the org
			// through the availability envelope; a tenant then attaches to
			// the node the host's platform organization joined
			// ([platform] sandhold_org). The longer prefixes win over
			// org.sandbox's /api/org/sandbox.
			ID: "org.sandbox.sandhold", Class: ClassServer, Binary: BinaryOrg,
			Title:         "SandHold sandbox nodes (org)",
			About:         "Sandbox nodes the organization joins (or, on a hosted server, attaches to): their targets, the placement policy, members who may use them and the compute time each node reports.",
			Levels:        l2Done,
			Routes:        []string{"/api/org/sandbox/nodes", "/api/org/sandbox/members", "/api/org/sandbox/usage"},
			Packages:      []string{"internal/orgserver/sandboxnode"},
			DirectModules: []string{"github.com/google/uuid"},
			Ledger:        []string{"SANDHOLD-POOLED-1"},
			Stability:     StabilityPreview,
			Reach:         ReachOf(StabilityPreview),
			Images:        img(ImageOff, ImageOut),
			Note:          "Linked with Agent Access (without it, -tags sbo_omit_org_agentaccess, the routes answer not in this image). On a single-org or dedicated server it is on whenever Agent Access is; on a pooled host it is off for every organization until staff name it in the availability envelope. Every plan includes it.",
		},
		{
			// Security pillar Phase E (security plan 4.2, lane SEC-E): "off
			// until configured". E1 builds the server half of the
			// security.scanning family compiler (its pair file
			// internal/policyfam/family_securityscanning.go) and the
			// GET /api/agent/security managed pull's body provider and admin
			// API, mounted only while [security].enabled. Ingest, fleet views,
			// alerts and exports join in the later E lanes. Baselines, people,
			// dedupe-key and switch joined the routes in wave 17 (lane
			// pooled-security): before, they were core-owned, so the
			// availability envelope and the entitlements could not turn them
			// off for an organization with the rest of the module.
			ID: "org.security", Class: ClassServer, Binary: BinaryOrg,
			Title:     "Code security (org)",
			About:     "The org half of the Code security module: the security.scanning floors family and the enforce.security managed pull that switches security parts on for managed nodes.",
			Levels:    l1Done,
			Routes:    []string{"/api/org/security/managed", "/api/org/security/manifests", "/api/org/security/findings", "/api/org/security/rollup", "/api/org/security/coverage", "/api/org/security/exceptions", "/api/org/security/settings", "/api/org/security/export", "/api/org/security/baselines", "/api/org/security/people", "/api/org/security/dedupe-key", "/api/org/security/switch"},
			Packages:  []string{"internal/orgserver/secmanaged", "internal/orgserver/secmanifests", "internal/policyfam/securityscanning", "internal/orgserver/secorg"},
			Ledger:    []string{"SECP-10"},
			Stability: StabilityPreview,
			Images:    img(ImageOff, ImageOut),
			Note:      "Off by default ([security].enabled in the server config). Without it, or in an image built with -tags sbo_omit_org_security, GET /api/agent/security answers the managed-pull kit's 404 not_supported (a node keeps its own values and never clears on it) and a security.scanning publish is refused because its compiler is not in the image.",
		},
		{
			// Security pillar Phase E (security plan 4.2 and 8.3, lane
			// SEC-E4): "off until configured", the org server's first
			// outbound lookup lane. [security.relay].enabled mounts
			// POST /api/agent/security/lookup, the agent content route
			// /api/agent/security/content/ and the admin API
			// /api/org/security/relay; the org's super admin then picks the
			// mode (off, relay or mirror). Its declared egress is the server
			// lane org.security.relay (tests/invariant/server_egress_lanes_test.go):
			// the exact hosts of internal/secfeed/online, only in relay mode
			// and for `observer-org security mirror sync` (and its opt-in
			// scheduled run, [security.relay].mirror_sync_interval). Lane
			// RM-3 adds the SuperBased package lookup's shards: the agent
			// shard route /api/agent/security/shards/ (served to a managed
			// node whose org's signed security policy sets package_lookup =
			// org_mirror) and the server lane org.security.shards
			// (shards.superbased.app, `observer-org security mirror shards
			// sync`, scheduled only with [security.relay].mirror_shards).
			ID: "org.security.relay", Class: ClassServer, Binary: BinaryOrg,
			Title:         "Code security relay and mirror",
			About:         "Answers managed nodes' online package checks (relay mode, querying the public sources on their behalf) or from the org's imported mirror (mirror mode, air-gapped), and serves the mirrored security content, including the superbased package lookup's advisory shards.",
			Levels:        l1Done,
			Routes:        []string{"/api/agent/security/lookup", "/api/agent/security/content", "/api/agent/security/shards", "/api/org/security/relay"},
			Packages:      []string{"internal/orgserver/secrelay", "internal/secfeed", "internal/secfeed/online", "internal/secscan/osvshard/shardnet"},
			DirectModules: []string{"golang.org/x/mod", "golang.org/x/sys", "github.com/BurntSushi/toml", "gopkg.in/yaml.v3"},
			Requires:      []string{"org.security"},
			Surface: Surface{Egress: []Egress{
				{Host: "api.osv.dev, the public package registries, superbased.app", Purpose: "Relayed package checks and mirror sync", Gate: "config: [security.relay].enabled, or the super admin's switch on the org dashboard's Code security relay card; the scheduled mirror sync also needs [security.relay].mirror_sync_interval or the dashboard's schedule (default off); the dashboard's Sync now runs it by hand", Trigger: TriggerOptIn},
				{Host: "shards.superbased.app", Purpose: "Mirror the package lookup's advisory shards for managed nodes", Gate: "config: [security.relay].enabled or the dashboard switch; `observer-org security mirror shards sync` or the dashboard's Sync now with the shards ticked, or the scheduled sync with [security.relay].mirror_shards = true or the dashboard's schedule with the shards (default off)", Trigger: TriggerOptIn},
			}},
			Ledger:    []string{"SECP-26"},
			Stability: StabilityPreview,
			Images:    img(ImageOff, ImageOut),
			Note:      "Off by default. On a self-hosted server the super admin turns it on from the org dashboard (the Code security relay card, no file edit or restart), or the server config sets [security.relay].enabled; then the super admin chooses a relay mode. Without it, or in an image built with -tags sbo_omit_org_security_relay, the lookup and content routes answer 404 not_supported and a managed node keeps showing online_unknown or not scanned, never a public fallback (X19).",
		},
		{
			// Security pillar Phase F2 (security plan 4.2, 7.9 F2 and 7.10,
			// lane SEC-F2B): "off until configured". [security.ci].enabled
			// (with [security].enabled) mounts the node key enrolment route
			// POST /api/agent/security/change-key, the two CI routes behind a
			// CI credential (an ingest credential of the Plane A machine
			// identity tables scoped to ci:verify) and the admin API of the
			// web2 Change records page, and hands secorg the ingest step that
			// countersigns each change record and keeps the replay store. No
			// egress: the CI job fetches from the server, the server reaches
			// nothing.
			ID: "org.security.ci", Class: ClassServer, Binary: BinaryOrg,
			Title:     "Code security CI check and change records",
			About:     "Certifies managed nodes' change-record keys, countersigns each AI change record the org receives, keeps the replay store and the revocation list, and serves the signed CI policy, the change record lookup and pinned drivers from the security mirror to a CI job holding a CI credential.",
			Levels:    l1Done,
			Routes:    []string{"/api/agent/security/change-key", "/api/ci/security/policy", "/api/ci/security/change-records", "/api/ci/security/content", "/api/org/security/change-records", "/api/org/security/change-keys", "/api/org/security/ci"},
			Packages:  []string{"internal/orgserver/secci"},
			Requires:  []string{"org.security"},
			Ledger:    []string{"SECP-31", "SECP-32"},
			Stability: StabilityPreview,
			Images:    img(ImageOff, ImageOut),
			Note:      "Off by default ([security.ci].enabled in the server config, with [security].enabled). Without it, or in an image built with -tags sbo_omit_org_security_ci, the enrolment and CI routes answer 404 not_supported, web2's Change records page says the check is off (and is hidden from the sidebar in an image without the component) and change records are stored exactly as before (no countersign, no replay store).",
		},
		{
			// Lane GATES-SEC (security plan 4.2 and 7.9 "Later (Q16)", gap
			// G5, operator ruling P-129): the org's own GitHub App, posting a
			// superbased/security commit status from the uploaded CI results.
			// It only adds a check: no other check, status, branch protection
			// or ruleset is touched. Off until [security.githubapp].enabled
			// (with [security].enabled and [security.ci].enabled), and posts
			// nothing until a second, different admin approved its connection.
			ID: "org.security.githubapp", Class: ClassServer, Binary: BinaryOrg,
			Title:    "GitHub App commit status",
			About:    "Takes the CI verify results the workflow's separate upload job sends under the CI credential and a GitHub Actions OIDC token of the policy repository's workflow (the token binds the repository, the commit and the run attempt) and, through the org's own GitHub App (four-eyes approved), posts one superbased/security commit status per result: pass success, fail failure, no verdict error. Polls the result table; no webhook receiver.",
			Levels:   l1Done,
			Routes:   []string{"/api/ci/security/results", "/api/org/security/githubapp"},
			Packages: []string{"internal/orgserver/secghapp", "internal/orgserver/secghapp/ghapi"},
			Requires: []string{"org.security.ci"},
			Surface: Surface{Egress: []Egress{{
				Host: "api.github.com", Purpose: "mint an installation token, list the installation's repositories and post the superbased/security commit status",
				Gate: "config: [security.githubapp].enabled, and a connection two different admins approved", Trigger: TriggerOptIn,
			}, {
				Host: "token.actions.githubusercontent.com", Purpose: "read GitHub Actions' published OIDC key set (cached an hour) to check a CI result upload's token",
				Gate: "config: [security.githubapp].enabled, on a CI result upload", Trigger: TriggerOptIn,
			}}},
			Ledger:    []string{"SECP-35"},
			Stability: StabilityPreview,
			Images:    img(ImageOff, ImageOut),
			Note:      "Off by default ([security.githubapp].enabled, with [security].enabled and [security.ci].enabled). Without it, or in an image built with -tags sbo_omit_org_security_githubapp, the result upload and the App routes answer 404 not_supported and nothing reaches GitHub.",
		},
		{
			ID: "org.assistant", Class: ClassServer, Binary: BinaryOrg,
			Title:         "Admin assistant",
			About:         "The admin chat assistant, its closed tool table and judge warm-up, calling a configured model provider.",
			Levels:        l2Done,
			Routes:        []string{"/api/org/chat"},
			Packages:      []string{"internal/orgserver/chat", "internal/orgserver/judgewarm"},
			DirectModules: []string{"github.com/google/uuid"},
			Surface:       Surface{Egress: []Egress{{Host: "<configured model provider>", Purpose: "Assistant completions", Gate: "config", Trigger: TriggerOptIn}}},
			Stability:     StabilityPreview,
			Images:        img(ImageIn, ImageOut),
		},
		{
			ID: "org.harness", Class: ClassServer, Binary: BinaryHarness,
			Title:     "Insight harness",
			About:     "External insight agents run by the separate harness-gateway image.",
			Levels:    lv(noLevels(), []Level{L1}, "P6"),
			Stability: StabilityPreview,
			Images:    img(ImageSeparate, ImageOut),
		},
		pollerRow("org.pollers.cc", "Claude Code analytics poller", "Polls the Claude Code Analytics API for org usage.", "internal/orgserver/ccanalytics"),
		pollerRow("org.pollers.codex", "Codex analytics poller", "Polls the OpenAI Codex org analytics surfaces.", "internal/orgserver/codexanalytics"),
		pollerRow("org.pollers.cursor", "Cursor admin poller", "Polls the Cursor admin API.", "internal/orgserver/cursoradminpoll", "internal/orgserver/cursoradmin"),
		pollerRow("org.pollers.copilot", "Copilot analytics poller", "Polls GitHub Copilot engagement, seats and billing.", "internal/orgserver/copilotanalytics"),
		pollerRow("org.pollers.m365", "M365 Copilot analytics poller", "Polls Microsoft 365 Copilot usage through an Entra app.", "internal/orgserver/m365copilotanalytics"),
		pollerRow("org.pollers.cortex", "Snowflake Cortex Code usage poller", "Reads the Cortex Code usage views in the customer's Snowflake account over the SQL API.", "internal/orgserver/cortexanalytics"),
		pollerRow("org.pollers.kimchi", "Cast AI usage poller (Kimchi)", "Polls the Cast AI billing model usage report (org-wide, Kimchi among it).", "internal/orgserver/kimchianalytics"),
		{
			// Wave 17 lane pooled-integrations: the catalog capability of the
			// Integrations and vendor-exports admin surfaces, so staff can open
			// or close them per platform (availability envelope, host deny
			// list). In the full image and active by default in single mode,
			// so a full-image server is unchanged; out of the core image like
			// every module but org.core and org.oidc (Q11), so a core-image
			// server no longer serves these pages (wave 17 handback, for the
			// lead). Its route guard (L2) is the switch;
			// the vendor runner and the legacy pollers keep their own config
			// switches ([vendor_connections], the pollers' rows).
			ID: "org.vendorconn", Class: ClassServer, Binary: BinaryOrg,
			Title:     "Vendor connections",
			About:     "The Integrations and Vendor exports admin pages: vendor API accounts, sealed credentials, connections, spend comparisons and approvals, control-write proposals and the vendor feed settings.",
			Levels:    l2Done,
			Routes:    []string{"/api/org/integrations", "/api/org/vendor-exports"},
			Reach:     ReachOf(StabilityPreview),
			Stability: StabilityPreview,
			Images:    img(ImageIn, ImageOut),
		},
		{
			ID: "org.email", Class: ClassServer, Binary: BinaryOrg,
			Title: "Org email",
			About: "Sends org notification email over a configured SMTP server.",
			// L2 (T-686): the [email] switch is masked off when inactive.
			Levels:    l2Done,
			Packages:  []string{"internal/orgserver/orgnotify"},
			Surface:   Surface{Egress: []Egress{{Host: "<configured SMTP server>", Purpose: "Email delivery", Gate: "config", Trigger: TriggerOptIn}}},
			Stability: StabilityStable,
			Images:    img(ImageOff, ImageOut),
		},
		{
			ID: "org.digest", Class: ClassServer, Binary: BinaryOrg,
			Title: "Org digest",
			About: "The periodic org digest, delivered by org email.",
			// L2 (T-686): the [digest] switch is masked off when inactive.
			Levels:    l2Done,
			Packages:  []string{"internal/orgserver/digest"},
			Requires:  []string{"org.email"},
			Stability: StabilityStable,
			Images:    img(ImageOff, ImageOut),
		},
		{
			ID: "org.pricing-feed", Class: ClassServer, Binary: BinaryOrg,
			Title:     "Org pricing feed",
			About:     "Fetches the model price table from superbased.app for the org's pricing rail.",
			Levels:    l2Done,
			Routes:    []string{"/api/org/pricing/feed"},
			Packages:  []string{"internal/orgserver/pricingfeed"},
			Surface:   Surface{Egress: []Egress{{Host: "superbased.app", Purpose: "Model price table refresh", Gate: "default on", Trigger: TriggerAutomatic}}},
			Stability: StabilityStable,
			Images:    img(ImageIn, ImageOut),
		},
		{
			ID: "org.selfobs", Class: ClassServer, Binary: BinaryOrg,
			Title: "Org self-observability",
			About: "Exports the org server's own telemetry through the OpenTelemetry SDK.",
			// L2 (T-686): inactive, the sink is never wired (no service
			// account, no credential, no export). L1 (lane MP-L1F): -tags
			// sbo_omit_org_selfobs links selfobs_wire_off.go and the audit
			// writer's otlp_sdk_off.go, leaving the sink, the exporter and the
			// OpenTelemetry SDK out.
			Levels: l1Done,
			// The neutral self-observability model (selfobs run, keys, shape)
			// and the emit.Sink contract are core in every binary (D-436); this
			// component is the OTLP/HTTP sink and the exporter it builds.
			Packages: []string{
				"internal/selfobs/emit/otelsink",
				"internal/exporter/otel",
			},
			DirectModules: []string{"go.opentelemetry.io/otel", "go.opentelemetry.io/otel/sdk", "go.opentelemetry.io/otel/trace", "go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"},
			Surface:       Surface{Egress: []Egress{{Host: "<configured OTLP endpoint>", Purpose: "Self telemetry", Gate: "config", Trigger: TriggerOptIn}}},
			Stability:     StabilityPreview,
			Images:        img(ImageOff, ImageOut),
		},
		{
			ID: "org.deploy-planner", Class: ClassServer, Binary: BinaryOrg,
			Title: "Deploy planner",
			About: "The deployment catalog, sizing and plan rendering, the deploy bundle export with its chart and infrastructure embeds, and the IaC template route.",
			// L1 (lane MP-L1J, ruling D-513): -tags sbo_omit_org_deploy_planner
			// links cmd/observer-org deploy_off.go (the deploy verb refuses)
			// and internal/orgserver deployment_iac_off.go. L2: inactive, the
			// component guard answers /api/org/deployment/iac. The first-run
			// setup wizard's store (internal/orgserver/deploywizard) and its
			// templates (internal/orgserver/setuptemplates) are core, and so is
			// the agentgateway pin (internal/orgserver/agwpin).
			Levels: l1Done,
			Routes: []string{"/api/org/deployment/iac"},
			Packages: []string{
				"internal/orgserver/deploybundle", "deploy", "deploy/catalog", "deploy/catalog/render", "charts/observer-org",
			},
			Stability: StabilityStable,
			Images:    img(ImageIn, ImageOut),
			Note:      "Compiled out by -tags sbo_omit_org_deploy_planner (lane MP-L1J). Ruling D-513 drew the line: the planner is the topology, sizing and plan-generation half (the deploy export, list, plan and grow verbs, the deployment catalog and its renderer, the bundle builder with the embedded deploy tree and Helm chart, and the IaC template route). The first-run setup wizard (its state store, templates, connectors and the telemetry topology it records) is core and runs in every image. The `deploy` verb is config-free and offline, so switching the module off in [components] gates only the route; the verb leaves with the build tag.",
		},
		{
			ID: "org.managed-settings", Class: ClassServer, Binary: BinaryOrg,
			Title:     "Managed settings generator",
			About:     "Generates vendor managed-settings files, macOS configuration profiles and Windows registry imports that the admin deploys through MDM. Observer applies nothing itself.",
			Levels:    l2Done,
			Routes:    []string{"/api/org/agent-config/mdm"},
			Packages:  []string{"internal/managedsettings"},
			Surface:   Surface{OSIntegration: []string{"generated MDM artifacts (applied by the admin, never by Observer)"}},
			Stability: StabilityStable,
			Images:    img(ImageIn, ImageOut),
		},
		// Wave 17 lane pooled-coding (managed SaaS plan 07): three team
		// features that were org.core, so nothing could switch them. Each is
		// L2 (its routes are refused by the component guard when it is
		// inactive for the org; nothing compiles out), stable, on in the full
		// image and off in the core image (which is org.core and org.oidc
		// only, Q11; a core-image server turns one on with [components].add,
		// it is compiled in). The stable reach keeps it on in pooled SaaS.
		// Staff narrow it platform-wide or per org through the availability
		// envelope; an org admin turns it off for the org (internal/
		// orgserver/orgchoice). Their background loops are not gated here: a
		// coding job queued before a switch-off still runs on a single-org
		// server (the route that queues one is refused).
		{
			ID: "org.coding", Class: ClassServer, Binary: BinaryOrg,
			Title:         "Coding intelligence",
			About:         "The coding-agent intelligence admin surface: its configuration, capture coverage, datasets, tagging jobs, annotations and the prompt-judge authoring tools.",
			Levels:        l2Done,
			Routes:        []string{"/api/org/coding"},
			Packages:      []string{"internal/orgserver/codingintel", "internal/orgserver/codingdataset", "internal/orgserver/codingannot"},
			DirectModules: []string{"github.com/google/uuid"},
			Stability:     StabilityStable,
			Images:        img(ImageIn, ImageOut),
			Reach:         ReachOf(StabilityStable),
		},
		{
			ID: "org.agent-config", Class: ClassServer, Binary: BinaryOrg,
			Title:     "AI tool policy",
			About:     "The org's AI tool settings policy: documents for the org, a team or a member, their lint and history, the effective preview and the fleet's drift board. The MDM artifacts are org.managed-settings.",
			Levels:    l2Done,
			Routes:    []string{"/api/org/agent-config"},
			Packages:  []string{"internal/orgserver/agentconfigstore"},
			Stability: StabilityStable,
			Images:    img(ImageIn, ImageOut),
			Reach:     ReachOf(StabilityStable),
		},
		{
			ID: "org.entities", Class: ClassServer, Binary: BinaryOrg,
			Title:         "Entity graph",
			About:         "The org's entity graph: services, deployments, prompts and incidents, and the edges between them.",
			Levels:        l2Done,
			Routes:        []string{"/api/org/entities"},
			Packages:      []string{"internal/orgserver/entitygraph"},
			DirectModules: []string{"github.com/google/uuid"},
			Stability:     StabilityStable,
			Images:        img(ImageIn, ImageOut),
			Reach:         ReachOf(StabilityStable),
		},
		// Wave 17 lane pooled-obs: the Plane A datasets and evals admin
		// surface, which was org.core, so nothing could switch it. L2, stable,
		// the coding lane's shape (off in the core image, Q11; on in full and
		// in pooled SaaS). It owns only the four route prefixes that moved
		// onto the seam with it; the explorer and alert routes under
		// /api/org/obs stay org.core. The pooled engines job that drains its
		// queues is not gated here: a job or run queued before a switch-off
		// still runs (the routes that queue one are refused).
		{
			ID: "org.obs.evals", Class: ClassServer, Binary: BinaryOrg,
			Title:         "AI Apps datasets and evals",
			About:         "The AI apps' datasets, LLM tagging, analysis and experiment jobs, eval runs and eval schedules.",
			Levels:        l2Done,
			Routes:        []string{"/api/org/obs/datasets", "/api/org/obs/llm-jobs", "/api/org/obs/eval-runs", "/api/org/obs/eval-schedules"},
			Packages:      []string{"internal/orgserver/dataset", "internal/orgserver/llmjob", "internal/orgserver/orgeval"},
			DirectModules: []string{"github.com/google/uuid"},
			Stability:     StabilityStable,
			Images:        img(ImageIn, ImageOut),
			Reach:         ReachOf(StabilityStable),
		},
		{
			ID: "edge", Class: ClassServer, Binary: BinaryEdge,
			Title:     "AI Apps edge",
			About:     "The observer-edge collector image for AI app telemetry.",
			Levels:    lv(noLevels(), []Level{L1}, "P6"),
			Stability: StabilityPreview,
			Images:    img(ImageSeparate, ImageOut),
		},
	}
}

func noLevels() []Level { return nil }

// pollerRow builds one vendor analytics poller row (L2, no modules).
func pollerRow(id, title, about string, pkgs ...string) Component {
	return Component{
		ID: id, Class: ClassServer, Binary: BinaryOrg,
		Title: title, About: about,
		Levels:    lv(l2l3, l2l3, ""),
		Packages:  pkgs,
		Surface:   Surface{Egress: []Egress{{Host: "<vendor admin API>", Purpose: "Org usage analytics", Gate: "config", Trigger: TriggerOptIn}}},
		Stability: StabilityPreview,
		Images:    img(ImageOff, ImageOut),
	}
}
