package invariant

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// egress_lanes_test.go is the ONE owner of the node's declared-egress lane
// list (joint roadmap F0-5; ledger row SHR-3 in docs/security.md). CLAUDE.md's
// "Don'ts" points here: node network access happens only through the lanes
// declared in egressLanes, and nothing else.
//
// It generalizes the internal/cloudgateway precedent of cloud_egress_test.go
// (one named package may reach the network, behind one named gate) from one
// feature to the whole node binary. The per-feature pins stay where they are
// (cloud_egress_test.go, pricing_feed_egress_test.go,
// planlimits_egress_test.go, delivery_egress_test.go); each lane row names the
// pins that hold it further, and the table test fails if a named pin file
// disappears.
//
// What the tests check, over the import graph of the node binary
// (./cmd/observer) on linux, windows and darwin:
//
//   - TestEgressLanesDeclared: every module package in the closure that
//     DIRECTLY imports a network package (egressNetworkImports) has a row.
//     A package outside the list that gains a network import fails here.
//   - TestEgressLanesNotStale: every live row is still in the closure and
//     still imports a network package, so the list cannot go stale.
//   - TestEgressLaneKindsHonest: a row declared listen-only or address-only
//     references no outbound dial symbol (egressDialSymbols), so a package
//     that starts dialing must move to a dialing kind, with its trigger and
//     gate written down.
//   - TestEgressPlannedLanesNotYetLive: a planned lane (egressPlannedLanes)
//     whose package has gained a network import must be promoted to a live
//     row with its real gate.
//   - TestEgressLaneTableWellFormed: ids and packages unique, every dialing
//     row names what it reaches, its triggers and its gate.
//
// How to add a lane: add one row to egressLanes (kind, what it reaches, the
// triggers, the gate in front of it), add a matching sentence to SHR-3 in
// docs/security.md when the lane can leave the machine, and, when the lane
// sends anything a user did not type themselves, a dedicated pin in the
// style of cloud_egress_test.go that keeps the always-on daemon paths from
// linking it.
//
// Limits, stated plainly. The check is on DIRECT imports and on the package
// that holds the dial: a package that reaches the network only by calling a
// lane (for example internal/cloudgateway calling internal/cloudclient)
// is composition, and the lane row's gate is what governs it. Third-party
// modules that dial internally (for example the D-Bus client under the
// keyring) are reached through a module package and are not listed on their
// own; egressNetworkImports names the third-party network modules a module
// package could import directly, including the ones the plans bring later.

// egressKind says how far a lane's package may reach.
type egressKind string

const (
	// egressRemote: may open outbound connections that leave the machine.
	egressRemote egressKind = "remote"
	// egressLocal: dials only loopback, an owner-only unix socket or named
	// pipe, or a local process; nothing that leaves the machine.
	egressLocal egressKind = "local"
	// egressListen: serves on a listener or registers handlers; opens no
	// outbound connection itself.
	egressListen egressKind = "listen"
	// egressAddress: imports a network package only for address types,
	// parsing or classification; opens no connection and serves nothing.
	egressAddress egressKind = "address"
)

// dials reports whether the kind may open an outbound connection.
func (k egressKind) dials() bool { return k == egressRemote || k == egressLocal }

// egressTrigger is what starts a lane's network use.
type egressTrigger string

const (
	trigDaemonLoop   egressTrigger = "daemon loop"
	trigUserCommand  egressTrigger = "user command"
	trigUserAction   egressTrigger = "dashboard or launch action"
	trigProxyRequest egressTrigger = "proxy request"
	trigWatcher      egressTrigger = "watcher parse"
	trigAIClient     egressTrigger = "AI client traffic"
	// trigHookProcess: an `observer hook` process the AI tool started for
	// one event (security plan section 8.3; JSP-11). security.ask is the
	// first lane a hook starts.
	trigHookProcess egressTrigger = "hook process"
)

// egressLane is one declared lane: the package allowed to hold a network
// import, what it may reach, what triggers it and the gate in front of it.
type egressLane struct {
	ID       string
	Pkg      string // module-relative package path
	Kind     egressKind
	Reaches  string
	Triggers []egressTrigger
	Gate     string
	Pins     []string // further pins in tests/invariant, by file name
}

// egressLanes is the declared-egress lane list of the node binary. Order:
// remote lanes, local lanes, listen-only, address-only.
var egressLanes = []egressLane{
	// --- remote: may leave the machine ------------------------------------
	{
		ID: "cloud.client", Pkg: "internal/cloudclient", Kind: egressRemote,
		Reaches:  "the Observer Cloud API at the configured cloud base URL, including organization discovery for `observer connect` with no address (GET /v1/orgs, POST /v1/orgs/personal:ensure; ledger IND-2) and the connect request (POST /v1/connect/requests with the device public key and machine description, GET /v1/connect/requests/{id} with a proof of possession; ledger ONB-5)",
		Triggers: []egressTrigger{trigUserCommand, trigDaemonLoop},
		Gate:     "reachable only through internal/cloudgateway: a cloud intelligence feature needs a live consent receipt for its purpose, checked fail-closed (sign-in, and discovery from `observer connect` with no server and no company pre-set, are the user's own command; the daemon tickers are opt-in and only spawn the CLI); usage telemetry is the one feature gated differently, by the telemetry decision and not by a cloud intelligence receipt (see telemetry.rail)",
		Pins:     []string{"cloud_egress_test.go", "telemetry_egress_test.go"},
	},
	{
		// Usage telemetry (BR-10, contract shared with observer_reporter).
		// This row is the feature's one description; its calls leave from
		// three packages: this one sends batches to a self-hosted reporter,
		// cmd/observer makes the reporter's register and consent calls, and
		// internal/cloudgateway carries everything sent to SuperBased Cloud.
		// TEL-S9 moved the batch transport out of internal/telemetry (now
		// pure: no net/http, no database/sql) into this small subpackage.
		ID: "telemetry.rail", Pkg: "internal/telemetry/reporterhttp", Kind: egressRemote,
		Reaches: "one of two destinations, never both. (1) SuperBased Cloud at [telemetry].endpoint (default https://cloud.superbased.app), through internal/cloudgateway under a key made from this machine's cloud device key for usage telemetry only (TEL-S3; the device key itself only to settle a record a 1.49.1 install left under it), no account: GET /v1/auth/nonce, POST /v1/telemetry/exchange (the first send creates the server's record for this machine; the person's own actions ask the server never to create one), GET /v1/telemetry/config, POST /v1/telemetry/ingest (content-free batches), POST /v1/telemetry/consent, GET and DELETE /v1/telemetry/me, POST /v1/telemetry/revoke, GET, POST and DELETE /v1/telemetry/link, POST /v1/telemetry/link/join, DELETE /v1/telemetry/link/machines/{id}, GET, POST and DELETE /v1/telemetry/view-tokens. " +
			"(2) A self-hosted reporter at [telemetry].endpoint, once `observer telemetry register` stored an install token: POST /v1/register (from cmd/observer, the register command), POST /v1/ingest and GET /v1/consent/config (from this package), POST /v1/consent and POST or DELETE /v1/consent/deep (from cmd/observer, a consent change)",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand, trigUserAction},
		Gate: "the one telemetry decision (internal/telemetrygate), asked before every send: nothing while the OBSERVER_TELEMETRY kill switch is on, [telemetry].enabled is false or the tier is off; on a machine not signed in to SuperBased Cloud it is on by default at the content-free baseline tier, but only after the one-time notice was shown to the person and recorded (a terminal, the dashboard or VS Code); on a signed-in machine it sends only with a consent the person recorded (`observer telemetry consent` or the dashboard switch); a tier above baseline always needs a recorded consent, and the server's ceiling can only lower the tier or pause sending (asked again every cycle). A configured endpoint must be https, or http on loopback. " +
			"The person's own actions (data, delete, withdraw, view tokens, link status, leave and remove) never create the server's record, and stop under the kill switch, except deleting a record the server holds; `consent off` on a machine the server holds nothing for stays local",
		Pins: []string{"telemetry_egress_test.go"},
	},
	{
		ID: "cloud.gateway", Pkg: "internal/cloudgateway", Kind: egressRemote,
		Reaches:  "the Observer Cloud API, through internal/cloudclient; its Bootstrap family also lists the account's organizations and ensures its personal org (GET /v1/orgs, POST /v1/orgs/personal:ensure) for `observer connect` with no address, and creates and polls the connect request (POST /v1/connect/requests, GET /v1/connect/requests/{id}; ledger ONB-5)",
		Triggers: []egressTrigger{trigUserCommand, trigDaemonLoop, trigUserAction},
		Gate:     "the consent seam itself: no cloud intelligence feature request without a live grant for the purpose; the Bootstrap family (sign-in, logout, deletion, organization discovery) is authorized by the user's own command (R2 F10), and discovery is called only by `observer connect` with no server and no company pre-set, never by a daemon loop (ledger IND-2); the telemetry lane is gated by the live telemetry decision its caller supplies, re-checked before every send, not by a cloud intelligence grant, and its Own* calls are the person's own actions (telemetry.rail)",
		Pins:     []string{"cloud_egress_test.go", "telemetry_egress_test.go"},
	},
	{
		ID: "org.client", Pkg: "internal/orgclient", Kind: egressRemote,
		Reaches:  "the one org server the node is enrolled with: push, signed policy, pricing, budget and display pulls, update manifests and artifacts from the org mirror, the org server's security relay lookup on a managed node (install gate queries, public package names only), and, on a managed node whose org's signed security policy sets package_lookup = org_mirror, the org mirror's advisory shard objects (GET /api/agent/security/shards/<Set>/index|obj/<sha256>: content-addressed digests chosen from short hash prefixes of package names, never a name, version, path or code; lane RM-3), and the org server's AI gateway admin routes under /api/org/ai-gateway/ for `observer aigateway` and its MCP tools, with an admin API token the user supplied (stdin, an owner-only file, OBSERVER_ORG_API_TOKEN or the keychain; lane AIGW-D, ledger AIGWCLI-1)",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand, trigAIClient, trigUserAction},
		Gate:     "enrolment: no org URL or credential exists until `observer org enroll`; the dashboard's own reads of the enrolled org (the Requests page's GET /api/requests lists this member's org requests, ListMyOrgRequests) run when a person opens that page, in the daemon's dashboard and in the standalone `observer dashboard` alike; the AI gateway admin calls also need an organization admin API token the user supplied (the MCP tools read it from the keychain only, and are off unless [aigateway].mcp_tools is on), reach only the /api/org/ai-gateway/ prefix and follow no redirect",
	},
	{
		ID: "org.client.gen", Pkg: "internal/orgclient/gen", Kind: egressRemote,
		Reaches:  "the enrolled org server (generated API client, imported only by internal/orgclient)",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand},
		Gate:     "as org.client",
	},
	{
		ID: "pricing.feed", Pkg: "internal/pricingfeed/client", Kind: egressRemote,
		Reaches:  "the public pricing feed URL",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand},
		Gate:     "`[pricing.feed] enabled` (default on, opt-out), reachable only through internal/pricingfeedgate",
		Pins:     []string{"pricing_feed_egress_test.go", "pricing_feed_default_url_test.go"},
	},
	{
		ID: "pricing.feed.gate", Pkg: "internal/pricingfeedgate", Kind: egressRemote,
		Reaches:  "the public pricing feed URL, through internal/pricingfeed/client",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand},
		Gate:     "the feed's egress seam: `[pricing.feed] enabled`",
		Pins:     []string{"pricing_feed_egress_test.go"},
	},
	{
		ID: "plans.limits", Pkg: "internal/planlimitsnet", Kind: egressRemote,
		Reaches:  "vendor plan and usage hosts from its exact-host table, over HTTPS with no redirects",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand},
		Gate:     "the user adds an account; experimental sources are a per-provider opt-in",
		Pins:     []string{"planlimits_egress_test.go"},
	},
	// The LLM red team's sender (lane W3-SECASSESS-LLMRT, requirement R5, ledger
	// SECASSESS-12): the one package of the security assessments module that
	// dials. cmd/observer wires it (security_assess_llmrt_wire.go) as the
	// dashboard's request seam.
	{
		ID: "security.assess.llmrt", Pkg: "internal/secassessnet", Kind: egressRemote,
		Reaches:  "the developer's own AI app, over HTTP only: this machine's proxy app lane on loopback, an AI gateway address the developer named (loopback by default; the organization's own address or a host the developer added to llmrt_allowed_hosts by their own act), and this machine's own dashboard for the admission dry run and its two status reads",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "`[security.assessments] llmrt_enabled` plus the allow rule (loopback, the enrolled organization's address, or llmrt_allowed_hosts) plus a typed confirm; a spend-capable target also needs `llmrt_allow_billed_upstream`; the key is read from a named environment variable at send time and never stored",
		Pins:     []string{"secassess_llmrt_egress_test.go"},
	},
	// The hosted sandbox drivers (sandbox plan section 13 P7, lane SBX-P7):
	// the promoted sandbox.remote planned lane, one row per vendor client.
	{
		ID: "sandbox.remote.e2b", Pkg: "internal/sandboxremote/e2b", Kind: egressRemote,
		Reaches:  "E2B's control plane (api.<region domain>) and envd (sandbox.<region domain>), over HTTPS with no redirects",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a user-launched sandboxed terminal on the e2b row (listed in backends, the terminals.sandbox.e2b component active, consent recorded) or a user's confirm in the leftover-box list (I6); the probe never calls it",
		Pins:     []string{"sandbox_remote_egress_test.go"},
	},
	{
		ID: "sandbox.remote.modal", Pkg: "internal/sandboxremote/modal", Kind: egressRemote,
		Reaches:  "Modal's control plane (api.modal.com:443) and the input-plane and per-box command-router hosts it names, over gRPC with TLS through Modal's Go SDK; an interceptor refuses any host outside the bound endpoint's domain",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a user-launched sandboxed terminal on the modal row (listed in backends, the terminals.sandbox.modal component active, consent recorded) or a user's confirm in the leftover-box list (I6); the probe never calls it",
		Pins:     []string{"sandbox_remote_egress_test.go"},
	},
	{
		ID: "sandbox.remote.vercel", Pkg: "internal/sandboxremote/vercel", Kind: egressRemote,
		Reaches:  "Vercel's REST API (api.vercel.com, the team- and project-scoped sandbox paths), over HTTPS with no redirects",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a user-launched sandboxed terminal on the vercel-sandbox row (listed in backends, the terminals.sandbox.vercel component active, consent recorded) or a user's confirm in the leftover-box list (I6); the probe never calls it",
		Pins:     []string{"sandbox_remote_egress_test.go"},
	},
	// The SandHold row (SandHold phase 1): the node a user named with
	// `observer sandbox connect` (or SANDHOLD_URL). Sign-in, whoami, targets
	// and key revocation from the connect commands and the SandHold card,
	// and a sandboxed run's sandbox, files, commands, keep-alive and
	// terminal from the hosted host helper; the probe never calls it.
	{
		ID: "sandbox.remote.sandhold", Pkg: "internal/sandboxremote/sandhold", Kind: egressRemote,
		Reaches:  "the SandHold node the user named (its /v1 device sign-in, whoami, targets, the account's plan (/v1/offer) and key revocation; the advisor (/v1/advise) on the Sandboxes tab; for a run, its sandboxes, the timeout extension, the box's network report and its live network, files, streamed exec and the pty WebSocket with its pipe mode), over HTTPS and WSS (plain http and ws for localhost only) with no redirects; a saved key is sent only to the node that issued it, in a header, never in an address. An org connection (`connect --org`, phase 3) sends no key: each call carries a 5-minute token from the org's Agent Access STS, minted for that node's exact address and DPoP-bound to this machine's key, over the mcp.egress client (no redirects, private addresses only for a node the org published or one on the org server's host). The same calls carry an AI app's boxes (SDK app sandboxes, ledger SDKSBX-1)",
		Triggers: []egressTrigger{trigUserCommand, trigUserAction, trigDaemonLoop},
		Gate:     "`observer sandbox connect <node-url>` or `connect --org [<node-url>]`, `disconnect`, `whoami` and `targets`, run by the user, or the SandHold card's Connect and Disconnect (owner-local, confirm token, refused for an AI agent's process); on Terminals > Sandboxes (owner-local, confirm token), the advisor's buttons and the plan's Refresh, and the plan read again while that tab is shown (on show, on focus, every 5 minutes, after a refused launch); a user-launched sandboxed terminal on the sandhold row (listed in backends, the terminals.sandbox.sandhold component active, consent recorded) or a user's confirm in the leftover-box list (I6); an AI app's loopback request to /api/sdk/sandbox/* carrying an app token a person minted (the apps.sandbox component selected, the row listed and selected, the person's consent for that app and that node recorded); while that component is active, the daemon's own sweep of an earlier daemon's app boxes (from start) and its delete of the app boxes it holds when it stops; the row's probe and the card's status read only the local connection record",
		Pins:     []string{"sandbox_remote_egress_test.go"},
	},
	// The org-hosted OpenShell row (tracker F-019, lane G4): the node to
	// front lane. It reaches only the front URL the organization published in
	// its signed managed sandbox body, never the gateway, with a run token
	// the org server minted for this run.
	{
		ID: "sandbox.remote.openshell-org", Pkg: "internal/sandboxremote/openshellorg", Kind: egressRemote,
		Reaches:  "the organization's OpenShell front (the front_url of the signed managed sandbox body), over gRPC with TLS and the published certificate pin; never the gateway itself",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a user-launched sandboxed terminal on the openshell-org row (a managed node whose verified body publishes the gateway, the terminals.sandbox.openshell-org component active, signed in, opted in to the laptop relay, consent recorded) or an explicit `observer sandbox org-shell check`; the probe never calls it",
		Pins:     []string{"sandbox_remote_egress_test.go"},
	},
	// Docker Sandboxes (lane SBX-DOCKER): three hosts, each with its own
	// credential: Docker Hub's exchange, the Sandboxes API, and each box's
	// endpoint (core.endpoint.uri, refused unless https under docker.com).
	{
		ID: "sandbox.remote.docker", Pkg: "internal/sandboxremote/dockersbx", Kind: egressRemote,
		Reaches:  "Docker Hub's token exchange (hub.docker.com/v2/auth/token, the account's access token only), the Sandboxes API (connect.docker.com/sandboxes, the management token only) and each box's own endpoint under docker.com (a five-minute scoped grant, files over HTTPS and process streams over a WebSocket), with no redirects",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a user-launched sandboxed terminal on the docker-sandboxes row (listed in backends, the terminals.sandbox.docker component active, consent recorded) or a user's confirm in the leftover-box list (I6); the probe never calls it",
		Pins:     []string{"sandbox_remote_egress_test.go"},
	},
	// Daytona (a hosted vendor): REST plus its SSH access tokens.
	{
		ID: "sandbox.remote.daytona", Pkg: "internal/sandboxremote/daytona", Kind: egressRemote,
		Reaches:  "Daytona's REST API (app.daytona.io/api) and per-sandbox toolbox (the toolboxProxyUrl a sandbox names, refused off daytona.io) over HTTPS with no redirects, and Daytona's SSH gateway (the host its SSH access answer names, refused off daytona.io) over SSH with a per-sandbox access token",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a user-launched sandboxed terminal on the daytona row (listed in backends, the terminals.sandbox.daytona component active, consent recorded) or a user's confirm in the leftover-box list (I6); the probe never calls it",
		Pins:     []string{"sandbox_remote_egress_test.go"},
	},
	// Sandbox setup's pinned download (sandbox installation lifecycle plan
	// sections 3.5 and 8, lane sbxinstall-download, decision O2=B), reused
	// since v1.49.2 for the box assessment's app scan program (nuclei) and for
	// osv-scanner's guided install (D-766 lifted by the operator for v1.49.2).
	{
		ID: "sandbox.setup.net", Pkg: "internal/sandboxsetupnet", Kind: egressRemote,
		Reaches:  "the pinned vendor release asset of a sandbox host tool (today the Cloud Hypervisor v54.0 static binary) the pinned nuclei 3.11.1 linux amd64 release zip the box assessment's app scan runs inside a run box, and the pinned osv-scanner 2.6.0 linux amd64 release binary (the dependency scan's engine, the build a box runs), on github.com, redirects followed only to release-assets.githubusercontent.com and objects.githubusercontent.com, over HTTPS on port 443 to that exact host allow-list, the body capped at the pin's size, no cookies; nothing about a project or the person is sent (the URL names the version and the platform's asset)",
		Triggers: []egressTrigger{trigUserAction, trigUserCommand},
		Gate:     "a person's click on a pinned download step, or `observer sandbox setup run`: [terminal.launch].allow_install, the per-step consent (the pin's version, sha256 and size echoed by the run request), the module (terminals.sandbox compiled in and active); for nuclei, a person's Install in the box assessment dialog (an owner-local confirm-token POST to /api/security/dast/nuclei echoing the pinned sha256, denied to an agent by R-165) or `observer security assess box install-nuclei`, with the security and sandbox modules compiled in, the zip checked against the pinned size and sha256 before anything is unpacked; nuclei also from the Domains card's Install nuclei (the same pinned zip, after its accept, an owner-local confirm-token POST to /api/security/surface/action, denied to an agent by R-165); for osv-scanner, a person's Install on the Scanners card or in the box assessment dialog (an owner-local confirm-token POST to /api/security/scanners/osv-scanner echoing the pinned sha256) or `observer security scan install-osv-scanner`, with the security, dependency-scan and sandbox modules compiled in, the binary's sha256 checked before it is written; never on a managed node (decision O3: the org mirror only, no mirror kind yet; an owner-managed machine reads as individual); linked only into the cmd layer",
		Pins:     []string{"sandboxsetup_egress_test.go"},
	},
	{
		ID: "security.cloud.prowler.get", Pkg: "internal/prowlerget", Kind: egressRemote,
		Reaches:  "the files of Observer's own Prowler install: the pinned pip 26.3.1 wheel on files.pythonhosted.org and, only on a machine with no Python 3.10 to 3.13, the pinned python-build-standalone CPython 3.12.16 archive on github.com (redirects followed only to release-assets.githubusercontent.com and objects.githubusercontent.com); over HTTPS on port 443 to that exact host allow-list, each body capped at its pin's size and kept only when its sha256 is the pinned one, no cookies; nothing about a project, a cloud account or the person is sent (the URL names the version and the platform's archive). The pip it then runs (a child process, declared on the security.cloud component) fetches the hash-locked Prowler 5.55.0 requirements from pypi.org and files.pythonhosted.org with --require-hashes",
		Triggers: []egressTrigger{trigUserAction, trigUserCommand},
		Gate:     "a person's Install Prowler on the Cloud card after the accept that names what is downloaded, from where and its size (an owner-local confirm-token POST to /api/security/cloud/prowler/install, denied to an agent by R-165), or `observer security cloud install-prowler` with its prompt or --yes; security.cloud selected; never on its own, never on a timer; linked only into the cmd layer",
		Pins:     []string{"prowlerget_egress_test.go"},
	},
	{
		ID: "security.cloud.api", Pkg: "internal/seccloudapinet", Kind: egressRemote,
		Reaches:  "the public APIs of the three clouds Observer's own read-only checker reads (internal/seccloudapi): api.hetzner.cloud, api.scaleway.com and api.eu/ca/us.ovhcloud.com, GET only, over HTTPS on port 443 to that exact host list, no redirect followed, no cookies, each answer capped at 16 MiB; the person's own read-only key rides in the request's sign-in header (read from their own hcloud, scw or ovhcloud command line config at the moment of the check, never stored, printed or logged); the reads list the account's servers, firewalls or security groups, load balancers, certificates, images, snapshots, storage containers and API keys; or, instead, the one loopback stand-in address a registered account names",
		Triggers: []egressTrigger{trigUserAction, trigUserCommand},
		Gate:     "a cloud account the person registered with the accept that names it (security.cloud selected), and a scan the person starts: the Cloud card's Scan (an owner-local confirm-token POST to /api/security/cloud/scan, denied to an agent by R-165) or `observer security cloud scan`; never on its own, never on a timer; linked only into the cmd layer",
		Pins:     []string{"seccloudapi_egress_test.go"},
	},
	{
		ID: "security.surface", Pkg: "internal/secsurfacenet", Kind: egressRemote,
		Reaches:  "the web hosts of a domain the person proved they own, and only the hosts they ticked: DNS lookups through the system resolver (the proof's TXT record at _superbased-verify.<domain>, each host's CNAME and addresses); HTTPS or HTTP to about 10 web ports of the ONE address the host resolved to, checked first by secsurface.Refusal (any private, loopback, link-local, CGNAT, unique-local, multicast, reserved or cloud metadata address is refused, also as a NAT64, 6to4 or Teredo form, with no switch to turn that off) and again by a dialer Control hook on the socket address; a fixed user agent, no cookies, credentials or proxy, no redirect off the ticked host, bodies capped, two requests a second and 500 per host by default (configurable under [security.surface]); the nuclei ticks reach the same host only through the lane's own loopback proxy, which forwards to that pinned address and counts against the same limits; when the person set their own key, api.certspotter.com (the issuances of that domain only, the key in the keychain, never logged); and, on a person's templates install, the pinned nuclei-templates archive from github.com and codeload.github.com",
		Triggers: []egressTrigger{trigUserCommand, trigUserAction},
		Gate:     "security.surface selected (opt-in, off in every edition, security gap closure lane C3), a domain the person added with its accept (the signed domains file), its ownership proof checked again before every run (no proof, no connection to any host), the host ticked; started by the person with `observer security surface run` or the Domains card's Run (POST /api/security/surface/action, owner-local, confirm token), never an agent (R-165 denies the verbs and the route prefix); linked only into the cmd layer, the dashboard reaching it through an injected seam",
		Pins:     []string{"security_surface_egress_test.go"},
	},
	{
		ID: "delivery", Pkg: "internal/deliverynet", Kind: egressRemote,
		Reaches:  "the GitHub API and the git remotes of tracked repositories",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand},
		Gate:     "the user connects a code host or opts into a mirror",
		Pins:     []string{"delivery_egress_test.go"},
	},
	{
		ID: "cloud.agents", Pkg: "internal/cloudagentsnet", Kind: egressRemote,
		Reaches:  "the user's own codex and gh CLIs with fixed argv (which reach OpenAI Codex Cloud and GitHub under the user's existing logins), and, for the API connectors of lane CA-B2, exactly api.cursor.com, api.devin.ai, app.all-hands.dev and (lane CA-V6) api.cline.bot (and app.warp.dev for lane CA-V1's warp-cloud connector) over HTTPS, and for lane CA-V2's qoder-cloud api.qoder.com or api.qoder.com.cn, the one region the user picked at connect (each request bound to its own row's host and auth scheme, the key from the keychain), with no redirects, capped bodies and time-boxed event streams",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand, trigUserAction},
		Gate:     "the user links a cloud-agent account (`observer cloud-agents connect` or Settings > Cloud agents); with none linked the service makes no call",
		Pins:     []string{"cloudagents_egress_test.go"},
	},
	{
		ID: "cloud.session", Pkg: "internal/cloudsessionnet", Kind: egressRemote,
		Reaches:  "the one destination a cloud-session flush names: the org server's ship-token route or the user's own node, over HTTPS (plain http only to a loopback host) with no redirects, the ship token as a bearer header, the org push envelope gzipped, bodies capped; and, for `cloud-session init` with the npm install source and no pin given, a GET of each Linux platform package's version document on the npm registry (dist.integrity, no credential, no redirect)",
		Triggers: []egressTrigger{trigUserCommand},
		Gate:     "`observer cloud-session flush`, which a committed repository hook or a hook of the superbased Claude Code plugin (`--rail plugin`) runs inside a vendor's cloud sandbox and which does nothing without the vendor's cloud marker, and the developer's own `observer cloud-session init`; the plugin's hooks also stay silent until a destination is configured; no daemon path links it",
		Pins:     []string{"cloudsession_egress_test.go"},
	},
	// The sealed cloud-session relay's VM half (lane CCP-C, ledger
	// CCPLUG-3; live since lane CCP-INT injected the shipper into the flush).
	{
		ID: "cloud.session.relay", Pkg: "internal/cloudrelayship", Kind: egressRemote,
		Reaches:  "the SuperBased sealed relay's put route only (POST <relay URL>/relay/v1/frames, default relay.superbased.app), from inside a Claude Code cloud session: one frame per flush batch, sealed in the VM to the owner's node X25519 key and bound to the sender MAC before it leaves (no unsealed path; the MAC itself is never sent), over HTTPS (plain http only to a loopback host) with no redirects, the put token only in the Authorization header when the environment holds one (normally the egress proxy injects it from a network secret), bodies capped",
		Triggers: []egressTrigger{trigHookProcess, trigUserCommand},
		Gate:     "the superbased plugin's `observer cloud-session flush` with the relay destination, which runs only under the vendor's cloud marker and only with SBO_CLOUD_SESSION_RELAY_KEY and SBO_CLOUD_SESSION_RELAY_MAC set; the flush command injects the one shipper (cmd/observer/cloudsession_relay_ship.go) into the flush's options, never a package global; no daemon path links it",
		Pins:     []string{"cloudrelay_egress_test.go"},
	},
	// The sealed cloud-session relay's node pull lane (lane CCP-C, ledger
	// CCPLUG-3).
	{
		ID: "cloud.session.relaypull", Pkg: "internal/cloudrelayclient", Kind: egressRemote,
		Reaches:  "the Observer Cloud API's relay routes only (PUT/GET/DELETE /v1/relay/inbox, POST /v1/relay/pull, POST /v1/relay/ack) at the configured cloud base URL: register the node's relay public key, pull the owner's own sealed cloud-session frames and ack them (the ack deletes them on the relay), signed with the node's cloud device credential (bearer + proof of possession, lent by internal/cloudclient and refused for any other host), HTTPS only (plain http only to a loopback host), no redirects, bodies capped",
		Triggers: []egressTrigger{trigUserCommand, trigUserAction, trigDaemonLoop},
		Gate:     "reachable only through internal/cloudgateway's relay family, which refuses before the network unless the node's relay consent record is live (the dashboard's consent screen of the current text, or `observer cloud relay enable --consent <version>`); the daemon ticker only spawns `observer cloud relay pull` while that record and a registered key exist; the opt-out (`relay disable`) is never gated",
		Pins:     []string{"cloudrelay_egress_test.go", "cloud_egress_test.go"},
	},
	{
		ID: "security.online", Pkg: "internal/secfeed/online", Kind: egressRemote,
		Reaches:  "the OSV API (api.osv.dev), the public package registries in the ecosystem table (for npm and PyPI also the per-version build provenance: npm's from the same abbreviated document, PyPI's from one more GET of pypi.org/simple/<name>/, under its own back-off key, never on the verdict's critical path; security coverage gaps plan item 3; and, for a version that carries it, its attestation documents from the same two hosts (registry.npmjs.org/-/npm/v1/attestations/, pypi.org/integrity/), after the verdict, under their own back-off keys, verified on the machine by the injected internal/secattest; security gap closure lane S8) and the vendor's signed content feed (superbased.app), over HTTPS to an exact host allow-list with no redirects; ecosystem, public package name and version only",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand},
		Gate:     "queries: `security.deps` active and `[security.deps] online` on (default on there), and the first-run disclosure accepted on the dashboard or the CLI (no query before it); never a private package name; the feed download: `security.deps` active on an individual node, whatever the online setting (plain GETs of public files, no package named); linked only into the daemon's security service; never used on a managed node or while the tenancy cannot be read (the security service is not handed the public client there; zero-request test); also the sandbox content kinds sandbox.image and sandbox.native_files (lane SBX-P3D, cmd/observer/sandbox_content*.go): plain GETs of public feed files, only on a node that is not enrolled, only while the kind's consuming sandbox driver is active, on `observer sandbox content fetch` or the daemon's first resolve that needs the kind",
		Pins:     []string{"security_online_egress_test.go"},
	},
	{
		ID: "security.ci.fetch", Pkg: "internal/seccifetch", Kind: egressRemote,
		Reaches:  "the org server a CI job names with --org-url: its signed CI policy, the change record lookup for a pull request's commits (commit shas and patch fingerprint hashes), pinned drivers from the org's security mirror and the CI result upload, with the CI credential; and, for the upload only, the GitHub Actions runner's own OIDC token request URL ($ACTIONS_ID_TOKEN_REQUEST_URL) for a token whose audience is the org; https only (plain http to a loopback host), no redirect followed",
		Triggers: []egressTrigger{trigUserCommand},
		Gate:     "`observer security verify fetch` only, run by a CI job; the security module compiled in; no daemon path links it",
	},
	{
		ID: "security.scan.osv.db", Pkg: "internal/secscan/osvnet", Kind: egressRemote,
		Reaches:  "SuperBased's signed mirror of the OSV exports (superbased.app/api/security/v1/content/security.osv_export/: the manifest with its ETag, then only the base and delta artifacts whose digest the node does not hold; nothing about a project is sent), the OS release databases from the same mirror (superbased.app/api/security/v1/content/security.osv_os_export/: the manifest with its ETag, then only the base and delta artifacts of the releases a scanned image needs or that are already installed; the OSV bucket is never used for them; only the release names are sent), the OSV database bucket as the fallback source (osv-vulnerabilities.storage.googleapis.com: the per-ecosystem exports, metadata first, the body only when its CRC32C changed, then only the changed records; only the ecosystem name and public record ids are sent) and the OSV API (api.osv.dev, online matching: ecosystem, public package name and version; and, for git submodules, only the commit ids they are pinned to, one /v1/query per distinct commit after the public self-test commit, never a submodule's url, path or name), over HTTPS to an exact host allow-list with no redirects, every body capped; the exploit-likelihood kinds from the same mirror (superbased.app/api/security/v1/content/security.kev/ and security.epss/: each kind's manifest with its ETag, then its one artifact, kev.json or epss.bin, only when its digest changed; nothing about a project is sent; the node never contacts cisa.gov or the EPSS host)",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand},
		Gate:     "a dependency scanner component selected (security.scan.scalibr or security.scan.osv, with security.deps) on an individual node only (a managed node is never handed this client); the database download only after the developer's one-time accept (R-165), from the source order [security.deps] db_source / db_fallback_upstream choose (db_source = import makes no request); the OS release databases only after the developer's separate one-time OS accept (osv-os-db-consent.json, R-165), from superbased.app only and never the bucket, on demand for the releases a scanned image needs and the 6-hourly refresh of the releases already installed (db_source = import or upstream fetches none); online matching (package names and submodule commit ids) only on an online scan (the dashboard scan dialog's \"Also check online\" or `observer security scan --online`) with `[security.deps] online` on and its disclosure recorded (version 3, which names the submodule commit ids, so an accept of an earlier text is asked again), never on a managed node (its submodules are not checked online); linked only into the daemon's scan loop, its scan-now jobs and the scan command; the exploit kinds security.kev and security.epss only after the same one-time database accept (no consent of their own, ruling Q14-3), from superbased.app only, on the daemon's 6-hourly database refresh (db_source = import or upstream fetches none); a managed node takes them from its org mirror only; the SuperBased lookup's signed shard manifest and set descriptors (superbased.app/api/security/v1/content/security.osv_shards/: the manifest with its ETag, then only the descriptors whose digest changed; the same files for everyone, nothing about a project is sent) only in lookup mode remote or both with the developer's remote-lookup consent (lane RM-2), at most every 6 hours from the daemon",
		Pins:     []string{"security_scan_egress_test.go"},
	},
	{
		ID: "security.scan.scalibr", Pkg: "internal/secscan/scalibrfacade", Kind: egressRemote,
		Reaches:  "nothing of its own: it hands SCALIBR's osvdev enricher the security.scan.osv.db lane's client for online matching (api.osv.dev by that client's allow-list); the local matcher runs with Download off and a client that refuses every request; gRPC and Google clients are refused",
		Triggers: []egressTrigger{trigUserCommand},
		Gate:     "as security.scan.osv.db; the facade runs inside the scan child for the local path, which is never handed a network client",
		Pins:     []string{"security_scan_egress_test.go", "security_scalibr_test.go"},
	},
	{
		ID: "security.scan.opengrep.net", Pkg: "internal/secscan/opengrep/opengrepnet", Kind: egressRemote,
		Reaches:  "the pinned Opengrep release asset and its keyless signature files (.sig, .cert) on github.com (redirects followed only to release-assets.githubusercontent.com and objects.githubusercontent.com) and the vendor's signed content feed on superbased.app for the security.rule_pack and security.engine kinds, over HTTPS to an exact host allow-list, every body capped; nothing about a project is sent",
		Triggers: []egressTrigger{trigUserCommand, trigUserAction, trigDaemonLoop},
		Gate:     "security.scan.opengrep selected (opt-in) on an individual node; the release download only after the developer's one-time size consent for the pin in force (dashboard dialog or CLI, never an agent: R-165); the feed only while [security.scan.opengrep] feed is on; never on a managed node (its engine and pack come from the org mirror); linked only into the cmd layer",
		Pins:     []string{"security_opengrep_egress_test.go"},
	},
	{
		ID: "security.scan.trivy.net", Pkg: "internal/secscan/trivy/trivynet", Kind: egressRemote,
		Reaches:  "the pinned Trivy release archive and its sigstore bundle on github.com (redirects followed only to release-assets.githubusercontent.com and objects.githubusercontent.com), over HTTPS to an exact host allow-list, every body capped; nothing about a project is sent",
		Triggers: []egressTrigger{trigUserCommand, trigUserAction},
		Gate:     "security.scan.trivy selected (opt-in) on an individual node, only after the developer's one-time size consent for the pin in force (dashboard or CLI, never an agent: R-165); never on a managed node (its engine comes from the org mirror); linked only into the cmd layer (lane GATES-SEC)",
	},
	{
		ID: "security.scan.trivy.db", Pkg: "internal/secscan/trivydb", Kind: egressRemote,
		Reaches:  "Trivy's vulnerability database, the public OCI artifact ghcr.io/aquasecurity/trivy-db:2, anonymously over the OCI distribution API: ghcr.io for the pull token (/token), the manifest by tag (/v2/aquasecurity/trivy-db/manifests/2) and the one layer request by digest, which the registry redirects to pkg-containers.githubusercontent.com (the only redirect followed, on the layer request only); HTTPS to that exact two-host allow-list, every body capped, the manifest checked against its digest and the layer against the manifest's digest and size; User-Agent superbased-observer; nothing about a project or an image is sent",
		Triggers: []egressTrigger{trigUserCommand, trigDaemonLoop},
		Gate:     "security.scan.image.trivy selected (opt-in) with security.scan.trivy and security.deps, on an individual node only (a managed node's mirror does not serve Trivy's database yet, so it makes no request), only after the developer's one-time accept (trivy-db-consent.json, dashboard or CLI, never an agent: R-165); on `observer security scan image` with the trivy driver, `observer security scan trivy-db refresh` and the daemon's dependency scan pass (under the scan lease, never waiting for it; a failed refresh keeps the last good database), at most every 6 hours and not before the database's own NextUpdate; linked only into the cmd layer (lane OS-2 T)",
		Pins:     []string{"security_trivydb_egress_test.go"},
	},
	{
		ID: "security.scan.osv.shards", Pkg: "internal/secscan/osvshard/shardnet", Kind: egressRemote,
		Reaches:  "the SuperBased package lookup's advisory shards and their index files on shards.superbased.app only (OS and CI scanning plan sections 13.3 and 13.11, mode M1): GETs of <Set>/index/<sha256>.json and <Set>/obj/<sha256>.json.gz, over HTTPS to that one host, no redirects, every body capped at the size the verified descriptor or index file lists; which digests are asked for follows from a short hash prefix of each package name the scan holds (project-derived, so a lane of its own), never a package name, version, path or code; only objects not already in the node-local verified cache; User-Agent superbased-observer. The signed shard manifest and set descriptors (security.osv_shards) come through security.scan.osv.db's content feed client, not this lane",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserCommand},
		Gate:     "lookup mode remote or both ([security.deps] match) on an individual node only (a managed node never reaches it: its organization decides, and its shards come from its org mirror over org.client, lane RM-3), with the developer's own signed remote-lookup consent (osv-remote-consent.json, the Privacy page's Package lookup card or `observer security lookup mode`, never an agent: R-165), a dependency scanner selected and a content-feed key in the build; private and internal package names are withheld (never hashed into a request) unless the developer chose remote_private = send with its own consent (osv-remote-private-consent.json); every request re-checks the config file's and the consent record's change stamps, so turning the lookup off stops sending at once; on `observer security scan` and the daemon's dependency scan pass, same cadence as local scans; linked only into the cmd layer (lane RM-2)",
		Pins:     []string{"security_osvshards_egress_test.go"},
	},
	{
		ID: "proxy.upstream", Pkg: "internal/proxy", Kind: egressRemote,
		Reaches:  "the AI providers' API hosts and the configured [proxy.upstreams], and a CONNECT tunnel to OpenCode Zen's hosts only (opencode.ai and models.opencode.ai, internal/zenpass; ledger ZEN-PASS-1)",
		Triggers: []egressTrigger{trigProxyRequest},
		Gate:     "an AI client routed through the proxy (observer init, a launcher, or a managed node's maintained route), or an app pointed at an /up/<id> lane added by the user ([proxy.upstreams], `observer apps lane add`, or the dashboard; the local app lane, hosted AI gateway plan L7, loopback only and off until a lane is added); the proxy forwards what the client sent",
	},
	{
		ID: "proxy.summary", Pkg: "internal/messagesummary", Kind: egressRemote,
		Reaches:  "the Anthropic or OpenAI API, with the credentials the proxied request itself carried",
		Triggers: []egressTrigger{trigProxyRequest},
		Gate:     "`[compression.conversation.rolling] enabled` (default off)",
	},
	{
		ID: "summary", Pkg: "internal/intelligence/summary", Kind: egressRemote,
		Reaches:  "the Anthropic Messages API",
		Triggers: []egressTrigger{trigUserCommand},
		Gate:     "the user runs `observer summarize` with an API key configured",
	},
	{
		ID: "judge", Pkg: "internal/judgeclient", Kind: egressRemote,
		Reaches:  "the configured OpenAI-compatible judge endpoint (local or remote; a non-loopback judge gets secret redaction and a payload cap)",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserAction, trigUserCommand},
		Gate:     "a judge endpoint configured under [observability] (opt-in); Code security sorting (lane S4, TRIAGE-1) also needs security.feedback selected, its own signed accept bound to that model and address (triage-consent.json) and a run the person starts on one project, and sends code an organization owns, or whose owner is not known, only to a judge on this machine (JUDGE-1)",
	},
	{
		ID: "llm.wire", Pkg: "internal/llmwire", Kind: egressRemote,
		Reaches:  "the OpenAI-compatible endpoint its caller names (today the judge lane), through the caller's own HTTP client",
		Triggers: []egressTrigger{trigDaemonLoop, trigUserAction, trigUserCommand},
		Gate:     "a caller lane's configured endpoint (each caller's own row states its gate); the package builds no HTTP client and dials nothing on its own (E1.1c)",
	},
	{
		ID: "guard.cloud", Pkg: "internal/guard/notify", Kind: egressRemote,
		Reaches:  "config-declared guard webhooks, the guard LLM judge and reputation lookups",
		Triggers: []egressTrigger{trigDaemonLoop},
		Gate:     "`[guard.cloud] enabled` (explicit opt-in); the endpoint allow-list is derived from configured destinations only",
	},
	{
		ID: "email", Pkg: "internal/notify/email", Kind: egressRemote,
		Reaches:  "the configured SMTP server",
		Triggers: []egressTrigger{trigDaemonLoop},
		Gate:     "an [email] section configured for alert or digest delivery",
	},
	{
		ID: "otel.export", Pkg: "internal/exporter/otel", Kind: egressRemote,
		Reaches:  "the configured OTLP/HTTP endpoint",
		Triggers: []egressTrigger{trigDaemonLoop},
		Gate:     "`[exporter.otel] enabled` (default off)",
	},
	{
		ID: "selfobs.export", Pkg: "internal/selfobs/emit/otelsink", Kind: egressRemote,
		Reaches:  "the org gateway's OTLP/HTTP endpoint",
		Triggers: []egressTrigger{trigDaemonLoop},
		Gate:     "[selfobs] configured with the enrolment credential",
		Pins:     []string{"selfobs_test.go"},
	},
	{
		ID: "mcp.egress", Pkg: "internal/mcpegress", Kind: egressRemote,
		Reaches:  "admin-supplied MCP upstream URLs, through an SSRF-safe dialer (internal/netpolicy); and the SandHold org connection's client to the org's SandHold node (cmd/observer/sandbox_sandhold_org.go: the node's exact origin, no redirects)",
		Triggers: []egressTrigger{trigAIClient, trigUserCommand, trigUserAction, trigDaemonLoop},
		Gate:     "`[mcp_relay].enabled` (default off); for the SandHold node, a user's `observer sandbox connect --org` or a user-launched sandboxed terminal on the sandhold row connected through the org; an AI app's loopback request to /api/sdk/sandbox/* carrying an app token a person minted, for an app box on the sandhold row connected through the org (the apps.sandbox component selected, consent recorded, the org's SandHold box policy applied at create and at each extension), and the daemon's own deletes of those app boxes: a box past its deadline, the boxes of an app revoked since, the sweep of the boxes an earlier daemon start left, and each box the daemon holds when it stops; on Terminals > Sandboxes (owner-local, confirm token), the advisor's buttons (GET and POST /api/terminal/sandbox/sandhold/advise, the node's /v1/advise) and the plan route (GET /api/terminal/sandbox/sandhold/plan, the node's /v1/offer), each call through the org connection's client; the tab never reads an org connection's plan on its own (no Refresh, no read on show, on focus or every 5 minutes: an org's use is the organization's), and the daemon refuses a read the tab marks automatic (?auto=1) for an org connection's record before it builds the client (409 plan_auto_off), so only a plan read asked for by hand reaches the node for it",
		Pins:     []string{"mcprelay_privacy_test.go"},
	},
	{
		ID: "mcp.relay", Pkg: "internal/mcprelay", Kind: egressRemote,
		Reaches:  "the org's MCP policy front and node-local MCP servers; the org's Agent Access STS token endpoint (RFC 8693 exchange of the enrolment bearer, DPoP-bound), also for the SandHold org connection, whose resource is only the SandHold node's exact address",
		Triggers: []egressTrigger{trigAIClient, trigUserCommand, trigUserAction, trigDaemonLoop},
		Gate:     "`[mcp_relay].enabled` (default off) on an enrolled node; for SandHold, a user's `observer sandbox connect --org`, a user-launched sandboxed terminal connected through the org, an AI app's loopback request for an app box on that connection (an app token a person minted, the apps.sandbox component selected) or the daemon's own deletes of those app boxes (a box past its deadline, the boxes of an app revoked since, the sweep of the boxes an earlier daemon start left, and each box the daemon holds when it stops), or, on Terminals > Sandboxes (owner-local, confirm token), the advisor's buttons and the plan route (each call mints or reuses a 5-minute token for the node's exact address; the tab never reads an org connection's plan on its own, and the daemon refuses an automatic (?auto=1) plan read of an org connection's record before it builds any credential, so no token is minted or exchanged on show, on focus or every 5 minutes), the STS being the issuer the org's signed managed body names or the enrolled org server's origin",
		Pins:     []string{"mcprelay_privacy_test.go"},
	},
	{
		ID: "sandbox.egress", Pkg: "internal/sandboxnet", Kind: egressRemote,
		Reaches:  "the internet for a sandboxed agent through the egress gateway (host-local and private ranges refused), and the loopback proxy; for the container driver's first-start install, only the tool's documented install hosts (the gateway's host allow-list, lane SBX-P3C), and those same hosts' registry metadata for the install version picker (lane LEFT-SBX); for a Try this upgrade trial, only the package manager's registry hosts that the machine's and the organization's host lists also pass (the run record's egress_allow_hosts, lane S7)",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a user-launched sandboxed terminal in the network tier ([terminal.sandbox], default off); the install gateway only with [terminal.sandbox.oci].install_cache on and after the user's yes on the run's terminal; the version picker's read only on the user's click in the Container sandboxes card, with install_cache on; an upgrade trial only after a person's agreement on the finding drawer or `observer security upgrade try --agree` (held for a person and refused for an agent, R-165 and R-168), with sandboxed terminals on",
	},
	{
		ID: "winrelay", Pkg: "internal/winrelaysvc", Kind: egressRemote,
		Reaches:  "Observer's own proxy on loopback and, only when no connection to it opens, the provider host of the request's lane (api.anthropic.com for claude-code); the request is the AI client's own, passed through",
		Triggers: []egressTrigger{trigAIClient},
		Gate:     "`observer relay serve` on the Windows host, refused until live checks LC6 and LC14 pass (winrelay.Gate, DEC-12); each fail-open forward is recorded in the bypass journal first and refused when it cannot be",
		Pins:     []string{"winrelay_test.go"},
	},
	{
		ID: "diag.probe", Pkg: "internal/diag", Kind: egressRemote,
		Reaches:  "a TCP reachability probe of the configured native-console OTLP collector address",
		Triggers: []egressTrigger{trigUserCommand},
		Gate:     "the user runs `observer doctor`",
	},
	{
		// Security gap closure lane S9: does a leaked secret still work.
		ID: "security.secret-check", Pkg: "internal/seclivenessnet", Kind: egressRemote,
		Reaches:  "the key's own issuer and nobody else, the one host of its issuer row (internal/secliveness): api.github.com (GET /user), sts.amazonaws.com (GetCallerIdentity, SigV4-signed: the key id and a signature, never the secret key), slack.com (POST /api/auth.test) or api.stripe.com (GET of a customer id no account has); HTTPS only, a request for any other host is not sent, no proxy from the environment, no redirect followed, no cookie jar, 10 s per check; the value read again from the file is sent once in the Authorization header and never stored, logged or put in a URL; at most 8 KiB of the answer is read for the issuer's error code and then discarded",
		Triggers: []egressTrigger{trigUserCommand, trigUserAction},
		Gate:     "security.secret-check selected (opt-in, off in every edition) and, on a managed machine, allowed by the organization's own node.components policy (componentstate.Snapshot.OrgAllows); the one-time signed accept of that key's issuer (secret-check-consent-<issuer>.json, one per issuer) that names what is sent and to whom; then one check a person starts on one open secret finding, with `observer security secret check <finding>` or the finding drawer's button (POST /api/security/secret-check/run, owner-local, under the prefix R-165 reserves): never on a schedule, never by an agent (R-165 denies the verbs and the route prefix); linked only into the cmd layer, the dashboard reaching it through an injected seam",
		Pins:     []string{"security_secret_check_egress_test.go"},
	},
	// Known limit: cmd/observer is one blanket remote row. The check works
	// per package, so a new direct network call added anywhere in
	// cmd/observer passes without a row of its own; it is held to this row's
	// Reaches list by review only (SHR-3 residuals).
	{
		ID: "cmd.observer", Pkg: "cmd/observer", Kind: egressRemote,
		Reaches:  "the composition layer: loopback probes of its own daemon, proxy and dashboard, loopback local model servers (setup wizard), a remote instance's status over a loopback SSH forward, [observability.alerts] webhooks, its Slack incoming webhook (hooks.slack.com / hooks.slack-gov.com only, no redirects) and its PagerDuty Events API v2 key (events.pagerduty.com/v2/enqueue only, no redirects) and [remote.notify] notifications, and a self-hosted telemetry reporter's register and consent routes (POST /v1/register, /v1/consent, /v1/consent/deep; see telemetry.rail), and the person's own ssh client started with one fixed read-only command for a host scan (`observer security scan host --ssh`, the Infrastructure security page's Hosts card; internal/sechost, ledger SECHOST-1), and the person's own Prowler started with a fixed, checked argument list against a cloud account they registered with a named accept (`observer security cloud scan`, the Infrastructure security page's Cloud card; it reads the account's settings from the cloud provider's own APIs with the person's own login, and Observer passes no key; internal/seccloud, ledger SECCLOUD-1); every other egress it composes goes through a lane above",
		Triggers: []egressTrigger{trigUserCommand, trigDaemonLoop, trigUserAction},
		Gate:     "per call: a user command, or the config section that enables the feature (alert webhooks and remote notify are off by default)",
		Pins:     []string{"remotenotify_boundary_test.go"},
	},

	// --- local: loopback, owner-only sockets and pipes, local processes ---
	{
		ID: "antigravity.ls", Pkg: "internal/adapter/antigravity", Kind: egressLocal,
		Reaches:  "the Antigravity language server on 127.0.0.1 (its own self-signed TLS)",
		Triggers: []egressTrigger{trigWatcher},
		Gate:     "the Antigravity adapter is enabled and its language server is running",
	},
	{
		ID: "localipc", Pkg: "internal/localipc", Kind: egressLocal,
		Reaches:  "an owner-only unix socket or named pipe",
		Triggers: []egressTrigger{trigUserCommand, trigAIClient},
		Gate:     "same-user local IPC only",
	},
	{
		ID: "security.quickscan", Pkg: "internal/secipc", Kind: egressLocal,
		Reaches:  "the daemon's owner-only quick-scan endpoint (a unix socket under a 0700 directory, or an owner-only named pipe), never TCP and never off the machine",
		Triggers: []egressTrigger{trigAIClient, trigDaemonLoop},
		Gate:     "the security module is active; same-user local IPC only; the hook asks only at an agent commit or push (security plan section 4.8, JSP-11)",
	},
	{
		ID: "security.ask", Pkg: "internal/secask", Kind: egressLocal,
		Reaches:  "the daemon's owner-only security ask endpoint, through internal/localipc (a unix socket under a 0700 directory, or an owner-only named pipe), never TCP and never off the machine",
		Triggers: []egressTrigger{trigHookProcess, trigDaemonLoop},
		Gate:     "`security.deps` active, an install command (or a manifest edit), an online-cache miss for a package name, the install-gate wait (default 1.5 s); the daemon serves it only while online checks are on and disclosed (security plan section 8.3, JSP-11)",
	},
	{
		ID: "promptjudge.ask", Pkg: "internal/promptjudgeipc", Kind: egressLocal,
		Reaches:  "the daemon's owner-only prompt judge endpoint, through internal/localipc (a unix socket under a 0700 directory, or an owner-only named pipe), never TCP and never off the machine; the daemon then judges through the org relay lane (internal/orgclient), not this package",
		Triggers: []egressTrigger{trigHookProcess, trigDaemonLoop},
		Gate:     "a prompt-gate hook on a managed node whose signed guard posture says the organization's prompt judge is active (planeb.admission with node_lane, enforce.admission held); individual nodes never dial it (P-228 phase 2, lane adm-2)",
	},
	{
		ID: "sandbox.relay", Pkg: "internal/sandboxrelayd", Kind: egressLocal,
		Reaches:  "the capture relay's owner-only local endpoints: a sandbox box's per-run relay socket (served by the host helper) and the daemon's link endpoint under the observer directory (an owner-only named pipe on native Windows, the MXC row, lane SBX-P6, whose box reaches its helper on the run's token-checked loopback port served by cmd/observer); the package itself never dials TCP and never leaves the machine",
		Triggers: []egressTrigger{trigAIClient, trigUserAction},
		Gate:     "a user-launched sandboxed terminal (the Sandboxes and VMs module active); same-user local IPC only, peer uid checked, every frame keyed to the run (sandbox plan section 5.2, lane sbx-p2)",
	},
	{
		ID: "sandbox.engine", Pkg: "internal/sandboxengine", Kind: egressLocal,
		Reaches:  "the local Docker Engine or Podman API on its unix socket (the oci-runc sandbox driver): never TCP, never SSH and never off the machine; an image pull is the engine's own fetch, asked for only by the user's `observer sandbox oci pull` or `observer sandbox oci image pull`, or by a user-launched oci launch of Observer's default image by its signed digest (lane SBX-P3C)",
		Triggers: []egressTrigger{trigUserAction, trigUserCommand},
		Gate:     "the terminals.sandbox.oci driver selected in a [components] block, [terminal.sandbox].enabled true and oci-runc in [terminal.sandbox].backends; the socket must pass the no-symlink, owner and identity checks first (sandbox plan section 4.6, lane SBX-P3A)",
	},
	{
		ID: "sandbox.vmm", Pkg: "internal/sandboxvmm", Kind: egressLocal,
		Reaches:  "the per-run Cloud Hypervisor VMM's REST API socket and its hybrid vsock socket, both unix sockets in the run's 0700 state dir (the cloud-hypervisor microVM sandbox driver): never TCP and never off the machine; the VM has no network device",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "the terminals.sandbox.vm driver selected in a [components] block, [terminal.sandbox].enabled true and cloud-hypervisor in [terminal.sandbox].backends; dialled only by the run's own host helper after a user launch (sandbox plan section 13 P4, lane SBX-P4)",
	},
	{
		ID: "attachsock", Pkg: "internal/attachsock", Kind: egressLocal,
		Reaches:  "the session-attach control channel (owner-only socket or pipe)",
		Triggers: []egressTrigger{trigUserCommand},
		Gate:     "same-user local IPC only",
	},
	{
		ID: "inspectionbroker", Pkg: "internal/intervention/inspectionbroker", Kind: egressLocal,
		Reaches:  "the privileged process-identity broker's unix socket",
		Triggers: []egressTrigger{trigUserAction, trigDaemonLoop},
		Gate:     "the broker is installed by the operator",
	},
	{
		ID: "sshforward", Pkg: "internal/sshforward", Kind: egressLocal,
		Reaches:  "the loopback end of an `ssh -L` forward (the ssh process carries the bytes)",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "the user switches to a remote instance",
	},
	{
		ID: "security.dast", Pkg: "internal/secdastnet", Kind: egressLocal,
		Reaches:  "ONE development server the developer names on this machine: the host must be localhost or a loopback literal with a port, it is resolved once and every address must be loopback (127.0.0.0/8 or ::1, secdast.IsLoopbackAddr; a NAT64 or 6to4 form is refused), each connection dials that pinned address through a Control hook that refuses any non-loopback address; plain GETs only (at most 16 per run, 32 round trips with same-origin redirects), no proxy, cookie jar, credential or body, no redirect off the origin, bodies capped at 256 KiB, 5 s per request and 30 s per run",
		Triggers: []egressTrigger{trigUserCommand},
		Gate:     "security.dast selected (opt-in, plan 14.9 and 14.13), `observer security dast <url>` or the Code security DAST card's Run (POST /api/security/dast/run, owner-local, under the prefix R-165 reserves) started by the developer (never an agent: R-165 denies the verb, the accept, the record and the route prefix) after its one-time signed accept (dast-consent.json, version 2); linked only into the cmd layer, the dashboard reaching it through an injected seam (lane M3L-5; security coverage gaps plan item 1)",
		Pins:     []string{"security_dast_egress_test.go"},
	},
	{
		ID: "security.assess.replay", Pkg: "internal/secassessreplay", Kind: egressLocal,
		Reaches:  "ONE unix socket inside a throwaway folder Observer made itself (mode 0700, under the machine's temp folder, removed when the replay ends): the clean box's relay listens on it and passes each connection to the app's loopback port INSIDE the box's own private network namespace (bubblewrap --unshare-net, so the box has no route to the host or the network); the host speaks HTTP over that socket to the app (the finding's stored attack, control and setup requests, redirects not followed, bodies capped at 64 KiB, 20 s per request); it also starts bubblewrap and the observer binary's own relay with fixed argv; no network address is ever dialled, and nothing leaves the machine",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a person's click on Replay this finding (POST /api/security/assessments/replay, owner-local with a confirm token; a replay asked by a process an agent started is held for a person's confirmation by R-168 and an agent can never confirm), on a finished penetration test with a stored checked result; Linux and WSL2 with bubblewrap only; nothing starts a replay on its own; linked only into the cmd layer, the dashboard reaching it through an injected seam (dashapi.Replay; lane A2 of the security gap closure plan)",
	},
	{
		ID: "security.assess.apitest", Pkg: "internal/secassessapinet", Kind: egressLocal,
		Reaches:  "ONE app the developer names on this machine for an API access test: the base address must be http with localhost or a loopback literal and a port; the host is resolved once, every address must be loopback (127.0.0.0/8 or ::1), and each connection dials that pinned address through a Control hook that refuses any non-loopback address; plain HTTP, no proxy, no cookie, no redirect followed, the path must stay on the base origin, the test account's token or key goes in one header of the request and is hidden in every record and answer, bodies capped and timeouts set by `[security.assessments] api_max_body_kib` and `api_timeout_seconds`, at most `api_max_requests` requests per run; nothing leaves the machine",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a person's click on Start in the API access test card (POST /api/security/assessments/launch with kind api_access_test, owner-local with a confirm token; a start asked by a process an agent started is held for a person's confirmation by R-168 and an agent can never confirm); calls that change data run only with the person's tick; the accounts are the ones the person saved in the keychain; nothing starts a test on its own; linked only into the cmd layer, the dashboard reaching it through an injected seam (dashapi.APITest; lane A5 of the security gap closure plan)",
		Pins:     []string{"secassess_apitest_egress_test.go"},
	},

	// --- listen-only: serves, never dials ---------------------------------
	{ID: "dashboard", Pkg: "internal/intelligence/dashboard", Kind: egressListen, Reaches: "the loopback dashboard's HTTP and websocket handlers"},
	{ID: "dashboard.webapp", Pkg: "internal/intelligence/dashboard/webapp", Kind: egressListen, Reaches: "the embedded web app handler"},
	{ID: "dashapi", Pkg: "internal/dashapi", Kind: egressListen, Reaches: "dashboard route vocabulary (handler types)"},
	{ID: "metrics", Pkg: "internal/metrics", Kind: egressListen, Reaches: "the /metrics handler"},
	{ID: "obs.httpapi", Pkg: "internal/obs/httpapi", Kind: egressListen, Reaches: "Plane A observability routes on the dashboard"},
	{ID: "ingest.browser", Pkg: "internal/ingest/browser", Kind: egressListen, Reaches: "the loopback browser-extension ingest listener"},
	{ID: "ingest.otlp", Pkg: "internal/ingest/otlp", Kind: egressListen, Reaches: "the OTLP gRPC and HTTP receiver (HTTP /v1/{logs,traces,metrics}, plus /api/public/otel/v1/traces, the Langfuse SDK exporter's traces path, an alias of /v1/traces behind the same guards)"},
	{ID: "processobs.bridge", Pkg: "internal/processobs/bridge", Kind: egressListen, Reaches: "the cross-OS process-capture listener and pipe transport"},
	{ID: "remotecfg", Pkg: "internal/remotecfg", Kind: egressListen, Reaches: "a loopback port probe while arming remote access"},
	{ID: "proxy.handover", Pkg: "internal/listenhandover", Kind: egressListen, Reaches: "the API proxy's own listening socket: bound or adopted on the configured proxy address, duplicated and passed across the daemon's in-place re-exec so a restart keeps the port answering (L-168); never dials"},
	{ID: "proxy.tunnel", Pkg: "internal/tunnelpipe", Kind: egressListen, Reaches: "the proxy's opaque tunnels (the OpenCode Zen pass-through and the hosted box relay): copies bytes both ways between the connection the proxy accepted and the one proxy.upstream dialed, with idle, lifetime and wind-down limits (v1.49.2, ZEN-1/ZEN-2); opens no connection itself"},

	// --- address-only: types and parsing, no connection --------------------
	{ID: "config", Pkg: "internal/config", Kind: egressAddress, Reaches: "host and port validation"},
	{ID: "dataauthority", Pkg: "internal/dataauthority", Kind: egressAddress, Reaches: "IP classification"},
	{ID: "agentid", Pkg: "internal/agentid", Kind: egressAddress, Reaches: "IP parsing"},
	{ID: "hook", Pkg: "internal/hook", Kind: egressAddress, Reaches: "IP parsing while registering hooks"},
	{ID: "hookliveness", Pkg: "internal/hookliveness", Kind: egressAddress, Reaches: "loopback classification of hook env base URLs"},
	{ID: "sshspec", Pkg: "internal/sshspec", Kind: egressAddress, Reaches: "SSH target parsing"},
	{ID: "telemetrywire", Pkg: "internal/telemetrywire", Kind: egressAddress, Reaches: "endpoint parsing"},
	{ID: "vendorsurface", Pkg: "internal/vendorsurface", Kind: egressAddress, Reaches: "endpoint parsing"},
	{ID: "mcpintel.discover", Pkg: "internal/mcpintel/discover", Kind: egressAddress, Reaches: "endpoint formatting"},
	{ID: "netpolicy", Pkg: "internal/netpolicy", Kind: egressAddress, Reaches: "the pure IP classification and dial-control hook mcp.egress dials through"},
	{ID: "ipclass", Pkg: "internal/ipclass", Kind: egressAddress, Reaches: "the one IP classifier (netpolicy and the guard network rules R-174..R-176 classify through it)"},
	{ID: "policy", Pkg: "internal/policy", Kind: egressAddress, Reaches: "host and IP parsing for the guard network rules R-174..R-179 (judges a command line; opens no connection)"},
	{ID: "processobs", Pkg: "internal/processobs", Kind: egressAddress, Reaches: "endpoint formatting"},
	{ID: "processbridge.setup", Pkg: "internal/processbridge/setup", Kind: egressAddress, Reaches: "endpoint parsing"},
	{ID: "ingest.hostguard", Pkg: "internal/ingest/hostguard", Kind: egressAddress, Reaches: "Host header and peer address checks"},
	{ID: "secsurface", Pkg: "internal/secsurface", Kind: egressAddress, Reaches: "the Domains check's pure core: address classification (net, net/netip), TLS version names (crypto/tls constants) and the public suffix list (golang.org/x/net/publicsuffix); it opens no connection, internal/secsurfacenet dials (imports_test.go)"},
	{ID: "docextract", Pkg: "internal/docextract", Kind: egressAddress, Reaches: "golang.org/x/net/html as an HTML tokenizer for attached files (no link a document names is fetched; the file-extraction child links no dialing package, docextract_child_test.go; FILES-READ-1, FILES-PROC-1)", Pins: []string{"docextract_child_test.go"}},
	// The InstaBox hosted row: its REST API and the terminal WebSocket on
	// the same origin (no SSH, no vendor CLI).
	{
		ID: "sandbox.remote.instabox", Pkg: "internal/sandboxremote/instabox", Kind: egressRemote,
		Reaches:  "InstaBox's API (api.instabox.sh: the /v1 machine, operation, exec and file routes over HTTPS with no redirects, and the terminal WebSocket on the same origin)",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a user-launched sandboxed terminal on the instabox row (listed in backends, the terminals.sandbox.instabox component active, consent recorded) or a user's confirm in the leftover-box list (I6); the probe never calls it",
		Pins:     []string{"sandbox_remote_egress_test.go"},
	},
}

// egressPlannedLane is a lane a plan of record names but that is not built.
// It is documentation with one check: once its package exists with a network
// import, it must be promoted to egressLanes with its real gate.
type egressPlannedLane struct {
	ID       string
	Pkg      string // the package the plan names; "" when not named yet
	Reaches  string
	Triggers []egressTrigger
	Gate     string
	Source   string // the plan section and ledger row that own it
}

// egressPlannedLanes are the future lanes the security and sandbox plans name.
var egressPlannedLanes = []egressPlannedLane{
	{
		ID: "sandbox.remote", Pkg: "",
		Reaches:  "the hosted sandbox providers not built yet (Codespaces through gh, Coder, Kubernetes agent-sandbox, AWS AgentCore), one package per provider driver; E2B, Modal, Vercel Sandbox and Daytona are live rows (sandbox.remote.*)",
		Triggers: []egressTrigger{trigUserAction},
		Gate:     "a user-launched session or an explicit user action only (I6); probes stay local; the driver component active",
		Source:   "sandbox plan section 11.3 and P7, invariant I6",
	},
}

// egressNetworkImports are the import paths that make a package a network
// importer. An entry ending in "/" matches the path and every subpackage.
var egressNetworkImports = []string{
	"net",
	"net/http",
	"net/http/httputil",
	"net/smtp",
	"net/rpc",
	"net/rpc/jsonrpc",
	"crypto/tls",
	"google.golang.org/grpc",
	"github.com/coder/websocket/",
	"github.com/gorilla/websocket/",
	"nhooyr.io/websocket/",
	"golang.org/x/net/",
	"golang.org/x/crypto/ssh/",
	"go.opentelemetry.io/otel/exporters/otlp/",
	"github.com/nats-io/nats.go/",
	"github.com/nats-io/nats-server/",
	// Owner-only Windows named pipes (dial and listen).
	"github.com/Microsoft/go-winio/",
	// Azure SDK clients (Blob, Key Vault, identity) all reach Azure.
	"github.com/Azure/azure-sdk-for-go/",
	// The Google client and OSV API modules OSV-SCALIBR's walker and
	// matchers link (security plan section 8.4, JSP-9b audit, P-019): a
	// module package that imported one directly would need a lane row; the
	// facade reaches them only through SCALIBR
	// (security_scalibr_binary_test.go pins that).
	"cloud.google.com/go/",
	"golang.org/x/oauth2/",
	"google.golang.org/api/",
	"osv.dev/bindings/go/",
	"deps.dev/api/",
	// Named by the sandbox plan's P7 drivers; listed now so they cannot
	// arrive undeclared.
	"k8s.io/client-go/",
	"github.com/aws/aws-sdk-go-v2/",
	// Modal's Go SDK (the modal hosted driver, lane SBX-P7).
	"github.com/modal-labs/modal-client/go/",
}

// isNetworkImport reports whether path is in egressNetworkImports.
func isNetworkImport(path string) bool {
	for _, p := range egressNetworkImports {
		if strings.HasSuffix(p, "/") {
			base := strings.TrimSuffix(p, "/")
			if path == base || strings.HasPrefix(path, p) {
				return true
			}
			continue
		}
		if path == p {
			return true
		}
	}
	return false
}

// egressDialSymbols are the selectors that open an outbound connection, per
// import path. "*" means any use of the package. A listen-only or
// address-only row may reference none of them.
var egressDialSymbols = map[string][]string{
	"net":                        {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Dialer"},
	"net/http":                   {"Get", "Head", "Post", "PostForm", "Client", "DefaultClient", "DefaultTransport", "Transport"},
	"net/http/httputil":          {"ReverseProxy", "NewSingleHostReverseProxy"},
	"net/smtp":                   {"Dial", "SendMail", "NewClient"},
	"crypto/tls":                 {"Dial", "DialWithDialer", "Dialer", "Client"},
	"google.golang.org/grpc":     {"Dial", "DialContext", "NewClient"},
	"github.com/coder/websocket": {"Dial"},
	"golang.org/x/crypto/ssh":    {"Dial", "NewClient", "NewClientConn"},
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp": {"*"},
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc": {"*"},
}

// egressPkgInfo is one module package of the node closure on one GOOS.
type egressPkgInfo struct {
	Rel     string
	Dir     string
	Files   []string
	Imports []string
}

// egressGOOS are the platforms whose node closure is checked.
var egressGOOS = []string{"linux", "windows", "darwin"}

var (
	egressClosureMu sync.Mutex
	egressClosures  = map[string]map[string]egressPkgInfo{}
)

// egressClosure returns the module packages of ./cmd/observer's dependency
// closure on goos, keyed by module-relative path. Cached per GOOS.
func egressClosure(t *testing.T, goos string) map[string]egressPkgInfo {
	t.Helper()
	egressClosureMu.Lock()
	defer egressClosureMu.Unlock()
	if c, ok := egressClosures[goos]; ok {
		return c
	}
	cmd := exec.Command("go", "list", "-deps", "-f",
		"{{if not .Standard}}{{.ImportPath}}\t{{.Dir}}\t{{join .GoFiles \",\"}}\t{{join .Imports \",\"}}{{end}}",
		"./cmd/observer")
	cmd.Dir = repoRoot(t)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps ./cmd/observer (GOOS=%s) failed: %v\n%s", goos, err, out)
	}
	c := map[string]egressPkgInfo{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 || !strings.HasPrefix(f[0], modulePath) {
			continue
		}
		info := egressPkgInfo{Rel: strings.TrimPrefix(f[0], modulePath), Dir: f[1]}
		if f[2] != "" {
			info.Files = strings.Split(f[2], ",")
		}
		if f[3] != "" {
			info.Imports = strings.Split(f[3], ",")
		}
		c[info.Rel] = info
	}
	// Non-vacuous: the closure must hold the binary itself and a known
	// network lane, so a broken listing cannot pass silently.
	for _, must := range []string{"cmd/observer", "internal/proxy"} {
		if _, ok := c[must]; !ok {
			t.Fatalf("GOOS=%s: node closure lacks %s (%d module packages); the egress guard would be vacuous", goos, must, len(c))
		}
	}
	egressClosures[goos] = c
	return c
}

// networkImportsOf returns the network imports among imports, sorted.
func networkImportsOf(imports []string) []string {
	var out []string
	for _, imp := range imports {
		if isNetworkImport(imp) {
			out = append(out, imp)
		}
	}
	sort.Strings(out)
	return out
}

// egressLaneByPkg indexes egressLanes by package.
func egressLaneByPkg() map[string]egressLane {
	m := make(map[string]egressLane, len(egressLanes))
	for _, l := range egressLanes {
		m[l.Pkg] = l
	}
	return m
}

// TestEgressLaneTableWellFormed checks the table itself; no toolchain.
func TestEgressLaneTableWellFormed(t *testing.T) {
	root := repoRoot(t)
	public := inPublicTree(root)
	ids := map[string]bool{}
	pkgs := map[string]bool{}
	for _, l := range egressLanes {
		if l.ID == "" || l.Pkg == "" || l.Reaches == "" {
			t.Errorf("lane %+v: ID, Pkg and Reaches are required", l)
		}
		if ids[l.ID] {
			t.Errorf("duplicate lane id %q", l.ID)
		}
		ids[l.ID] = true
		if pkgs[l.Pkg] {
			t.Errorf("duplicate lane package %q: one row per package", l.Pkg)
		}
		pkgs[l.Pkg] = true
		switch l.Kind {
		case egressRemote, egressLocal:
			if len(l.Triggers) == 0 || l.Gate == "" {
				t.Errorf("lane %q (%s) dials: it must name its triggers and the gate in front of it", l.ID, l.Kind)
			}
		case egressListen, egressAddress:
			if len(l.Triggers) != 0 || l.Gate != "" {
				t.Errorf("lane %q (%s) opens no connection: triggers and gate belong to dialing lanes only", l.ID, l.Kind)
			}
		default:
			t.Errorf("lane %q: unknown kind %q", l.ID, l.Kind)
		}
		for _, pin := range l.Pins {
			if _, err := os.Stat(filepath.Join(root, "tests", "invariant", pin)); err != nil {
				// A pin that imports a private-only package (the org
				// server's config, for the pricing feed's lock-step pin) is
				// swept from the public tree by scripts/release.sh; the
				// private tree still requires every pin.
				if public && errors.Is(err, fs.ErrNotExist) {
					t.Logf("lane %q pin %s: absent on the public tree (private-only importer)", l.ID, pin)
					continue
				}
				t.Errorf("lane %q names pin %s, which does not exist: %v", l.ID, pin, err)
			}
		}
	}
	for _, p := range egressPlannedLanes {
		if p.ID == "" || p.Reaches == "" || p.Gate == "" || p.Source == "" || len(p.Triggers) == 0 {
			t.Errorf("planned lane %+v: ID, Reaches, Triggers, Gate and Source are required", p)
		}
		if ids[p.ID] {
			t.Errorf("planned lane id %q collides with another lane", p.ID)
		}
		ids[p.ID] = true
		if p.Pkg != "" && pkgs[p.Pkg] {
			t.Errorf("planned lane %q names package %s, which already has a live row", p.ID, p.Pkg)
		}
	}
}

// TestEgressLanesDeclared is the primary guard: every module package of the
// node binary that directly imports a network package has a row.
func TestEgressLanesDeclared(t *testing.T) {
	toolchainTest(t)
	declared := egressLaneByPkg()
	for _, goos := range egressGOOS {
		for rel, info := range egressClosure(t, goos) {
			nets := networkImportsOf(info.Imports)
			if len(nets) == 0 {
				continue
			}
			if _, ok := declared[rel]; !ok {
				t.Errorf("GOOS=%s: %s imports %s but is not a declared egress lane. Node network access "+
					"happens only through the lanes in tests/invariant/egress_lanes_test.go: add a row with "+
					"its kind, what it reaches, its triggers and its gate, and SHR-3 in docs/security.md when "+
					"it can leave the machine", goos, rel, strings.Join(nets, ", "))
			}
		}
	}
}

// TestEgressLanesNotStale fails when a live row's package left the node
// closure or no longer imports a network package on any checked GOOS.
func TestEgressLanesNotStale(t *testing.T) {
	toolchainTest(t)
	root := repoRoot(t)
	public := inPublicTree(root)
	for _, l := range egressLanes {
		// A lane in a private-only package (internal/obs/httpapi, the Plane A
		// routes) has no source on the public tree, whose binary links the
		// obs stub instead; the private tree still holds it to the closure.
		if public && !dirExists(root, l.Pkg) {
			continue
		}
		var present, networked bool
		for _, goos := range egressGOOS {
			info, ok := egressClosure(t, goos)[l.Pkg]
			if !ok {
				continue
			}
			present = true
			if len(networkImportsOf(info.Imports)) > 0 {
				networked = true
			}
		}
		switch {
		case !present:
			t.Errorf("lane %q: %s is not in the node binary's closure on %v; delete or move the row", l.ID, l.Pkg, egressGOOS)
		case !networked:
			t.Errorf("lane %q: %s no longer imports a network package; delete the row", l.ID, l.Pkg)
		}
	}
}

// TestEgressLaneKindsHonest fails when a listen-only or address-only row
// references an outbound dial symbol in its non-test source.
func TestEgressLaneKindsHonest(t *testing.T) {
	toolchainTest(t)
	declared := egressLaneByPkg()
	for _, goos := range egressGOOS {
		for rel, info := range egressClosure(t, goos) {
			l, ok := declared[rel]
			if !ok || l.Kind.dials() {
				continue
			}
			for _, hit := range dialSymbolUses(t, info) {
				t.Errorf("GOOS=%s: lane %q is declared %s but %s; make it a %s or %s lane with its triggers "+
					"and gate", goos, l.ID, l.Kind, hit, egressRemote, egressLocal)
			}
		}
	}
}

// TestEgressPlannedLanesNotYetLive fails when a planned lane's package has
// landed with a network import: it must become a live row with its gate.
func TestEgressPlannedLanesNotYetLive(t *testing.T) {
	toolchainTest(t)
	for _, p := range egressPlannedLanes {
		if p.Pkg == "" {
			continue
		}
		for _, goos := range egressGOOS {
			info, ok := egressClosure(t, goos)[p.Pkg]
			if ok && len(networkImportsOf(info.Imports)) > 0 {
				t.Errorf("GOOS=%s: planned lane %q (%s) has landed in %s with a network import; move it to "+
					"egressLanes with its real gate and update SHR-3", goos, p.ID, p.Source, p.Pkg)
			}
		}
	}
}

// dialSymbolUses parses info's Go files and returns a description of every
// selector that names an egressDialSymbols entry.
func dialSymbolUses(t *testing.T, info egressPkgInfo) []string {
	t.Helper()
	var hits []string
	fset := token.NewFileSet()
	for _, name := range info.Files {
		path := filepath.Join(info.Dir, name)
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		local := map[string][]string{} // local package name -> dial symbols
		for _, spec := range f.Imports {
			ipath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			syms, ok := egressDialSymbols[ipath]
			if !ok {
				continue
			}
			name := ipath[strings.LastIndex(ipath, "/")+1:]
			if spec.Name != nil {
				name = spec.Name.Name
			}
			if name == "_" || name == "." {
				continue
			}
			local[name] = syms
		}
		if len(local) == 0 {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			syms, ok := local[id.Name]
			if !ok {
				return true
			}
			for _, s := range syms {
				if s == "*" || s == sel.Sel.Name {
					hits = append(hits, fmt.Sprintf("%s uses %s.%s", fset.Position(sel.Pos()), id.Name, sel.Sel.Name))
					break
				}
			}
			return true
		})
	}
	return hits
}
