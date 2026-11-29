package proxy

import (
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// wsupgrade.go - what the proxy does with a websocket upgrade request
// (post-Agent-Access backlog item 14 follow-up 2).
//
// A websocket upgrade is tunnelled opaquely by serveUpgradePassthrough: the
// proxy never parses the frames, so a model turn carried over the socket
// writes NO api_turns row. For an endpoint that has an HTTP streaming
// equivalent, the least invasive way to keep that turn is to refuse the
// upgrade with 426 Upgrade Required, which a client built for this endpoint
// treats as "use HTTP instead".
//
// Grounding (openai/codex rust-v0.157.1, fetched from
// https://codeload.github.com/openai/codex/tar.gz/refs/tags/rust-v0.157.1):
//
//   - The Responses websocket is `<base_url>/responses` with the scheme
//     swapped to ws/wss (codex-api/src/endpoint/responses_websocket.rs calls
//     provider.websocket_url_for_path("/responses"); codex-api/src/provider.rs).
//   - It is tried only when the provider's `supports_websockets` is true:
//     the built-in `openai` provider sets it true, and `openai_base_url`
//     only overrides that built-in provider's base_url, so the
//     openai_base_url shape (what `observer codex` injects and what
//     `--write-config` writes) opens the websocket first. A custom
//     [model_providers.<id>] - including the `openai-observer` provider
//     `observer init` writes - defaults it to false and goes straight to
//     HTTP (model-provider-info/src/lib.rs).
//   - A handshake answered with 426 is mapped to
//     WebsocketStreamOutcome::FallbackToHttp (core/src/client.rs,
//     `status == StatusCode::UPGRADE_REQUIRED`), which calls
//     try_switch_fallback_transport -> force_http_fallback: websockets are
//     disabled for the rest of the session and the SAME request is sent
//     over HTTP streaming at once, with no retry and no user-visible error.
//     Any other non-101 status is an error that runs the retry budget
//     ("Reconnecting... n/m") before the same fallback - the multi-minute
//     "WebSocket wall" the old force_chatgpt_http knob was added for.
//
// Capability, not identity (CLAUDE.md #3): the rule keys on the endpoint
// the upgrade targets, never on which tool sent it. A Realtime upgrade
// (`/v1/realtime`) has no HTTP equivalent and keeps the passthrough, unless
// it resolved to the org AI Gateway: then the gateway_realtime row tunnels it
// to the gateway with the HTTP path's key substitution (lane W3-REALTIME,
// serveGatewayRealtimeTunnel), never the developer's own credentials
// (custody blocker G1). Its fact is set only by the call site in proxy.go,
// so until that call site sets it (merge-step patch MP-W3-5) the row is
// inert and a gateway-routed realtime upgrade answers 502 as before.

// upgradeDecision is what the proxy does with one websocket upgrade.
type upgradeDecision int

const (
	// upgradePassthrough tunnels the upgrade to the upstream (uncaptured).
	upgradePassthrough upgradeDecision = iota
	// upgradeHTTPFallback answers 426 so the client re-sends over HTTP,
	// where the proxy captures (and can compress) the turn.
	upgradeHTTPFallback
	// upgradeRefuseGateway answers 502: the org AI Gateway data plane is
	// HTTP-only and the passthrough would forward the developer's own
	// credentials to it (custody blocker G1).
	upgradeRefuseGateway
	// upgradeTunnelGateway tunnels a realtime upgrade that resolved to the
	// org AI Gateway to the gateway, with the HTTP path's key substitution:
	// every provider-credential shape the developer's request carries (the
	// credential headers, the ?key= query parameter, a key-carrying
	// WebSocket subprotocol) is stripped and the org-issued virtual key
	// attached (serveGatewayRealtimeTunnel). No api_turns row: the gateway
	// audits the session (one gw_audit row per response).
	upgradeTunnelGateway
)

// upgradeFacts are the request facts the upgrade rules read, resolved at
// the call site so the table itself stays pure.
type upgradeFacts struct {
	// forceChatGPTHTTP is [proxy].force_chatgpt_http.
	forceChatGPTHTTP bool
	// chatGPTTraffic: a chatgpt.com backend path or a ChatGPT-JWT request.
	chatGPTTraffic bool
	// httpEquivalent: the upgrade targets an endpoint with an HTTP streaming
	// equivalent the client falls back to (isResponsesEndpoint).
	httpEquivalent bool
	// gatewayRouted: the request resolved to the org AI Gateway.
	gatewayRouted bool
	// gatewayRealtime: the upgrade targets a realtime endpoint (its final
	// path segment after the lane strip, isRealtimeEndpoint) AND resolved
	// to the org AI Gateway (lane W3-REALTIME). Set only by the call site
	// (merge-step patch MP-W3-5); never set, the gateway_realtime row is
	// inert.
	gatewayRealtime bool
}

// upgradeRule is one row of the ordered upgrade table.
type upgradeRule struct {
	name     string
	match    func(upgradeFacts) bool
	decision upgradeDecision
}

// upgradeRules is walked top-down; the first match wins (CLAUDE.md #5).
// The HTTP-fallback rows sit ABOVE the gateway rows: a 426 never dials any
// upstream, so it is custody-safe, and the client's HTTP retry then reaches
// the gateway through the normal (auth-substituting) HTTP path. The
// realtime tunnel sits above the gateway refusal: a realtime endpoint has
// no HTTP equivalent, and the tunnel substitutes the key as the HTTP path
// does; every other upgrade routed to the gateway is still refused.
var upgradeRules = []upgradeRule{
	{"chatgpt_forced_http", func(f upgradeFacts) bool { return f.forceChatGPTHTTP && f.chatGPTTraffic }, upgradeHTTPFallback},
	{"http_equivalent_endpoint", func(f upgradeFacts) bool { return f.httpEquivalent }, upgradeHTTPFallback},
	{"gateway_realtime", func(f upgradeFacts) bool { return f.gatewayRouted && f.gatewayRealtime }, upgradeTunnelGateway},
	{"gateway_http_only", func(f upgradeFacts) bool { return f.gatewayRouted }, upgradeRefuseGateway},
}

// decideUpgrade returns what to do with a websocket upgrade.
func decideUpgrade(f upgradeFacts) (upgradeDecision, string) {
	for _, r := range upgradeRules {
		if r.match(f) {
			return r.decision, r.name
		}
	}
	return upgradePassthrough, "passthrough"
}

// httpEquivalentEndpoints are the final path segments of websocket
// endpoints that have an HTTP streaming equivalent a client falls back to
// on 426. One row per endpoint.
var httpEquivalentEndpoints = []string{
	// OpenAI Responses API websocket (codex `<base_url>/responses`; also the
	// chatgpt.com /backend-api/codex/responses shape).
	"responses",
}

// isResponsesEndpoint reports whether path's final segment is one of
// httpEquivalentEndpoints. Matching the last segment (not a prefix) covers
// every base_url shape: /v1/responses, /backend-api/codex/responses, and a
// custom upstream's /api/v1/responses after the /up/<id> strip.
func isResponsesEndpoint(path string) bool {
	return lastSegmentIn(path, httpEquivalentEndpoints)
}

// realtimeEndpoints are the final path segments of realtime websocket
// endpoints (the OpenAI Realtime API's /v1/realtime, and /realtime on a
// base URL that already ends in /v1): the gateway's realtime path serves
// them (lane W3-REALTIME). One row per endpoint.
var realtimeEndpoints = []string{
	"realtime",
}

// isRealtimeEndpoint reports whether path's final segment is one of
// realtimeEndpoints, the same last-segment match as isResponsesEndpoint.
func isRealtimeEndpoint(path string) bool {
	return lastSegmentIn(path, realtimeEndpoints)
}

// lastSegmentIn reports whether path's final segment (a trailing slash
// ignored) is one of segs, case-insensitively.
func lastSegmentIn(path string, segs []string) bool {
	path = strings.TrimRight(path, "/")
	last := path
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		last = path[i+1:]
	}
	for _, seg := range segs {
		if strings.EqualFold(last, seg) {
			return true
		}
	}
	return false
}

// upgradeFallbackMessage is the 426 body. Codex reads only the status.
const upgradeFallbackMessage = "observer: websocket transport is not captured by the proxy; use the HTTP streaming transport"

// writeUpgradeFallback answers a websocket upgrade with 426 Upgrade
// Required so the client re-sends the request over HTTP.
func writeUpgradeFallback(w http.ResponseWriter) {
	http.Error(w, upgradeFallbackMessage, http.StatusUpgradeRequired)
}

// gatewayCredentialSubprotocols are WebSocket subprotocol prefixes that
// carry a provider credential: a browser-built realtime client cannot set a
// header, so the OpenAI Realtime API also takes its key as the subprotocol
// "openai-insecure-api-key.<key>". The gateway tunnel strips every offered
// subprotocol with one of these prefixes, so a developer's key never reaches
// the gateway that way either (custody blocker G1). One row per shape;
// matched case-insensitively.
var gatewayCredentialSubprotocols = []string{
	"openai-insecure-api-key.",
}

// stripCredentialSubprotocols removes every Sec-WebSocket-Protocol entry
// that carries a provider credential (gatewayCredentialSubprotocols),
// keeping the others in order; the header is dropped when none is left.
func stripCredentialSubprotocols(h http.Header) {
	const name = "Sec-Websocket-Protocol"
	vals := h.Values(name)
	if len(vals) == 0 {
		return
	}
	var keep []string
	for _, v := range vals {
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if p == "" || credentialSubprotocol(p) {
				continue
			}
			keep = append(keep, p)
		}
	}
	h.Del(name)
	if len(keep) > 0 {
		h.Set(name, strings.Join(keep, ", "))
	}
}

// credentialSubprotocol reports whether one offered subprotocol carries a
// provider credential.
func credentialSubprotocol(p string) bool {
	lp := strings.ToLower(p)
	for _, prefix := range gatewayCredentialSubprotocols {
		if strings.HasPrefix(lp, prefix) {
			return true
		}
	}
	return false
}

// gatewayTunnelUnprovisioned is the 502 body when no virtual key is
// available: the same refusal as the HTTP gateway path's.
const gatewayTunnelUnprovisioned = "proxy: AI Gateway auth not provisioned on this node"

// serveGatewayRealtimeTunnel tunnels a realtime websocket upgrade that
// resolved to the org AI Gateway (decision upgradeTunnelGateway) to the
// gateway endpoint upstream, with the HTTP gateway path's key substitution
// (Sol S2): the virtual key must exist before anything is dialled (no key
// answers 502, fail closed); every provider-credential header shape
// (gatewayCredentialHeaders), the ?key= query parameter
// (stripGatewayCredentialQueryParams) and a key-carrying subprotocol
// (stripCredentialSubprotocols) are stripped, and the virtual key rides in
// X-Api-Key, the header the gateway reads first. Hosted-app identity, the
// proxy's session header and the sandbox relay headers are stripped as the
// passthrough strips them; no sandbox credential is injected (the gateway
// holds the org's upstream credential). The frames are relayed opaquely and
// no api_turns row is written: the gateway meters and audits each response
// of the session. A non-101 answer (the gateway's 404 realtime_disabled
// while the org has realtime off) is relayed to the client as it came. It
// dials only the route's primary endpoint: a session is not walked down
// the HTTP path's fallback ladder.
func (p *Proxy) serveGatewayRealtimeTunnel(w http.ResponseWriter, r *http.Request, upstream *url.URL) {
	if p.virtualKeySource == nil {
		p.logger.Warn("proxy: gateway realtime upgrade but no virtual key source configured")
		http.Error(w, gatewayTunnelUnprovisioned, http.StatusBadGateway)
		return
	}
	key, _, err := p.virtualKeySource.LoadVirtualKey()
	if err != nil || key == "" {
		p.logger.Warn("proxy: gateway realtime upgrade but no virtual key available", "err", err)
		http.Error(w, gatewayTunnelUnprovisioned, http.StatusBadGateway)
		return
	}
	target := *upstream
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&target)
			pr.Out.URL.Path = joinPath(upstream.Path, r.URL.Path)
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = stripGatewayCredentialQueryParams(stripHostedIdentityQueryParams(r.URL.RawQuery))
			pr.Out.Host = upstream.Host
			keepDirectorForwarding(pr)
			pr.Out.Header.Del("X-Session-Id")
			pr.Out.Header.Del(sandboxvocab.RelayRunHeader)
			pr.Out.Header.Del(SandboxCredTokenHeader)
			for k := range pr.Out.Header {
				if isHostedIdentityHeader(k, p.admissionUserHeader) {
					pr.Out.Header.Del(k)
				}
			}
			for _, h := range gatewayCredentialHeaders {
				pr.Out.Header.Del(h)
			}
			stripCredentialSubprotocols(pr.Out.Header)
			pr.Out.Header.Set("X-Api-Key", key)
		},
	}
	if p.client != nil {
		rp.Transport = p.client.Transport
	}
	rp.ErrorLog = slog.NewLogLogger(p.logger.Handler(), slog.LevelWarn)
	rp.ServeHTTP(w, r)
}
