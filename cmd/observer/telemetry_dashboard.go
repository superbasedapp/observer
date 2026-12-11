package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// telemetry_dashboard.go is the dashboard's usage telemetry card (Rahul,
// 2026-12-03: a dashboard switch, plus linking machines): the on/off switch
// and tier choice, which go through the same consent act as `observer
// telemetry consent` (applyTelemetryConsentChange: purge, server consent
// sync, watermark) and take effect in this daemon without a restart
// (telemetry_supervisor.go), and the link code copy/paste with the linked
// machines (telemetry_link.go).
//
// The routes are local-only and belong to no governed section: usage
// telemetry is the person's own choice, which an organization's policy can
// neither change nor hide. Changing consent or linking is a person's act; a
// request an AI agent's process sent is refused (as for the other consent
// routes).

// telemetryNoticeVersion bumps when the notice changes; the banner's
// dismissal is kept per version. 3 (v1.49.1): the notice says why it is on
// (not signed in to SuperBased Cloud) and is recorded as shown before the
// first batch (telemetry_notice_v3).
const telemetryNoticeVersion = 3

// telemetryNoticeView is GET /api/telemetry/notice: the posture the banner
// and VS Code read (no data that was sent).
type telemetryNoticeView struct {
	// Active: telemetry runs now (telemetryDecision).
	Active bool `json:"active"`
	// Pending: telemetry would run but waits for the notice to be shown to
	// a person; the banner or VS Code shows it and records it.
	Pending bool `json:"pending"`
	// Recorded: the notice was shown and recorded.
	Recorded bool   `json:"recorded"`
	Rule     string `json:"rule"`
	Reason   string `json:"reason"`
	Tier     string `json:"tier"`
	Endpoint string `json:"endpoint"`
	// EndpointSource says why Endpoint is in force: "default",
	// "OBSERVER_TELEMETRY_ENDPOINT" or "config" (config.ResolveEndpoint).
	EndpointSource string `json:"endpoint_source"`
	// Text is the notice as the terminal shows it.
	Text    string `json:"text"`
	Version int    `json:"version"`
}

func telemetryNoticeFor(cfg config.Config) telemetryNoticeView {
	dec := telemetryDecision(cfg)
	ep := cfg.Telemetry.ResolveEndpoint()
	return telemetryNoticeView{
		Active:         dec.On,
		Pending:        dec.Rule == telemetrygate.RuleNoticePending,
		Recorded:       telemetryNoticeRecorded(cfg),
		Rule:           string(dec.Rule),
		Reason:         dec.Rule.Text(),
		Tier:           cfg.Telemetry.EffectiveTier(),
		Endpoint:       ep.URL,
		EndpointSource: ep.Source,
		Text:           telemetryNoticeText(cfg),
		Version:        telemetryNoticeVersion,
	}
}

// telemetryNoticeHandler serves GET /api/telemetry/notice.
func telemetryNoticeHandler(w http.ResponseWriter, _ *http.Request) {
	cfg, err := loadTelemetryConfig()
	if err != nil {
		telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	telemetryJSON(w, http.StatusOK, telemetryNoticeFor(cfg))
}

// telemetryNoticeShownHandler is POST /api/telemetry/notice/shown
// {"via": "dashboard"|"vscode"}: the banner or VS Code showed the notice to
// the person, so it is recorded (TEL-S1) and a waiting daemon starts
// telemetry on its next check. Only a person's request is admitted (an AI
// agent's process is refused by the caller wrapper).
func telemetryNoticeShownHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Via string `json:"via"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&req); err != nil {
		telemetryJSONError(w, http.StatusBadRequest, "invalid JSON body", "")
		return
	}
	via := strings.TrimSpace(req.Via)
	if via != telemetryViaDashboard && via != telemetryViaVSCode {
		telemetryJSONError(w, http.StatusBadRequest, `via must be "dashboard" or "vscode"`, "bad_via")
		return
	}
	cfg, err := loadTelemetryConfig()
	if err != nil {
		telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	if !telemetryNoticeRecorded(cfg) {
		if err := recordTelemetryNoticeShown(cfg, via, time.Now()); err != nil {
			telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
			return
		}
		telemetryRuntimeChanged()
	}
	telemetryJSON(w, http.StatusOK, telemetryNoticeFor(cfg))
}

// telemetrySettingsView is GET /api/telemetry/settings.
type telemetrySettingsView struct {
	Tier           string `json:"tier"`
	Enabled        bool   `json:"enabled"`
	Active         bool   `json:"active"`
	KillSwitch     bool   `json:"kill_switch"`
	Endpoint       string `json:"endpoint"`
	EndpointSource string `json:"endpoint_source"`
	Reporter       bool   `json:"reporter"`
	// Rule and Reason say why telemetry is on or off (telemetrygate).
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
	// SignedIn: this machine holds a SuperBased Cloud sign-in, so telemetry
	// runs only with a recorded consent.
	SignedIn bool `json:"signed_in"`
	// Consented: the person recorded a consent for the tier in force.
	Consented      bool     `json:"consented"`
	Choices        []string `json:"choices"`
	DeepDisclosure string   `json:"deep_disclosure"`
	DeepDigest     string   `json:"deep_digest"`
	// Live: this daemon applies a change at once (always true on these
	// routes; a dashboard without the daemon has no such route).
	Live bool `json:"live"`
}

func telemetrySettingsFor(cfg config.Config) telemetrySettingsView {
	tc := cfg.Telemetry
	ep := tc.ResolveEndpoint()
	// The card shows the sign-in fact even when an earlier rule decided.
	dec, facts := telemetryDecisionShown(cfg)
	return telemetrySettingsView{
		Tier:           tc.EffectiveTier(),
		Enabled:        tc.Enabled,
		Active:         dec.On,
		Rule:           string(dec.Rule),
		Reason:         dec.Rule.Text(),
		SignedIn:       facts.SignedIn,
		Consented:      facts.Consented(),
		KillSwitch:     config.TelemetryKillSwitchActive(),
		Endpoint:       ep.URL,
		EndpointSource: ep.Source,
		Reporter:       telemetryLoadToken(cfg) != "",
		Choices:        telemetryTierChoices,
		DeepDisclosure: contract.DeepDisclosure,
		DeepDigest:     contract.DeepDisclosureDigest(),
		Live:           true,
	}
}

// telemetryDashboardRoutes returns the card's routes. caller names who
// opened a connection to the dashboard (nil: no terminal host in this
// build, so no agent can be told apart).
func telemetryDashboardRoutes(caller func(context.Context, netip.AddrPort, netip.AddrPort) (string, string)) []dashapi.ExtraRoute {
	person := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
				telemetryJSONError(w, http.StatusUnsupportedMediaType, "application/json required", "")
				return
			}
			if caller != nil {
				client, server := telemetryRequestEnds(r)
				if who, _ := caller(r.Context(), client, server); who == dashapi.InitiatorAgent {
					telemetryJSONError(w, http.StatusForbidden, "An AI agent asked to change usage telemetry or linked machines. Only a person does that.", "agent_initiated")
					return
				}
			}
			h(w, r)
		}
	}
	route := func(pattern string, h http.HandlerFunc) dashapi.ExtraRoute {
		return dashapi.ExtraRoute{Pattern: pattern, Capability: dashapi.CapabilityLocal, Handler: h}
	}
	routes := []dashapi.ExtraRoute{
		route("GET /api/telemetry/notice", telemetryNoticeHandler),
		route("POST /api/telemetry/notice/shown", person(telemetryNoticeShownHandler)),
		route("GET /api/telemetry/settings", telemetrySettingsHandler),
		route("POST /api/telemetry/consent", person(telemetryConsentHandler)),
		route("GET /api/telemetry/link", telemetryLinkHandler(func(ctx context.Context, cfg config.Config, _ map[string]string) (telemetryLinkView, error) {
			return telemetryLinkStatus(ctx, cfg)
		})),
		route("POST /api/telemetry/link/new", person(telemetryLinkHandler(func(ctx context.Context, cfg config.Config, _ map[string]string) (telemetryLinkView, error) {
			return telemetryLinkNew(ctx, cfg)
		}))),
		route("POST /api/telemetry/link/join", person(telemetryLinkHandler(func(ctx context.Context, cfg config.Config, body map[string]string) (telemetryLinkView, error) {
			return telemetryLinkJoin(ctx, cfg, body["code"])
		}))),
		route("POST /api/telemetry/link/leave", person(telemetryLinkHandler(func(ctx context.Context, cfg config.Config, _ map[string]string) (telemetryLinkView, error) {
			return telemetryLinkLeave(ctx, cfg)
		}))),
		route("POST /api/telemetry/link/remove", person(telemetryLinkHandler(func(ctx context.Context, cfg config.Config, body map[string]string) (telemetryLinkView, error) {
			return telemetryLinkRemove(ctx, cfg, strings.TrimSpace(body["install_id"]))
		}))),
	}
	// View tokens: see your own telemetry in a browser (telemetry_view_dashboard.go).
	routes = append(routes, telemetryViewRoutes(person, route)...)
	// The other `observer telemetry` verbs (telemetry_dashboard_ops.go).
	return append(routes, telemetryOpsRoutes(person, route)...)
}

func telemetrySettingsHandler(w http.ResponseWriter, _ *http.Request) {
	cfg, err := loadTelemetryConfig()
	if err != nil {
		telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	telemetryJSON(w, http.StatusOK, telemetrySettingsFor(cfg))
}

// telemetryConsentHandler is the switch: {"tier": "off"|"baseline"|
// "enrichment"|"deep", "deep_digest": "<sha256>"}. Deep needs the digest of
// the deep disclosure the page showed. Turning telemetry on also turns the
// sending loop on ([telemetry] enabled), since the switch means "on".
func telemetryConsentHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tier       string `json:"tier"`
		DeepDigest string `json:"deep_digest"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
		telemetryJSONError(w, http.StatusBadRequest, "invalid JSON body", "")
		return
	}
	tier := strings.ToLower(strings.TrimSpace(req.Tier))
	if !contract.ValidTier(tier) || tier == contract.TierUsage || tier == contract.TierError {
		telemetryJSONError(w, http.StatusBadRequest, "choose off, baseline, enrichment or deep", "bad_tier")
		return
	}
	if tier == contract.TierDeep && req.DeepDigest != contract.DeepDisclosureDigest() {
		telemetryJSONError(w, http.StatusBadRequest, "deep needs its own disclosure; read it and confirm it first", "deep_disclosure")
		return
	}
	if tier != contract.TierOff && config.TelemetryKillSwitchActive() {
		telemetryJSONError(w, http.StatusConflict, "OBSERVER_TELEMETRY is set in this daemon's environment, which keeps usage telemetry off. Remove it and restart Observer.", "kill_switch")
		return
	}
	cfg, err := loadTelemetryConfig()
	if err != nil {
		telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	if telemetryLoadToken(cfg) == "" && tier != contract.TierOff && !cfg.Telemetry.Enabled {
		if err := setTelemetryEnabled(true); err != nil {
			telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
			return
		}
	}
	res, err := applyTelemetryConsentChange(tier, telemetryViaDashboard)
	if err != nil {
		telemetryJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "warnings": res.Warnings})
		return
	}
	telemetryRuntimeChanged()
	cfg, err = loadTelemetryConfig()
	if err != nil {
		telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
		return
	}
	telemetryJSON(w, http.StatusOK, map[string]any{"settings": telemetrySettingsFor(cfg), "notes": res.Notes, "warnings": res.Warnings})
}

// telemetryLinkHandler runs one link action. A "cannot be used here" answer
// is a 200 with supported=false and the reason; a failure is a 502 with
// the error in words.
func telemetryLinkHandler(do func(context.Context, config.Config, map[string]string) (telemetryLinkView, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body := map[string]string{}
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
				telemetryJSONError(w, http.StatusBadRequest, "invalid JSON body", "")
				return
			}
		}
		cfg, err := loadTelemetryConfig()
		if err != nil {
			telemetryJSONError(w, http.StatusInternalServerError, err.Error(), "")
			return
		}
		v, err := do(r.Context(), cfg, body)
		switch {
		case errors.Is(err, errTelemetryLinkUnavailable):
			v.Supported = false
			telemetryJSON(w, http.StatusOK, v)
		case err != nil:
			telemetryJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "view": v})
		default:
			telemetryJSON(w, http.StatusOK, v)
		}
	}
}

func telemetryJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func telemetryJSONError(w http.ResponseWriter, status int, msg, code string) {
	body := map[string]string{"error": msg}
	if code != "" {
		body["code"] = code
	}
	telemetryJSON(w, status, body)
}

// telemetryRequestEnds is the request's client and server address, for the
// agent check (the same reading the other consent routes use).
func telemetryRequestEnds(r *http.Request) (client, server netip.AddrPort) {
	client, _ = netip.ParseAddrPort(r.RemoteAddr)
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if tcp, ok := a.(*net.TCPAddr); ok {
			server = tcp.AddrPort()
		} else {
			server, _ = netip.ParseAddrPort(a.String())
		}
	}
	unmap := func(ap netip.AddrPort) netip.AddrPort {
		if !ap.IsValid() {
			return ap
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return unmap(client), unmap(server)
}
