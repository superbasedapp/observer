package cloudcapture

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/shiptoken"
)

// The SBO_CLOUD_SESSION_* names a delivery sets for the flush (plan section
// 5.1; read by lane CCP-A's flush when no flag is given). They are the
// contract with the plugin: a rename here is a rename there.
const (
	// EnvDestination names the destination row: always "org" here.
	EnvDestination = "SBO_CLOUD_SESSION_DESTINATION"
	// EnvURL is the org server's origin (scheme and host, no path); the
	// flush appends the ingest path.
	EnvURL = "SBO_CLOUD_SESSION_URL"
	// EnvToken is the cloud capture token (sbocc_...).
	EnvToken = "SBO_CLOUD_SESSION_TOKEN" //nolint:gosec // G101: env var NAME, not a secret
	// EnvShare is the share posture (CA-D19), re-checked by the route at
	// every batch.
	EnvShare = "SBO_CLOUD_SESSION_SHARE"
)

// DestinationOrg is EnvDestination's value.
const DestinationOrg = "org"

// The cloud guard posture (lead ruling on finding B3): the plugin's cloud
// mode captures only (no guard decision) unless the delivery sets EnvGuard
// to GuardOn; the org card's "Guard cloud sessions" toggle (off by default)
// adds it. The name and value are the plugin's own (internal/cloudsession
// env.go EnvGuard); TestEnvNamesMatchTheFlush pins them equal, since this
// package may not import it.
const (
	EnvGuard = "SBO_CLOUD_SESSION_GUARD"
	GuardOn  = "guard"
)

// The OTel loopback variables (CCP-Q4): Claude Code exports its own
// telemetry to the plugin's loopback receiver inside the VM, which ships
// with the flush; the org server gets no OTLP route (CA-D26). On a member's
// laptop the endpoint is the local daemon's own OTLP receiver (CCPLUG-5).
const (
	EnvOTelEnable   = "CLAUDE_CODE_ENABLE_TELEMETRY"
	EnvOTelLogs     = "OTEL_LOGS_EXPORTER"
	EnvOTelProtocol = "OTEL_EXPORTER_OTLP_PROTOCOL"
	EnvOTelEndpoint = "OTEL_EXPORTER_OTLP_ENDPOINT"
	// OTelLoopbackEndpoint is the loopback receiver's address.
	OTelLoopbackEndpoint = "http://127.0.0.1:4318"
)

// The EXISTING superbased Claude Code marketplace and plugin (operator
// ruling L-432: one plugin; internal/claudeplugin is the owner of these
// spellings, and TestMarketplaceIsTheExistingOne pins them equal, since this
// package may not import it).
const (
	MarketplaceName = "superbased"
	MarketplaceRepo = "superbasedapp/plugins"
	PluginName      = "superbased"
	// PluginID is the enabledPlugins key: plugin@marketplace.
	PluginID = PluginName + "@" + MarketplaceName
)

// MarketplaceSHA is the marketplace commit the Claude plugin delivery pins
// (CCPLUG-1: a commit-pinned marketplace), rendered as the github source's
// `ref` (Claude Code's marketplace reference documents `ref` as a branch, a
// tag or a full commit SHA, the SHA form needing Claude Code v2.1.324 or
// later; there is no `sha` field on a marketplace source). It is set at
// release time with
// -ldflags "-X github.com/marmutapp/superbased-observer/internal/cloudcapture.MarketplaceSHA=<40 hex>"
// by the pipeline that publishes the marketplace; empty in a development
// build, when the rendered block carries no ref and says so.
var MarketplaceSHA = ""

// TokenPlaceholder stands in for the secret when Render is given none (the
// card's preview before a mint, the CLI without --token-stdin). It is never
// a valid token.
const TokenPlaceholder = "<cloud capture token>"

// Input is everything one rendering needs.
type Input struct {
	// Delivery is a shiptoken delivery ("claude_plugin"; written forms such
	// as "claude-plugin" are accepted).
	Delivery string
	// OrgURL is the org server's origin ("https://acme.superbased.app").
	OrgURL string
	// Token is the cloud capture token; "" renders TokenPlaceholder.
	Token string
	// Share is the share posture (shiptoken.PostureFullContent or
	// PostureMetadataOnly); "" is metadata only (fail closed).
	Share string
	// OTel adds the OTel loopback variables (deliveries that support it).
	OTel bool
	// Guard adds EnvGuard=GuardOn (deliveries that support it): the cloud
	// session's observer makes the same guard decisions as on a member's
	// machine. Off by default.
	Guard bool
	// MarketplaceSHA overrides the package's pin ("" uses MarketplaceSHA).
	MarketplaceSHA string
}

// EnvVar is one environment variable a rendering sets.
type EnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// Secret marks the token (the card masks it after the one showing).
	Secret bool `json:"secret,omitempty"`
}

// Rendered is one delivery's text and what the card says beside it.
type Rendered struct {
	Delivery string `json:"delivery"`
	// Format is how Text reads ("json").
	Format string `json:"format"`
	// Text is what the admin pastes, ending in a newline.
	Text string `json:"text"`
	// Env lists the environment variables Text sets, in order.
	Env []EnvVar `json:"env"`
	// AllowedHost is the host each cloud environment must allow (plan
	// section 5.3: no server-managed setting adds domains).
	AllowedHost string `json:"allowed_host"`
	// Pinned reports that the marketplace is commit-pinned.
	Pinned bool `json:"pinned"`
	// Placeholder reports that Text carries TokenPlaceholder, not a token.
	Placeholder bool `json:"placeholder"`
	// OTel reports that the OTel loopback variables are in Text.
	OTel bool `json:"otel"`
	// Guard reports that EnvGuard=GuardOn is in Text.
	Guard bool `json:"guard"`
	// Notes are the plain-words points the card and CLI print with Text.
	Notes []string `json:"notes"`
}

// Delivery is one row of the delivery table, as the card lists it.
type Delivery struct {
	// ID is the shiptoken delivery value.
	ID string `json:"id"`
	// Title and Where name the row and where its text is pasted.
	Title string `json:"title"`
	Where string `json:"where"`
	// SupportsOTel reports that the row offers the OTel toggle.
	SupportsOTel bool `json:"supports_otel"`
	// SupportsGuard reports that the row offers the guard toggle.
	SupportsGuard bool `json:"supports_guard"`
	render        func(in Input, base baseRender) (Rendered, error)
}

// deliveryRows is THE delivery table. Every shiptoken.Deliveries() value
// has exactly one row (TestEveryDeliveryHasARow); a new delivery is one row
// here and one render function.
var deliveryRows = []Delivery{
	{
		ID:            shiptoken.DeliveryClaudePlugin,
		Title:         "Claude Code plugin (server-managed settings)",
		Where:         "Claude admin console: Claude Code, managed settings",
		SupportsOTel:  true,
		SupportsGuard: true,
		render:        renderClaudePlugin,
	},
}

// Deliveries lists the delivery table, in order.
func Deliveries() []Delivery {
	out := make([]Delivery, len(deliveryRows))
	copy(out, deliveryRows)
	return out
}

// DeliveryFor returns the row of a (written) delivery.
func DeliveryFor(d string) (Delivery, bool) {
	id := shiptoken.NormalizeDelivery(d)
	for _, r := range deliveryRows {
		if r.ID == id {
			return r, true
		}
	}
	return Delivery{}, false
}

// Errors Render returns.
var (
	ErrUnknownDelivery = errors.New("cloudcapture: unknown delivery")
	ErrBadOrgURL       = errors.New("cloudcapture: the org URL must be an https origin (http only for a loopback host), with no path")
	ErrBadToken        = errors.New("cloudcapture: not a cloud capture token")
	ErrBadShare        = errors.New("cloudcapture: share must be full_content or metadata_only")
	ErrBadSHA          = errors.New("cloudcapture: the marketplace sha must be 40 lowercase hex characters")
	ErrNoOTel          = errors.New("cloudcapture: this delivery has no OTel option")
	ErrNoGuard         = errors.New("cloudcapture: this delivery has no guard option")
)

// baseRender is what every row shares, resolved once by Render.
type baseRender struct {
	origin, host, token, share, sha string
	placeholder                     bool
}

// Render renders in through its delivery's row.
func Render(in Input) (Rendered, error) {
	row, ok := DeliveryFor(in.Delivery)
	if !ok {
		return Rendered{}, fmt.Errorf("%w %q; known: %s", ErrUnknownDelivery, in.Delivery, strings.Join(shiptoken.Deliveries(), ", "))
	}
	if in.OTel && !row.SupportsOTel {
		return Rendered{}, ErrNoOTel
	}
	if in.Guard && !row.SupportsGuard {
		return Rendered{}, ErrNoGuard
	}
	origin, host, err := normalizeOrigin(in.OrgURL)
	if err != nil {
		return Rendered{}, err
	}
	b := baseRender{origin: origin, host: host, token: strings.TrimSpace(in.Token), share: in.Share, sha: in.MarketplaceSHA}
	switch {
	case b.token == "":
		b.token, b.placeholder = TokenPlaceholder, true
	default:
		if _, err := shiptoken.ParseKind(b.token, shiptoken.KindCloudCapture); err != nil {
			return Rendered{}, ErrBadToken
		}
	}
	switch b.share {
	case "":
		b.share = shiptoken.PostureMetadataOnly
	case shiptoken.PostureFullContent, shiptoken.PostureMetadataOnly:
	default:
		return Rendered{}, ErrBadShare
	}
	if b.sha == "" {
		b.sha = MarketplaceSHA
	}
	if b.sha != "" && !validSHA(b.sha) {
		return Rendered{}, ErrBadSHA
	}
	return row.render(in, b)
}

// normalizeOrigin checks raw is an origin and returns it (no trailing
// slash) and its host.
func normalizeOrigin(raw string) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", "", ErrBadOrgURL
	}
	host := strings.ToLower(u.Hostname())
	switch u.Scheme {
	case "https":
	case "http":
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return "", "", ErrBadOrgURL
		}
	default:
		return "", "", ErrBadOrgURL
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), host, nil
}

func validSHA(s string) bool {
	if len(s) != 40 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// destinationEnv is the four SBO_CLOUD_SESSION_* variables every delivery
// sets, in order.
func destinationEnv(b baseRender) []EnvVar {
	return []EnvVar{
		{Name: EnvDestination, Value: DestinationOrg},
		{Name: EnvURL, Value: b.origin},
		{Name: EnvToken, Value: b.token, Secret: true},
		{Name: EnvShare, Value: b.share},
	}
}

// otelEnv is the four OTel loopback variables, in order.
func otelEnv() []EnvVar {
	return []EnvVar{
		{Name: EnvOTelEnable, Value: "1"},
		{Name: EnvOTelLogs, Value: "otlp"},
		{Name: EnvOTelProtocol, Value: "http/protobuf"},
		{Name: EnvOTelEndpoint, Value: OTelLoopbackEndpoint},
	}
}

// commonNotes are the points every delivery's text carries.
func commonNotes(b baseRender) []string {
	notes := []string{
		"The token is shown once, at mint. Anyone who can read this text can land cloud sessions for this organization until the token expires or is revoked; it can do nothing else.",
		"Each session is filed under the member whose email it claims (an active member with an enrolled node) and labelled as claimed. A member can claim another member's email from inside their own session, so a claimed attribution is not proof of who ran it.",
		fmt.Sprintf("Allowed domains: each cloud environment must reach %s (Limited with %s under Allowed domains, or Full). An environment that blocks it reports network_blocked and the organization sees nothing from it.", b.host, b.host),
		ShareNote,
		"Rotate: mint a second token (two can be live at once), replace the text, then revoke the old token. The old token stays live for at most 24 hours after the rotation.",
	}
	if b.placeholder {
		notes = append(notes, "This is a preview: "+TokenPlaceholder+" stands where the token goes. Mint a token to get the text with the token in it.")
	}
	return notes
}

// ShareNote is how the share variable reads (lane CCP-INT, finding C5): the
// organization decides each session's content from the member it claims.
const ShareNote = EnvShare + " only decides what leaves the cloud session. The organization decides what it keeps from the member each session claims: full content only for a member whose enrolment is managed (full content in force); anyone else's batch is stripped to metadata on arrival."

// claudeSettings is the server-managed settings document, in the plan's
// key order.
type claudeSettings struct {
	ExtraKnownMarketplaces map[string]claudeMarketplace `json:"extraKnownMarketplaces"`
	EnabledPlugins         map[string]bool              `json:"enabledPlugins"`
	Env                    orderedEnv                   `json:"env"`
}

type claudeMarketplace struct {
	Source claudeSource `json:"source"`
}

type claudeSource struct {
	Source string `json:"source"`
	Repo   string `json:"repo"`
	// Ref is the commit pin (MarketplaceSHA); Claude Code's marketplace
	// source documents `ref`, not `sha`.
	Ref string `json:"ref,omitempty"`
}

// orderedEnv marshals as a JSON object in slice order.
type orderedEnv []EnvVar

// MarshalJSON writes the variables as one object, in order.
func (e orderedEnv) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, v := range e {
		if i > 0 {
			buf.WriteByte(',')
		}
		k, err := marshalPlain(v.Name)
		if err != nil {
			return nil, err
		}
		val, err := marshalPlain(v.Value)
		if err != nil {
			return nil, err
		}
		buf.Write(k)
		buf.WriteByte(':')
		buf.Write(val)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// marshalPlain is json.Marshal without HTML escaping: the text is pasted
// into a console, so "<cloud capture token>" must read as written.
func marshalPlain(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// renderClaudePlugin is the claude_plugin row: Claude's server-managed
// settings JSON that registers the superbased marketplace, force-enables the
// plugin and sets the flush's destination (plan section 5.1).
func renderClaudePlugin(in Input, b baseRender) (Rendered, error) {
	env := destinationEnv(b)
	if in.Guard {
		env = append(env, EnvVar{Name: EnvGuard, Value: GuardOn})
	}
	if in.OTel {
		env = append(env, otelEnv()...)
	}
	doc := claudeSettings{
		ExtraKnownMarketplaces: map[string]claudeMarketplace{
			MarketplaceName: {Source: claudeSource{Source: "github", Repo: MarketplaceRepo, Ref: b.sha}},
		},
		EnabledPlugins: map[string]bool{PluginID: true},
		Env:            orderedEnv(env),
	}
	raw, err := marshalPlain(doc)
	if err != nil {
		return Rendered{}, fmt.Errorf("cloudcapture: render: %w", err)
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		return Rendered{}, fmt.Errorf("cloudcapture: render: %w", err)
	}
	pretty.WriteByte('\n')
	notes := []string{"Paste into the Claude admin console under Claude Code, managed settings. Synced and forced plugins arrive at every member's cloud session start, whatever the repository."}
	notes = append(notes, commonNotes(b)...)
	if b.sha == "" {
		notes = append(notes, "Unpinned: this build carries no marketplace commit, so the plugin follows the marketplace's default branch. A release build pins it with the marketplace source's ref (a full commit SHA needs Claude Code v2.1.324 or later).")
	}
	if in.Guard {
		notes = append(notes, GuardNote)
	}
	if in.OTel {
		notes = append(notes, OTelNote)
	}
	return Rendered{
		Delivery: shiptoken.DeliveryClaudePlugin, Format: "json", Text: pretty.String(), Env: env,
		AllowedHost: b.host, Pinned: b.sha != "", Placeholder: b.placeholder, OTel: in.OTel, Guard: in.Guard, Notes: notes,
	}, nil
}

// GuardNote is what the guard toggle's text says (lead ruling on finding B3):
// what gets blocked, and whose policy decides it.
const GuardNote = "Off by default: cloud sessions are captured only. When on, each cloud session runs observer's built-in guard in its observe mode: prompts that look like they contain a secret are blocked (it asks once, send again to confirm), and risky tool calls are recorded but not blocked, unless the cloud environment's own observer configuration sets guard mode to enforce. Your organization's guard policy is not delivered to cloud VMs yet."

// OTelNote is what the OTel toggle's text says (lane CCP-INT, finding C6):
// managed settings reach members' own machines too, so the same variables
// redirect their LOCAL Claude Code telemetry.
const OTelNote = "OTel on: Claude Code exports its own telemetry to the plugin's loopback receiver inside each cloud session (" + OTelLoopbackEndpoint + "), which ships with the flush. Warning: server-managed settings also reach members' own machines, so these variables also redirect each member's LOCAL Claude Code telemetry export to " + OTelLoopbackEndpoint + " on their machine (the local Observer daemon's own receiver when it runs, nowhere otherwise), replacing any OTel export they configured themselves."
