package aigwadmin

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Provider is one row of the preset table: a provider a user names with
// `observer aigateway setup --provider <ID>`.
type Provider struct {
	// ID is what the user types; it is also the default upstream id.
	ID string `json:"id"`
	// Name is the provider's own name.
	Name string `json:"name"`
	// Candidates are the (kind, base URL) pairs the gateway can reach the
	// provider by, most native first. PlanSetup takes the first the
	// organization offers.
	Candidates []Route `json:"candidates"`
	// KeyEnv is the variable the provider's own tools read its key from;
	// setup reads it when no other key source is given.
	KeyEnv string `json:"key_env,omitempty"`
	// NeedsBaseURL is true when the provider has no public address of its
	// own (an Azure resource, a self-hosted server): --base-url is required.
	NeedsBaseURL bool `json:"needs_base_url,omitempty"`
	// NoIncludeUsage is true for a host that streams usage on its own and
	// does not document stream_options.include_usage (the gateway's host
	// table marks it IncludeUsageNative), so the upstream is saved with the
	// injection off.
	NoIncludeUsage bool `json:"no_include_usage,omitempty"`
}

// Route is one way the gateway can reach a provider.
type Route struct {
	Kind    string `json:"kind"`
	BaseURL string `json:"base_url,omitempty"`
}

// providers is the preset table. Base URLs name the host only: the gateway
// re-roots a bare host onto the provider's API path from its own host
// table (lane W1-PROV), so a preset never hard-codes a path the gateway
// already knows. One test case per row (providers_test.go).
var providers = []Provider{
	{
		ID: "anthropic", Name: "Anthropic", KeyEnv: "ANTHROPIC_API_KEY",
		Candidates: []Route{{Kind: "anthropic", BaseURL: "https://api.anthropic.com"}},
	},
	{
		ID: "openai", Name: "OpenAI", KeyEnv: "OPENAI_API_KEY",
		Candidates: []Route{{Kind: "openai_compatible", BaseURL: "https://api.openai.com"}},
	},
	{
		ID: "openrouter", Name: "OpenRouter", KeyEnv: "OPENROUTER_API_KEY",
		Candidates: []Route{{Kind: "openrouter", BaseURL: "https://openrouter.ai"}},
	},
	{
		ID: "gemini", Name: "Google Gemini", KeyEnv: "GEMINI_API_KEY",
		Candidates: []Route{
			{Kind: "gemini", BaseURL: "https://generativelanguage.googleapis.com"},
			{Kind: "openai_compatible", BaseURL: "https://generativelanguage.googleapis.com"},
		},
	},
	{
		ID: "groq", Name: "Groq", KeyEnv: "GROQ_API_KEY",
		Candidates: []Route{{Kind: "openai_compatible", BaseURL: "https://api.groq.com"}},
	},
	{
		ID: "mistral", Name: "Mistral", KeyEnv: "MISTRAL_API_KEY", NoIncludeUsage: true,
		Candidates: []Route{{Kind: "openai_compatible", BaseURL: "https://api.mistral.ai"}},
	},
	{
		ID: "deepseek", Name: "DeepSeek", KeyEnv: "DEEPSEEK_API_KEY",
		Candidates: []Route{{Kind: "openai_compatible", BaseURL: "https://api.deepseek.com"}},
	},
	{
		ID: "xai", Name: "xAI", KeyEnv: "XAI_API_KEY",
		Candidates: []Route{{Kind: "openai_compatible", BaseURL: "https://api.x.ai"}},
	},
	{
		ID: "together", Name: "Together AI", KeyEnv: "TOGETHER_API_KEY", NoIncludeUsage: true,
		Candidates: []Route{{Kind: "openai_compatible", BaseURL: "https://api.together.xyz"}},
	},
	{
		ID: "fireworks", Name: "Fireworks AI", KeyEnv: "FIREWORKS_API_KEY", NoIncludeUsage: true,
		Candidates: []Route{{Kind: "openai_compatible", BaseURL: "https://api.fireworks.ai"}},
	},
	{
		ID: "cerebras", Name: "Cerebras", KeyEnv: "CEREBRAS_API_KEY", NoIncludeUsage: true,
		Candidates: []Route{{Kind: "openai_compatible", BaseURL: "https://api.cerebras.ai"}},
	},
	{
		ID: "azure-openai", Name: "Azure OpenAI", KeyEnv: "AZURE_OPENAI_API_KEY", NeedsBaseURL: true,
		Candidates: []Route{{Kind: "azure_openai"}},
	},
	{
		ID: "openai-compatible", Name: "Any OpenAI-compatible server", NeedsBaseURL: true,
		Candidates: []Route{{Kind: "openai_compatible"}},
	},
}

// Providers returns a copy of the preset table, in table order.
func Providers() []Provider {
	out := make([]Provider, len(providers))
	for i, p := range providers {
		p.Candidates = append([]Route(nil), p.Candidates...)
		out[i] = p
	}
	return out
}

// ProviderByID looks a preset up by its id (case-insensitive).
func ProviderByID(id string) (Provider, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, p := range Providers() {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

// ProviderIDs lists the preset ids, in table order.
func ProviderIDs() []string {
	out := make([]string, 0, len(providers))
	for _, p := range providers {
		out = append(out, p.ID)
	}
	return out
}

// Offer is what the organization offers: the kinds its gateway accepts and,
// on a pooled (hosted) server, the hosts each kind may name. It is read
// from GET /api/org/ai-gateway/upstreams.
type Offer struct {
	Kinds        []string            `json:"kinds"`
	Pooled       bool                `json:"pooled"`
	AllowedHosts map[string][]string `json:"allowed_hosts,omitempty"`
}

// offersKind reports whether the organization accepts kind.
func (o Offer) offersKind(kind string) bool {
	for _, k := range o.Kinds {
		if strings.EqualFold(k, kind) {
			return true
		}
	}
	return false
}

// hostAllowed reports whether a pooled server accepts baseURL's host for
// kind. A self-hosted (single-org) server takes any host; its own checks
// still run when the upstream is saved.
func (o Offer) hostAllowed(kind, baseURL string) bool {
	if !o.Pooled {
		return true
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, pat := range o.AllowedHosts[kind] {
		pat = strings.ToLower(pat)
		if suffix, ok := strings.CutPrefix(pat, "*."); ok {
			if strings.HasSuffix(host, "."+suffix) {
				return true
			}
			continue
		}
		if host == pat {
			return true
		}
	}
	return false
}

// ProviderView is one row of `observer aigateway providers`: the preset and
// whether this organization can take it.
type ProviderView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind,omitempty"`
	BaseURL string `json:"base_url,omitempty"`
	Offered bool   `json:"offered"`
	// Reason says why a provider is not offered ("" when it is).
	Reason       string `json:"reason,omitempty"`
	NeedsBaseURL bool   `json:"needs_base_url,omitempty"`
	KeyEnv       string `json:"key_env,omitempty"`
}

// ViewProviders lays the preset table over what the organization offers.
func ViewProviders(o Offer) []ProviderView {
	out := make([]ProviderView, 0, len(providers))
	for _, p := range Providers() {
		v := ProviderView{ID: p.ID, Name: p.Name, NeedsBaseURL: p.NeedsBaseURL, KeyEnv: p.KeyEnv}
		c, reason := pickCandidate(p, o, "")
		v.Offered = reason == ""
		v.Reason = reason
		v.Kind, v.BaseURL = c.Kind, c.BaseURL
		out = append(out, v)
	}
	return out
}

// pickCandidate walks p's candidates top-down and returns the first the
// organization offers. baseURL, when set, replaces every candidate's own.
func pickCandidate(p Provider, o Offer, baseURL string) (Route, string) {
	var reasons []string
	for _, c := range p.Candidates {
		if baseURL != "" {
			c.BaseURL = baseURL
		}
		switch {
		case !o.offersKind(c.Kind):
			reasons = append(reasons, "this organization's gateway does not offer the "+c.Kind+" kind")
		case c.BaseURL != "" && !o.hostAllowed(c.Kind, c.BaseURL):
			reasons = append(reasons, "the hosted gateway does not allow this provider's host for "+c.Kind)
		default:
			return c, ""
		}
	}
	if len(p.Candidates) == 0 {
		return Route{}, "the preset has no candidate"
	}
	first := p.Candidates[0]
	if baseURL != "" {
		first.BaseURL = baseURL
	}
	return first, strings.Join(reasons, "; ")
}

// upstreamIDRe is the gateway's upstream id rule (gwadmin.CheckUpstreamID
// and the SDK contract): lower-case letters, digits and hyphens, 1 to 32.
var upstreamIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// CheckUpstreamID applies the gateway's upstream id rule on this machine,
// so a bad id is refused before anything is sent.
func CheckUpstreamID(id string) error {
	if !upstreamIDRe.MatchString(id) || id == "v1" || id == "v1beta" {
		return fmt.Errorf("upstream id %q must be 1 to 32 lower-case letters, digits or hyphens, starting with a letter or digit, and not v1 or v1beta", id)
	}
	return nil
}

// CheckBaseURL is this machine's shape check of a base URL: https with a
// host and no user info, query or fragment; plain http only to a loopback
// host. The organization applies its own rules when the upstream is saved.
func CheckBaseURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("base URL %q is not an absolute URL with a host", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("base URL %q must not carry user info, a query or a fragment", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := strings.ToLower(u.Hostname())
		if h == "localhost" || h == "127.0.0.1" || h == "::1" {
			return nil
		}
		return fmt.Errorf("base URL %q uses plain http to a host that is not this machine; use https", raw)
	default:
		return fmt.Errorf("base URL %q must be https", raw)
	}
}

// SetupInput is `observer aigateway setup`'s request.
type SetupInput struct {
	Provider string
	// UpstreamID defaults to the provider id.
	UpstreamID string
	// Name defaults to the provider's name.
	Name string
	// BaseURL replaces the preset's address (required for a provider with
	// NeedsBaseURL).
	BaseURL    string
	APIVersion string
	// DataControl is one of self_hosted, contract, zdr, unspecified
	// (default unspecified).
	DataControl string
	// PerDeveloper saves the upstream in per-developer credential mode:
	// each member brings their own key, so no organization key is sent.
	PerDeveloper bool
	Secret       Secret
}

// UpsertBody is the body of POST /api/org/ai-gateway/upstreams. The
// provider key is carried only inside Secret and leaves through Body.
type UpsertBody struct {
	Create         bool   `json:"create,omitempty"`
	UpstreamID     string `json:"upstream_id,omitempty"`
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	BaseURL        string `json:"base_url"`
	APIVersion     string `json:"api_version,omitempty"`
	CredentialMode string `json:"credential_mode,omitempty"`
	DataControl    string `json:"data_control,omitempty"`
	Enabled        bool   `json:"enabled"`
	NoIncludeUsage *bool  `json:"no_include_usage,omitempty"`
	// AllowPrivateNetwork is carried unchanged on an edit (disable), so a
	// disable never widens or narrows it.
	AllowPrivateNetwork bool `json:"allow_private_network,omitempty"`
	// Advisory is this machine's reading that the organization may refuse
	// the upstream (a kind or host it did not list); never sent. The
	// organization's own answer decides.
	Advisory string `json:"-"`
	secret   Secret
}

// wire is the JSON the organization receives: the body with the key in it.
func (b UpsertBody) wire() any {
	type alias UpsertBody
	return struct {
		alias
		Secret string `json:"secret,omitempty"`
	}{alias(b), b.secret.Reveal()}
}

// HasSecret reports whether the body carries a provider key.
func (b UpsertBody) HasSecret() bool { return !b.secret.IsZero() }

// dataControls is the gateway's data-control vocabulary.
var dataControls = []string{"self_hosted", "contract", "zdr", "unspecified"}

// PlanSetup turns a setup request and the organization's offer into the
// upstream to create. It refuses, before anything is sent: an unknown
// provider, a bad upstream id or base URL, a provider whose every
// candidate the organization does not offer, a missing base URL where one
// is needed, and an organization-key upstream with no key.
func PlanSetup(in SetupInput, o Offer) (UpsertBody, error) {
	p, ok := ProviderByID(in.Provider)
	if !ok {
		return UpsertBody{}, fmt.Errorf("unknown provider %q; one of: %s (run `observer aigateway providers`)", in.Provider, strings.Join(ProviderIDs(), ", "))
	}
	id := strings.TrimSpace(in.UpstreamID)
	if id == "" {
		id = p.ID
	}
	if err := CheckUpstreamID(id); err != nil {
		return UpsertBody{}, err
	}
	if p.NeedsBaseURL && strings.TrimSpace(in.BaseURL) == "" {
		return UpsertBody{}, fmt.Errorf("provider %s has no public address of its own: pass --base-url", p.ID)
	}
	if in.BaseURL != "" {
		if err := CheckBaseURL(in.BaseURL); err != nil {
			return UpsertBody{}, err
		}
	}
	// The offer is read from the organization, which checks the upstream
	// again when it is saved: this machine's reading is advisory (review
	// item 11). A provider it reads as not offered is still sent, and the
	// organization's refusal is the answer.
	c, advisory := pickCandidate(p, o, strings.TrimSpace(in.BaseURL))
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = p.Name
	}
	b, err := newBody(id, name, c, in.APIVersion, in.DataControl, in.PerDeveloper, in.Secret)
	if err != nil {
		return UpsertBody{}, err
	}
	b.Advisory = advisory
	if p.NoIncludeUsage && c.Kind == "openai_compatible" {
		t := true
		b.NoIncludeUsage = &t
	}
	return b, nil
}

// AddInput is `observer aigateway upstreams add`'s request: a raw kind and
// base URL, for a provider the preset table does not name.
type AddInput struct {
	UpstreamID   string
	Name         string
	Kind         string
	BaseURL      string
	APIVersion   string
	DataControl  string
	PerDeveloper bool
	Secret       Secret
}

// PlanAdd checks an add request and builds its body. The kind must be one
// the organization offers.
func PlanAdd(in AddInput, o Offer) (UpsertBody, error) {
	if err := CheckUpstreamID(in.UpstreamID); err != nil {
		return UpsertBody{}, err
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		return UpsertBody{}, errors.New("--kind is required")
	}
	if err := CheckBaseURL(in.BaseURL); err != nil {
		return UpsertBody{}, err
	}
	// Advisory, as in PlanSetup: the organization decides.
	advisory := ""
	switch {
	case !o.offersKind(kind):
		advisory = "this organization's gateway does not list the " + kind + " kind (it lists " + strings.Join(o.Kinds, ", ") + ")"
	case !o.hostAllowed(kind, in.BaseURL):
		advisory = "the hosted gateway does not list this host for " + kind
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = in.UpstreamID
	}
	b, err := newBody(in.UpstreamID, name, Route{Kind: kind, BaseURL: strings.TrimSpace(in.BaseURL)}, in.APIVersion, in.DataControl, in.PerDeveloper, in.Secret)
	b.Advisory = advisory
	return b, err
}

// newBody is the tail both plans share: the data control, the credential
// mode and the key rule (an organization-key upstream needs a key, a
// per-developer one takes none).
func newBody(id, name string, r Route, apiVersion, dataControl string, perDeveloper bool, secret Secret) (UpsertBody, error) {
	dc := strings.TrimSpace(dataControl)
	if dc == "" {
		dc = "unspecified"
	}
	if !contains(dataControls, dc) {
		return UpsertBody{}, fmt.Errorf("data control %q must be one of %s", dc, strings.Join(dataControls, ", "))
	}
	mode := "single_org"
	if perDeveloper {
		mode = "per_developer"
	}
	switch {
	case !perDeveloper && secret.IsZero():
		return UpsertBody{}, ErrNoSecret
	case perDeveloper && !secret.IsZero():
		return UpsertBody{}, fmt.Errorf("a per-developer upstream takes no organization key (each member brings their own); drop the key source or --per-developer")
	}
	return UpsertBody{
		Create: true, UpstreamID: id, Name: name, Kind: r.Kind, BaseURL: r.BaseURL,
		APIVersion: strings.TrimSpace(apiVersion), CredentialMode: mode, DataControl: dc,
		Enabled: true, secret: secret,
	}, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
