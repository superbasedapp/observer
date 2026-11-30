package aigwadmin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// PathPrefix is the prefix of every AI gateway admin route this package
// calls. internal/orgclient refuses any other path.
const PathPrefix = "/api/org/ai-gateway/"

// The admin routes, each an existing org server route (internal/orgserver
// server_aigateway.go), all gated by the admin:aigateway permission.
const (
	PathUpstreams   = PathPrefix + "upstreams"
	PathKeys        = PathPrefix + "keys"
	PathModelPolicy = PathPrefix + "model-policy"
	PathSettings    = PathPrefix + "settings"
	PathAddress     = PathPrefix + "address"
	PathUsage       = PathPrefix + "usage"
)

// Reply is one admin call's answer: the status and the body, bounded by the
// caller.
type Reply struct {
	Status int
	Body   []byte
}

// Caller performs one admin call against the organization this machine is
// signed in to. body is nil for a GET. The caller attaches the token; this
// package never sees the request.
type Caller func(ctx context.Context, method, path string, body []byte) (Reply, error)

// APIError is the organization's refusal: its status, error code and
// message (the {error, message} body every org route writes).
type APIError struct {
	Status  int
	Code    string
	Message string
}

// Error is the sentence a user reads: the code and the organization's own
// message, then what to do for the statuses that have one answer.
func (e *APIError) Error() string {
	msg := fmt.Sprintf("the organization answered %d", e.Status)
	if e.Code != "" {
		msg += " " + e.Code
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if hint := statusHint(e.Status, e.Code); hint != "" {
		msg += " (" + hint + ")"
	}
	return msg
}

// statusHints is the ordered hint table for a refusal, walked top-down.
var statusHints = []struct {
	status int
	code   string
	hint   string
}{
	{401, "", "the admin API token was refused: it may be revoked, expired or from another organization; run `observer aigateway token set` with a live one"},
	{403, "step_up_required", "this server requires a fresh multi-factor sign-in for gateway changes ([auth].privileged_step_up; the hosted service does), which an API token cannot give; make this change in the dashboard, signed in with multi-factor"},
	{403, "", "the token does not carry admin:aigateway, or the change needs a dashboard sign-in"},
	{404, "", "this organization server has no AI gateway admin route: the gateway is not part of this server or the server is older"},
}

func statusHint(status int, code string) string {
	for _, r := range statusHints {
		if r.status == status && (r.code == "" || r.code == code) {
			return r.hint
		}
	}
	return ""
}

// IsStatus reports whether err is the organization's refusal with status.
func IsStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

// Service runs the subcommands over Call. A provider key sent in a body is
// passed to Redact for every error the call returns, so a server that
// echoed it could not put it in front of the user.
type Service struct {
	Call Caller
	// Redactions are values that must never reach a result or an error
	// (the host passes the admin API token); every server-supplied text is
	// passed through Redact with them before it is shown.
	Redactions []string
}

// do performs one call and decodes a 2xx body into out (nil: ignored).
func (s Service) do(ctx context.Context, method, path string, in, out any, secrets ...string) error {
	if s.Call == nil {
		return errors.New("aigwadmin: no caller")
	}
	var body []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("aigwadmin: encode: %w", err)
		}
		body = b
	}
	secrets = append(secrets, s.Redactions...)
	rep, err := s.Call(ctx, method, path, body)
	if err != nil {
		return errors.New(Redact(err.Error(), secrets...))
	}
	if rep.Status < 200 || rep.Status > 299 {
		var e struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(rep.Body, &e)
		// Redact first, then clip: clipping first could cut a secret so
		// that its prefix survives unmatched.
		return &APIError{Status: rep.Status, Code: clip(Redact(e.Error, secrets...)), Message: clip(Redact(e.Message, secrets...))}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(rep.Body, out); err != nil {
		return fmt.Errorf("aigwadmin: the organization's answer to %s %s is not the expected JSON", method, path)
	}
	return nil
}

func clip(s string) string {
	const max = 400
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

// Upstream is one upstream as the organization lists it (no credential;
// HasSecret says whether one is held).
type Upstream struct {
	UpstreamID          string `json:"upstream_id"`
	Name                string `json:"name"`
	Kind                string `json:"kind"`
	BaseURL             string `json:"base_url"`
	APIVersion          string `json:"api_version,omitempty"`
	CredentialMode      string `json:"credential_mode"`
	DataControl         string `json:"data_control"`
	AllowPrivateNetwork bool   `json:"allow_private_network"`
	Enabled             bool   `json:"enabled"`
	HasSecret           bool   `json:"has_secret"`
	NoIncludeUsage      bool   `json:"no_include_usage"`
}

// Catalog is GET /api/org/ai-gateway/upstreams: the upstreams and the offer.
type Catalog struct {
	Upstreams []Upstream `json:"upstreams"`
	Offer
}

// Catalog reads the organization's upstreams and what its gateway offers.
func (s Service) Catalog(ctx context.Context) (Catalog, error) {
	var c Catalog
	if err := s.do(ctx, "GET", PathUpstreams, nil, &c); err != nil {
		return Catalog{}, err
	}
	sort.Slice(c.Upstreams, func(i, j int) bool { return c.Upstreams[i].UpstreamID < c.Upstreams[j].UpstreamID })
	return c, nil
}

// Providers is the preset table over this organization's offer.
func (s Service) Providers(ctx context.Context) ([]ProviderView, Offer, error) {
	c, err := s.Catalog(ctx)
	if err != nil {
		return nil, Offer{}, err
	}
	return ViewProviders(c.Offer), c.Offer, nil
}

// Upsert sends an upstream body (a create or an edit) and returns the saved
// upstream. The organization's refusal is the answer; when this machine had
// read the offer as not covering the upstream, that reading is added to it.
func (s Service) Upsert(ctx context.Context, b UpsertBody) (Upstream, error) {
	var u Upstream
	err := s.do(ctx, "POST", PathUpstreams, b.wire(), &u, b.secret.Reveal())
	if err != nil && b.Advisory != "" {
		return u, fmt.Errorf("%w (this machine read the gateway's offer the same way: %s)", err, b.Advisory)
	}
	return u, err
}

// Setup plans and creates a provider's upstream.
func (s Service) Setup(ctx context.Context, in SetupInput) (Upstream, error) {
	c, err := s.Catalog(ctx)
	if err != nil {
		return Upstream{}, err
	}
	b, err := PlanSetup(in, c.Offer)
	if err != nil {
		return Upstream{}, err
	}
	if existing, ok := findUpstream(c.Upstreams, b.UpstreamID); ok {
		return Upstream{}, fmt.Errorf("this organization already has an upstream %q (%s, %s); pick another --id, or turn it off with `observer aigateway upstreams disable %s` and pick another --id", existing.UpstreamID, existing.Kind, existing.BaseURL, existing.UpstreamID)
	}
	return s.Upsert(ctx, b)
}

// Add plans and creates an upstream from a raw kind and base URL.
func (s Service) Add(ctx context.Context, in AddInput) (Upstream, error) {
	c, err := s.Catalog(ctx)
	if err != nil {
		return Upstream{}, err
	}
	b, err := PlanAdd(in, c.Offer)
	if err != nil {
		return Upstream{}, err
	}
	if _, ok := findUpstream(c.Upstreams, b.UpstreamID); ok {
		return Upstream{}, fmt.Errorf("this organization already has an upstream %q; pick another id", b.UpstreamID)
	}
	return s.Upsert(ctx, b)
}

// Disable turns an upstream off. The organization's admin API has no delete
// route for an upstream, so the row is kept, disabled, with its sealed
// credential; the gateway sends it nothing while it is off.
//
// It sends the organization's disable-only write ({"upstream_id": id,
// "disable": true}), which changes nothing but the enabled flag: no field
// this machine read is sent back, so a concurrent dashboard edit is never
// overwritten, and the hosted gateway's allow-list does not run again (an
// upstream that no longer passes it can still be turned off). Every other
// refusal of the route (RBAC, a step-up, an unknown id) is the answer as
// before. An organization server older than the write refuses the field,
// and Disable says so rather than falling back to a full replace.
func (s Service) Disable(ctx context.Context, id string) (Upstream, error) {
	if err := CheckUpstreamID(id); err != nil {
		return Upstream{}, err
	}
	var u Upstream
	err := s.do(ctx, "POST", PathUpstreams, disableBody{UpstreamID: id, Disable: true}, &u)
	var ae *APIError
	switch {
	case errors.As(err, &ae) && ae.Status == 404 && ae.Code == "not_found" && strings.Contains(ae.Message, "upstream"):
		return Upstream{}, fmt.Errorf("this organization has no upstream %q (run `observer aigateway upstreams list`)", id)
	case errors.As(err, &ae) && ae.Status == 400 && strings.Contains(ae.Message, `unknown field "disable"`):
		return Upstream{}, errors.New("this organization server is older than the disable-only write, and a full re-send could overwrite a concurrent edit; turn the upstream off in the dashboard, or upgrade the server")
	}
	return u, err
}

// disableBody is the organization's disable-only upstream write.
type disableBody struct {
	UpstreamID string `json:"upstream_id"`
	Disable    bool   `json:"disable"`
}

func findUpstream(ups []Upstream, id string) (Upstream, bool) {
	for _, u := range ups {
		if u.UpstreamID == id {
			return u, true
		}
	}
	return Upstream{}, false
}

// MintInput is `observer aigateway keys mint`'s request.
type MintInput struct {
	// UserID is the member the key is bound to (default: the member this
	// machine is signed in as).
	UserID string `json:"user_id"`
	// Service, when set, makes an app key bound to that service.
	Service  string `json:"service,omitempty"`
	Label    string `json:"label,omitempty"`
	TTLHours int    `json:"ttl_hours,omitempty"`
}

// Minted is a minted key. Plaintext is the key itself: the caller writes it
// to an owner-only file and never prints it.
type Minted struct {
	KeyID   string `json:"key_id"`
	Kind    string `json:"kind,omitempty"`
	Service string `json:"service,omitempty"`
	Label   string `json:"label,omitempty"`
	// Plaintext is never marshalled: json:"-".
	Plaintext string `json:"-"`
}

// Mint mints a gateway key. The organization shows its plaintext once.
func (s Service) Mint(ctx context.Context, in MintInput) (Minted, error) {
	if strings.TrimSpace(in.UserID) == "" {
		return Minted{}, errors.New("no member to bind the key to: pass --user <member id>")
	}
	if in.TTLHours < 0 {
		return Minted{}, errors.New("--ttl-hours must not be negative")
	}
	var out struct {
		KeyID     string `json:"key_id"`
		Plaintext string `json:"plaintext"`
		Kind      string `json:"kind"`
		Service   string `json:"service"`
		Label     string `json:"label"`
	}
	if err := s.do(ctx, "POST", PathKeys, in, &out); err != nil {
		return Minted{}, err
	}
	if out.Plaintext == "" || out.KeyID == "" {
		return Minted{}, errors.New("the organization's answer carried no key")
	}
	return Minted{KeyID: out.KeyID, Kind: out.Kind, Service: out.Service, Label: out.Label, Plaintext: out.Plaintext}, nil
}

// Policy is the model policy document as the organization stores it.
type Policy struct {
	Stored    bool            `json:"stored"`
	Version   int64           `json:"version"`
	Policy    json.RawMessage `json:"policy"`
	UpdatedBy string          `json:"updated_by,omitempty"`
}

// PolicyShow reads the effective model policy (the stored one, or the
// built-in default with stored false).
func (s Service) PolicyShow(ctx context.Context) (Policy, error) {
	var p Policy
	err := s.do(ctx, "GET", PathModelPolicy, nil, &p)
	return p, err
}

// policyFields is the model policy document's field set
// (aigateway.ModelPolicy); the organization refuses any other field.
var policyFields = map[string]bool{
	"default_allow": true, "role_tiers": true, "team_tiers": true,
	"max_output_tokens": true, "default_max_output_tokens": true,
}

// CheckPolicyDocument is this machine's shape check of a model policy
// document: a JSON object whose fields are the policy's own. The
// organization validates the content when it is stored.
func CheckPolicyDocument(doc []byte) (json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(doc, &m); err != nil || m == nil {
		return nil, errors.New("the model policy must be one JSON object, for example {\"default_allow\": [\"*\"], \"default_max_output_tokens\": 4096}")
	}
	var unknown []string
	for k := range m {
		if !policyFields[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("the model policy has field(s) the gateway does not know: %s (known: default_allow, role_tiers, team_tiers, max_output_tokens, default_max_output_tokens)", strings.Join(unknown, ", "))
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("aigwadmin: encode policy: %w", err)
	}
	return out, nil
}

// PolicySet stores a model policy document (it replaces the stored one).
func (s Service) PolicySet(ctx context.Context, doc json.RawMessage) (Policy, error) {
	clean, err := CheckPolicyDocument(doc)
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	err = s.do(ctx, "PUT", PathModelPolicy, clean, &p)
	return p, err
}

// Address is GET /api/org/ai-gateway/address: where an app sends its model
// calls.
type Address struct {
	Mode       string            `json:"mode"`
	BaseURL    *string           `json:"base_url"`
	PathPrefix string            `json:"path_prefix"`
	Host       string            `json:"host"`
	Listener   string            `json:"listener"`
	Upstreams  []AddressUpstream `json:"upstreams"`
}

// AddressUpstream is one upstream's client address.
type AddressUpstream struct {
	UpstreamID    string  `json:"upstream_id"`
	Name          string  `json:"name"`
	Kind          string  `json:"kind"`
	Enabled       bool    `json:"enabled"`
	Client        string  `json:"client"`
	ClientBaseURL *string `json:"client_base_url"`
}

// Address reads the gateway's address document.
func (s Service) Address(ctx context.Context) (Address, error) {
	var a Address
	err := s.do(ctx, "GET", PathAddress, nil, &a)
	return a, err
}

// Status is `observer aigateway status`.
type Status struct {
	OrgName   string     `json:"org_name,omitempty"`
	OrgURL    string     `json:"org_url,omitempty"`
	Pooled    bool       `json:"pooled"`
	Mode      string     `json:"mode,omitempty"`
	BaseURL   string     `json:"base_url,omitempty"`
	Listener  string     `json:"listener,omitempty"`
	Upstreams []Upstream `json:"upstreams"`
	Enabled   int        `json:"upstreams_enabled"`
	// Settings is the subset of the gateway settings a status needs.
	Admission    string `json:"admission,omitempty"`
	OnStoreError string `json:"on_store_error,omitempty"`
	// Usage is this month's usage document when the organization serves
	// one (a hosted gateway), raw.
	Usage json.RawMessage `json:"usage,omitempty"`
	// Next is the next step, in plain words ("" when the gateway is set
	// up).
	Next string `json:"next,omitempty"`
}

// Status reads the upstreams, the address, the settings and, where served,
// the usage. A missing settings or usage route (an older server) leaves its
// fields empty rather than failing the status.
func (s Service) Status(ctx context.Context) (Status, error) {
	c, err := s.Catalog(ctx)
	if err != nil {
		return Status{}, err
	}
	st := Status{Pooled: c.Pooled, Upstreams: c.Upstreams}
	for _, u := range c.Upstreams {
		if u.Enabled {
			st.Enabled++
		}
	}
	if a, err := s.Address(ctx); err == nil {
		st.Mode, st.Listener = a.Mode, a.Listener
		if a.BaseURL != nil {
			st.BaseURL = *a.BaseURL
		}
	} else if !IsStatus(err, 404) {
		return Status{}, err
	}
	var set struct {
		Admission    string `json:"admission"`
		OnStoreError string `json:"on_store_error"`
	}
	if err := s.do(ctx, "GET", PathSettings, nil, &set); err == nil {
		st.Admission, st.OnStoreError = set.Admission, set.OnStoreError
	} else if !IsStatus(err, 404) {
		return Status{}, err
	}
	var usage json.RawMessage
	if err := s.do(ctx, "GET", PathUsage, nil, &usage); err == nil {
		st.Usage = usage
	}
	switch {
	case len(c.Upstreams) == 0:
		st.Next = "no upstream yet: run `observer aigateway providers`, then `observer aigateway setup --provider <id> --key-stdin`"
	case st.Enabled == 0:
		st.Next = "every upstream is off: add one with `observer aigateway setup --provider <id> --key-stdin`"
	default:
		st.Next = "mint a key with `observer aigateway keys mint --out <file>`, then print the app's settings with `observer aigateway env --key-file <file>`"
	}
	return st, nil
}
