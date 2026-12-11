// Package aigwfake is a fake org server for the AI gateway admin routes
// `observer aigateway` calls (lane AIGW-D): an httptest server holding the
// upstreams, keys, model policy and address in memory, checking the admin
// API token the way the real gate does (a bearer sbo-at- token, 401
// otherwise) and refusing unknown body fields the way the real strict
// decoder does. Tests only; nothing in the binary imports it.
package aigwfake

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
)

// Token is the admin API token the fake accepts.
const Token = "sbo-at-fakeadmintoken0123456789" //nolint:gosec // G101: a fake token for tests

// MintedKey is the plaintext the fake hands back for every minted key.
const MintedKey = "sbo-vk-fakeMintedGatewayKey0123456789" //nolint:gosec // G101: a fake key for tests

// Upstream is one stored upstream, with the sealed secret the fake kept.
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
	Secret              string `json:"-"`
	// DisableWrites counts the disable-only writes it took.
	DisableWrites int `json:"-"`
}

// Request is one request the fake saw.
type Request struct {
	Method, Path, Auth string
	Body               []byte
}

// Server is the fake.
type Server struct {
	*httptest.Server
	mu        sync.Mutex
	Upstreams map[string]*Upstream
	Policy    json.RawMessage
	Version   int64
	Kinds     []string
	Pooled    bool
	Hosts     map[string][]string
	BaseURL   string
	Requests  []Request
	// Status, when set for a path, is answered instead (with Code).
	Status map[string]int
	Code   map[string]string
}

// New starts a fake self-hosted org server with no upstreams.
func New() *Server {
	s := &Server{
		Upstreams: map[string]*Upstream{},
		Kinds:     []string{"openai_compatible", "anthropic", "openrouter", "azure_openai", "local", "custom", "gemini"},
		Hosts:     map[string][]string{},
		Status:    map[string]int{},
		Code:      map[string]string{},
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	s.BaseURL = s.URL + "/ai"
	return s
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

// strict decodes body into v, refusing unknown fields.
func strict(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	var body []byte
	if r.Body != nil {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		body = buf.Bytes()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Requests = append(s.Requests, Request{Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Body: body})
	if r.Header.Get("Authorization") != "Bearer "+Token {
		refuse(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if st, ok := s.Status[r.URL.Path]; ok {
		refuse(w, st, s.Code[r.URL.Path], "refused by the test")
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /api/org/ai-gateway/upstreams":
		ups := make([]*Upstream, 0, len(s.Upstreams))
		for _, u := range s.Upstreams {
			ups = append(ups, u)
		}
		sort.Slice(ups, func(i, j int) bool { return ups[i].UpstreamID < ups[j].UpstreamID })
		writeJSON(w, 200, map[string]any{"upstreams": ups, "kinds": s.Kinds, "pooled": s.Pooled, "allowed_hosts": s.Hosts})
	case "POST /api/org/ai-gateway/upstreams":
		s.upsertUpstream(w, body)
	case "POST /api/org/ai-gateway/keys":
		var b struct {
			UserID             string `json:"user_id"`
			MachineFingerprint string `json:"machine_fingerprint"`
			TTLHours           int    `json:"ttl_hours"`
			ThinAllowed        bool   `json:"thin_allowed"`
			Service            string `json:"service"`
			Label              string `json:"label"`
		}
		if err := strict(body, &b); err != nil || b.UserID == "" {
			refuse(w, 400, "bad_request", "user_id is required")
			return
		}
		kind := "developer"
		if b.Service != "" {
			kind = "app"
		}
		writeJSON(w, 200, map[string]any{"key_id": "vk_1", "plaintext": MintedKey, "shown_once": true, "service": b.Service, "label": b.Label, "kind": kind})
	case "GET /api/org/ai-gateway/model-policy":
		if s.Policy == nil {
			writeJSON(w, 200, map[string]any{"stored": false, "version": 0, "policy": map[string]any{"default_allow": []string{"*"}, "default_max_output_tokens": 0}})
			return
		}
		writeJSON(w, 200, map[string]any{"stored": true, "version": s.Version, "policy": s.Policy, "updated_by": "admin@example.test"})
	case "PUT /api/org/ai-gateway/model-policy":
		var p struct {
			DefaultAllow           []string            `json:"default_allow"`
			RoleTiers              map[string][]string `json:"role_tiers"`
			TeamTiers              map[string][]string `json:"team_tiers"`
			MaxOutputTokens        map[string]int      `json:"max_output_tokens"`
			DefaultMaxOutputTokens int                 `json:"default_max_output_tokens"`
		}
		if err := strict(body, &p); err != nil {
			refuse(w, 400, "bad_request", err.Error())
			return
		}
		s.Version++
		s.Policy = append(json.RawMessage(nil), body...)
		writeJSON(w, 200, map[string]any{"stored": true, "version": s.Version, "policy": s.Policy})
	case "GET /api/org/ai-gateway/settings":
		writeJSON(w, 200, map[string]any{"on_store_error": "closed", "admission": "follow_policy"})
	case "GET /api/org/ai-gateway/address":
		type au struct {
			UpstreamID    string  `json:"upstream_id"`
			Name          string  `json:"name"`
			Kind          string  `json:"kind"`
			Enabled       bool    `json:"enabled"`
			Client        string  `json:"client"`
			ClientBaseURL *string `json:"client_base_url"`
			RoutedBaseURL *string `json:"routed_base_url"`
		}
		var ups []au
		ids := make([]string, 0, len(s.Upstreams))
		for id := range s.Upstreams {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			u := s.Upstreams[id]
			client, suffix, routed := "openai", "/v1", true
			switch u.Kind {
			case "anthropic":
				client, suffix = "anthropic", ""
			case "azure_openai":
				client, suffix, routed = "azure_openai", "", false
			case "gemini":
				client, suffix, routed = "gemini", "", false
			}
			v := strings.TrimRight(s.BaseURL, "/") + "/" + id + suffix
			row := au{UpstreamID: id, Name: u.Name, Kind: u.Kind, Enabled: u.Enabled, Client: client, ClientBaseURL: &v}
			if routed {
				r := strings.TrimRight(s.BaseURL, "/") + suffix
				row.RoutedBaseURL = &r
			}
			ups = append(ups, row)
		}
		base := s.BaseURL
		routed := []string{"anthropic", "custom", "local", "openai_compatible", "openrouter"}
		writeJSON(w, 200, map[string]any{"mode": "single", "base_url": &base, "path_prefix": "/ai", "host": "", "upstreams": ups, "routed_kinds": routed})
	default:
		refuse(w, 404, "not_found", "no route")
	}
}

// Seen returns a copy of the requests the fake saw.
func (s *Server) Seen() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.Requests...)
}

// Get returns a copy of one upstream.
func (s *Server) Get(id string) (Upstream, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.Upstreams[id]
	if !ok {
		return Upstream{}, false
	}
	return *u, true
}

// upsertUpstream serves POST /api/org/ai-gateway/upstreams: a create, an
// edit, or the disable-only write. The caller holds s.mu.
func (s *Server) upsertUpstream(w http.ResponseWriter, body []byte) {
	var b struct {
		Create              bool   `json:"create"`
		UpstreamID          string `json:"upstream_id"`
		Name                string `json:"name"`
		Kind                string `json:"kind"`
		BaseURL             string `json:"base_url"`
		APIVersion          string `json:"api_version"`
		SecretRef           string `json:"secret_ref"`
		Secret              string `json:"secret"`
		CredentialMode      string `json:"credential_mode"`
		DataControl         string `json:"data_control"`
		AllowPrivateNetwork bool   `json:"allow_private_network"`
		Enabled             bool   `json:"enabled"`
		NoIncludeUsage      *bool  `json:"no_include_usage"`
		Disable             bool   `json:"disable"`
	}
	if err := strict(body, &b); err != nil {
		refuse(w, 400, "bad_request", err.Error())
		return
	}
	cur, exists := s.Upstreams[b.UpstreamID]
	// The disable-only write: only the enabled flag changes, like the
	// org server's gatewayUpstreamDisable.
	if b.Disable {
		if !exists {
			refuse(w, 404, "not_found", "no such upstream")
			return
		}
		cur.Enabled = false
		cur.DisableWrites++
		writeJSON(w, 200, cur)
		return
	}
	if b.Create && exists {
		refuse(w, 409, "upstream_exists", "the organization has this upstream")
		return
	}
	if !b.Create && !exists {
		refuse(w, 404, "not_found", "no such upstream")
		return
	}
	u := &Upstream{
		UpstreamID: b.UpstreamID, Name: b.Name, Kind: b.Kind, BaseURL: b.BaseURL, APIVersion: b.APIVersion,
		CredentialMode: b.CredentialMode, DataControl: b.DataControl, AllowPrivateNetwork: b.AllowPrivateNetwork, Enabled: b.Enabled,
	}
	if exists {
		u.Secret, u.NoIncludeUsage = cur.Secret, cur.NoIncludeUsage
	}
	if b.Secret != "" {
		u.Secret = b.Secret
	}
	if b.NoIncludeUsage != nil {
		u.NoIncludeUsage = *b.NoIncludeUsage
	}
	u.HasSecret = u.Secret != ""
	s.Upstreams[u.UpstreamID] = u
	writeJSON(w, 200, u)
}
