//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// sandbox_sandhold_profiles_routes.go is the Profiles section of the
// SandHold card (SandHold decisions 2026-12-01 and 2026-12-02): the
// connected node's sandbox profiles and org secrets, listed, read, saved,
// duplicated and deleted over the connection this machine already has (the
// row's own credential: SANDHOLD_API_KEY, the org connection, or the saved
// sign-in, the one `observer sandbox profiles` uses). SandHold keeps them;
// Observer keeps nothing but the default profile's name
// ([terminal.sandbox.sandhold].template).
//
//   - GET    /api/terminal/sandbox/sandhold/profiles                  the list, and the default
//   - GET    /api/terminal/sandbox/sandhold/profiles/{name}           one, with its ETag
//   - PUT    /api/terminal/sandbox/sandhold/profiles/{name}           {setup, about, shared, etag}: etag "" creates
//   - DELETE /api/terminal/sandbox/sandhold/profiles/{name}           {etag}
//   - POST   /api/terminal/sandbox/sandhold/profiles/{name}/duplicate {to}
//   - GET    /api/terminal/sandbox/sandhold/secrets                   the org's secrets: names, hosts, bound
//   - PUT    /api/terminal/sandbox/sandhold/secrets/{name}            {value, hosts, plain}
//   - DELETE /api/terminal/sandbox/sandhold/secrets/{name}            {}
//
// The rules of the other SandHold routes hold: every route is owner-local, a
// GET that calls the node needs the confirm token's header and a write the
// token with a JSON body; the credential never reaches the browser (every
// answer is redacted against it). A secret's value is write-only: it comes
// in a PUT's body, goes to the node once and is never answered, logged or
// kept (every answer to that PUT is redacted against it too). Creating,
// changing, duplicating and deleting a profile or a secret is a person's
// call: a write an AI agent's process sent is refused here (and by guard
// rule R-165), while choosing a profile for a launch stays open to agents.
// Every profile write is conditional, so an edit made elsewhere comes back
// as 409 profile_changed with "reload", never a silent overwrite; the node
// re-checks every save against the org's rules.

// sandholdProfileBodyMax bounds a profile save's body; a secret's body is
// bounded by the value's own bound (the CLI's).
const (
	sandholdProfileBodyMax = 64 << 10
	sandholdSecretBodyMax  = secretValueMax + 8<<10
)

// sandholdProfilesRoutes are the Profiles section's routes.
func sandholdProfilesRoutes(configPath string, caller sandholdCaller) []dashapi.ExtraRoute {
	sec := dashapi.Section("terminals")
	const base = "/api/terminal/sandbox/sandhold/profiles"
	const secrets = "/api/terminal/sandbox/sandhold/secrets"
	route := func(pattern string, h http.HandlerFunc) dashapi.ExtraRoute {
		return dashapi.ExtraRoute{Pattern: pattern, Capability: dashapi.CapabilityLocal, Section: sec, Handler: h}
	}
	return []dashapi.ExtraRoute{
		route("GET "+base, sandholdProfilesListHandler(configPath)),
		route("GET "+base+"/{name}", sandholdProfileGetHandler(configPath)),
		route("PUT "+base+"/{name}", sandholdProfileSaveHandler(configPath, caller)),
		route("DELETE "+base+"/{name}", sandholdProfileDeleteHandler(configPath, caller)),
		route("POST "+base+"/{name}/duplicate", sandholdProfileDuplicateHandler(configPath, caller)),
		route("GET "+secrets, sandholdSecretsListHandler(configPath)),
		route("PUT "+secrets+"/{name}", sandholdSecretSaveHandler(configPath, caller)),
		route("DELETE "+secrets+"/{name}", sandholdSecretDeleteHandler(configPath, caller)),
	}
}

// sandholdDefaultProfile is [terminal.sandbox.sandhold].template under the
// config at cfgPath ("" when none or unreadable; a variable for tests).
var sandholdDefaultProfile = func(cfgPath string) string {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		return ""
	}
	return sandhold.PlainLine(cfg.Terminal.Sandbox.SandHold.Template)
}

// sandholdProfilesConn is one request's connection to the node: the API and
// what every answer is redacted against.
type sandholdProfilesConn struct {
	api     *sandhold.Client
	secrets []string
}

// sandholdProfilesConnect opens the node with the row's credential, or
// answers why it cannot (409 not_connected when there is no usable
// connection).
func sandholdProfilesConnect(w http.ResponseWriter, configPath string) (sandholdProfilesConn, bool) {
	deps, err := sandholdDefaultDeps(configPath)
	if err != nil {
		sandholdDashJSON(w, http.StatusInternalServerError, map[string]string{"error": sandhold.PlainLine(err.Error())})
		return sandholdProfilesConn{}, false
	}
	api, cred, err := sandholdAPIFor(deps.observerDir)
	if err != nil {
		msg := sandhold.PlainLine(sandboxremote.Redact(err.Error(), cred.Secrets()))
		sandholdDashJSON(w, http.StatusConflict, map[string]string{
			"error": msg,
			"fix":   "press Connect on the SandHold card, or run " + sandholdConnectCommand,
			"code":  "not_connected",
		})
		return sandholdProfilesConn{}, false
	}
	return sandholdProfilesConn{api: api, secrets: cred.Secrets()}, true
}

// json writes v redacted against the credential and extra (a secret's
// value on its own save), as JSON and as each would appear inside a JSON
// string.
func (c sandholdProfilesConn) json(w http.ResponseWriter, status int, v any, extra ...string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		http.Error(w, "the answer could not be encoded", http.StatusInternalServerError)
		return
	}
	b := buf.Bytes()
	for _, s := range append(append([]string(nil), c.secrets...), extra...) {
		for _, form := range redactForms(s) {
			b = bytes.ReplaceAll(b, form, []byte("[redacted]"))
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// redactForms are the ways s can stand in a JSON answer: as written, and
// inside a JSON string with HTML escaping on (json.Marshal: <, > and & as
// \u003c, \u003e, \u0026) and off (this answer's own encoder), each at
// least 4 bytes (a secret's value is refused under 4 bytes; the
// connection's key and token are long).
func redactForms(s string) [][]byte {
	var out [][]byte
	add := func(f []byte) {
		if len(f) < secretValueMin {
			return
		}
		for _, have := range out {
			if bytes.Equal(have, f) {
				return
			}
		}
		out = append(out, f)
	}
	add([]byte(s))
	if q, err := json.Marshal(s); err == nil {
		add(bytes.TrimSuffix(bytes.TrimPrefix(q, []byte(`"`)), []byte(`"`)))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(s) == nil {
		q := bytes.TrimSuffix(bytes.TrimSpace(buf.Bytes()), []byte(`"`))
		add(bytes.TrimPrefix(q, []byte(`"`)))
	}
	return out
}

// fail writes a failed node call: a profile conflict as 409 with the code
// the page branches on, the node's refusal as 422 with its status and code,
// a node that could not be reached as 502, and a check that failed before
// anything went out as 400.
func (c sandholdProfilesConn) fail(w http.ResponseWriter, err error, extra ...string) {
	var ae *sandhold.APIError
	_ = errors.As(err, &ae)
	msg, fix := sandhold.PlainLine(err.Error()), ""
	if ae != nil {
		msg, fix = sandhold.PlainLine(ae.Msg), sandhold.PlainLine(ae.Fix)
	}
	switch {
	case errors.Is(err, sandhold.ErrProfileChanged):
		if fix == "" {
			fix = "reload the profile and make your change again"
		}
		c.json(w, http.StatusConflict, map[string]string{"error": msg, "fix": fix, "code": sandhold.CodeProfileChanged}, extra...)
	case errors.Is(err, sandhold.ErrProfileExists):
		c.json(w, http.StatusConflict, map[string]string{"error": msg, "fix": fix, "code": sandhold.CodeProfileExists}, extra...)
	case ae != nil:
		c.json(w, http.StatusUnprocessableEntity, map[string]any{"error": msg, "fix": fix, "node_status": ae.Status, "code": ae.Code}, extra...)
	case errors.Is(err, sandhold.ErrUnreachable):
		c.json(w, http.StatusBadGateway, map[string]string{"error": msg}, extra...)
	default:
		c.json(w, http.StatusBadRequest, map[string]string{"error": msg}, extra...)
	}
}

// sandholdNodeContext bounds one route's node calls.
func sandholdNodeContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), sandholdNodeTimeout)
}

// sandholdProfilesAgentRefusals are the words of an agent refusal, per
// thing changed.
var sandholdProfilesAgentRefusals = map[string]struct{ asked, place, still string }{
	"profile": {
		asked: "An AI agent asked to change a SandHold profile. Only a person creates, changes or deletes profiles.",
		place: "Make the change yourself on the SandHold card's Profiles section, or with 'observer sandbox profiles'.",
		still: " An agent may still start a sandbox from an existing profile.",
	},
	"secret": {
		asked: "An AI agent asked to set or delete a SandHold org secret. Only a person does that.",
		place: "Make the change yourself on the SandHold card's Profiles section, or with 'observer sandbox secrets'.",
	},
}

// sandholdProfilesWriteRefused refuses a write an AI agent's process sent
// (what: "profile" or "secret"): profiles and secrets decide what every
// later sandbox gets (its isolation, network, packages and credentials), so
// only a person changes them.
func sandholdProfilesWriteRefused(w http.ResponseWriter, r *http.Request, caller sandholdCaller, what string) bool {
	if caller == nil {
		return false
	}
	client, server := sandholdRequestEnds(r)
	if who, _ := caller(r.Context(), client, server); who != dashapi.InitiatorAgent {
		return false
	}
	words := sandholdProfilesAgentRefusals[what]
	sandholdDashJSON(w, http.StatusForbidden, map[string]string{"error": words.asked, "fix": words.place + words.still, "code": "agent_initiated"})
	return true
}

// sandholdProfileName reads and checks the {name} path value.
func sandholdProfileName(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if !sandhold.ValidProfileName(name) {
		sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "a profile's name is lowercase letters, digits and dashes, at most 40 characters"})
		return "", false
	}
	return name, true
}

// sandholdSecretName reads and checks a secret's {name}.
func sandholdSecretName(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if !sandhold.ValidSecretName(name) {
		sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "a secret's name is letters, digits and _, not starting with a digit, at most 64 characters"})
		return "", false
	}
	return name, true
}

// sandholdReadJSON decodes a bounded JSON body that holds no unknown field.
// The decoder's own error is not answered: it may quote the body.
func sandholdReadJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "the request body is not the JSON expected"})
		return false
	}
	return true
}

func sandholdProfilesListHandler(configPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !sandholdGetConfirmed(w, r) {
			return
		}
		c, ok := sandholdProfilesConnect(w, configPath)
		if !ok {
			return
		}
		ctx, cancel := sandholdNodeContext(r)
		defer cancel()
		ps, err := c.api.ListProfiles(ctx)
		if err != nil {
			c.fail(w, err)
			return
		}
		if ps == nil {
			ps = []sandhold.Profile{}
		}
		c.json(w, http.StatusOK, map[string]any{"node": c.api.URL, "profiles": ps, "default": sandholdDefaultProfile(configPath)})
	}
}

func sandholdProfileGetHandler(configPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !sandholdGetConfirmed(w, r) {
			return
		}
		name, ok := sandholdProfileName(w, r)
		if !ok {
			return
		}
		c, ok := sandholdProfilesConnect(w, configPath)
		if !ok {
			return
		}
		ctx, cancel := sandholdNodeContext(r)
		defer cancel()
		p, err := c.api.GetProfile(ctx, name)
		if err != nil {
			c.fail(w, err)
			return
		}
		c.json(w, http.StatusOK, map[string]any{"node": c.api.URL, "profile": p})
	}
}

// sandholdProfileSaveBody is a save from the page: the profile and the
// ETag it was read with ("" for a new one).
type sandholdProfileSaveBody struct {
	Setup  sandhold.ProfileSetup `json:"setup"`
	About  string                `json:"about"`
	Shared bool                  `json:"shared"`
	ETag   string                `json:"etag"`
}

func sandholdProfileSaveHandler(configPath string, caller sandholdCaller) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hostedConfirmed(w, r) || sandholdProfilesWriteRefused(w, r, caller, "profile") {
			return
		}
		name, ok := sandholdProfileName(w, r)
		if !ok {
			return
		}
		var b sandholdProfileSaveBody
		if !sandholdReadJSON(w, r, sandholdProfileBodyMax, &b) {
			return
		}
		in := sandhold.ProfileSave{Setup: b.Setup, About: strings.TrimSpace(b.About), Shared: b.Shared}
		if msg := in.Problem(); msg != "" {
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		c, ok := sandholdProfilesConnect(w, configPath)
		if !ok {
			return
		}
		ctx, cancel := sandholdNodeContext(r)
		defer cancel()
		etag := strings.TrimSpace(b.ETag)
		p, err := c.api.SaveProfile(ctx, name, in, etag)
		if err != nil {
			c.fail(w, err)
			return
		}
		status := http.StatusOK
		if etag == "" {
			status = http.StatusCreated
		}
		c.json(w, status, map[string]any{"node": c.api.URL, "profile": p})
	}
}

func sandholdProfileDeleteHandler(configPath string, caller sandholdCaller) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hostedConfirmed(w, r) || sandholdProfilesWriteRefused(w, r, caller, "profile") {
			return
		}
		name, ok := sandholdProfileName(w, r)
		if !ok {
			return
		}
		var b struct {
			ETag string `json:"etag"`
		}
		if !sandholdReadJSON(w, r, sandholdProfileBodyMax, &b) {
			return
		}
		if strings.TrimSpace(b.ETag) == "" {
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "a profile is deleted with the ETag it was read with", "fix": "reload the profile and delete it again"})
			return
		}
		c, ok := sandholdProfilesConnect(w, configPath)
		if !ok {
			return
		}
		ctx, cancel := sandholdNodeContext(r)
		defer cancel()
		if err := c.api.DeleteProfile(ctx, name, strings.TrimSpace(b.ETag)); err != nil {
			c.fail(w, err)
			return
		}
		c.json(w, http.StatusOK, map[string]any{"node": c.api.URL, "deleted": name})
	}
}

func sandholdProfileDuplicateHandler(configPath string, caller sandholdCaller) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hostedConfirmed(w, r) || sandholdProfilesWriteRefused(w, r, caller, "profile") {
			return
		}
		name, ok := sandholdProfileName(w, r)
		if !ok {
			return
		}
		var b struct {
			To string `json:"to"`
		}
		if !sandholdReadJSON(w, r, sandholdProfileBodyMax, &b) {
			return
		}
		to := strings.TrimSpace(b.To)
		if !sandhold.ValidProfileName(to) {
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "name the copy with lowercase letters, digits and dashes, at most 40 characters"})
			return
		}
		c, ok := sandholdProfilesConnect(w, configPath)
		if !ok {
			return
		}
		ctx, cancel := sandholdNodeContext(r)
		defer cancel()
		p, err := c.api.DuplicateProfile(ctx, name, to)
		if err != nil {
			c.fail(w, err)
			return
		}
		c.json(w, http.StatusCreated, map[string]any{"node": c.api.URL, "profile": p})
	}
}

// sandholdSecretsListHandler answers the org's secrets with their hosts and
// bound state, for the profile editor's secret picker (never a value: the
// node sends none).
func sandholdSecretsListHandler(configPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !sandholdGetConfirmed(w, r) {
			return
		}
		c, ok := sandholdProfilesConnect(w, configPath)
		if !ok {
			return
		}
		ctx, cancel := sandholdNodeContext(r)
		defer cancel()
		list, err := c.api.ListSecrets(ctx)
		if err != nil {
			c.fail(w, err)
			return
		}
		if list == nil {
			list = []sandhold.Secret{}
		}
		c.json(w, http.StatusOK, map[string]any{"node": c.api.URL, "secrets": list})
	}
}

// sandholdSecretSaveBody is a secret's save: the value (write-only), and
// the hosts it is for or plain.
type sandholdSecretSaveBody struct {
	Value string   `json:"value"`
	Hosts []string `json:"hosts"`
	Plain bool     `json:"plain"`
}

func sandholdSecretSaveHandler(configPath string, caller sandholdCaller) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hostedConfirmed(w, r) || sandholdProfilesWriteRefused(w, r, caller, "secret") {
			return
		}
		name, ok := sandholdSecretName(w, r)
		if !ok {
			return
		}
		var b sandholdSecretSaveBody
		if !sandholdReadJSON(w, r, sandholdSecretBodyMax, &b) {
			return
		}
		value := b.Value
		b.Value = ""
		switch {
		case value == "":
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "the value is empty"})
			return
		case len(value) > secretValueMax:
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "the value is too long"})
			return
		case len(value) < secretValueMin:
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": secretValueTooShort})
			return
		case b.Plain && len(b.Hosts) > 0:
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "a secret is either bound to hosts or plain, not both"})
			return
		case !b.Plain && len(b.Hosts) == 0:
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "say which hosts " + name + " is for", "fix": "or choose plain, only if code in the sandbox must read the real value"})
			return
		}
		c, ok := sandholdProfilesConnect(w, configPath)
		if !ok {
			return
		}
		ctx, cancel := sandholdNodeContext(r)
		defer cancel()
		s, err := c.api.PutSecret(ctx, name, value, b.Hosts, b.Plain)
		if err != nil {
			c.fail(w, err, value)
			return
		}
		c.json(w, http.StatusOK, map[string]any{"node": c.api.URL, "secret": s}, value)
	}
}

func sandholdSecretDeleteHandler(configPath string, caller sandholdCaller) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hostedConfirmed(w, r) || sandholdProfilesWriteRefused(w, r, caller, "secret") {
			return
		}
		name, ok := sandholdSecretName(w, r)
		if !ok {
			return
		}
		c, ok := sandholdProfilesConnect(w, configPath)
		if !ok {
			return
		}
		ctx, cancel := sandholdNodeContext(r)
		defer cancel()
		if err := c.api.DeleteSecret(ctx, name); err != nil {
			c.fail(w, err)
			return
		}
		c.json(w, http.StatusOK, map[string]any{"node": c.api.URL, "deleted": name})
	}
}
