//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// sandbox_sandhold_dashboard.go is the SandHold card on the dashboard's
// Terminals > Sandboxes tab. GET /api/terminal/sandbox/sandhold reads only
// local facts (the connection record and the environment), like the row's
// probe: never the key, never the node. Every route is owner-local (a
// paired remote viewer reaches none). Nothing here is logged.

// sandholdNodeTimeout bounds one call to the node.
const sandholdNodeTimeout = 20 * time.Second

// sandholdOfferView is one isolation the node offered at connect, in its
// words: the tier ("shielded"), its title ("Shielded"), what it means, and
// the networks it can give ("none", "limited", "open").
type sandholdOfferView struct {
	Tier     string   `json:"tier"`
	Title    string   `json:"title"`
	Means    string   `json:"means,omitempty"`
	Networks []string `json:"networks"`
	Default  bool     `json:"default,omitempty"`
}

// sandholdConnectCommand is the exact command the card shows: there is no
// default node, so the person names theirs.
const sandholdConnectCommand = "observer sandbox connect <node-url>"

// sandholdPlaceView is the answer of GET /api/terminal/sandbox/sandhold.
type sandholdPlaceView struct {
	// Connected is true when a run could name a node: a saved sign-in, or
	// SANDHOLD_URL with SANDHOLD_API_KEY in the daemon's environment.
	Connected bool   `json:"connected"`
	Node      string `json:"node,omitempty"`
	User      string `json:"user,omitempty"`
	Org       string `json:"org,omitempty"`
	// ExpiresAt is when the saved key stops working; Expired once past.
	ExpiresAt string `json:"expires_at,omitempty"`
	Expired   bool   `json:"expired,omitempty"`
	// KeyStore says where the key is kept, in words (never the key).
	KeyStore string `json:"key_store,omitempty"`
	// FromEnv: SANDHOLD_API_KEY is set and wins over a saved sign-in.
	FromEnv      bool                `json:"from_env,omitempty"`
	Offers       []sandholdOfferView `json:"offers"`
	TargetsError string              `json:"targets_error,omitempty"`
	// Problem is why the connection record could not be read.
	Problem string `json:"problem,omitempty"`
	// ComponentActive: the SandHold sandboxes component is turned on, so a
	// sandboxed terminal can run on the node (it must also be in the
	// enabled backends).
	ComponentActive bool   `json:"component_active"`
	ConnectCommand  string `json:"connect_command"`
	ConfirmToken    string `json:"confirm_token"`
	// Template, TimeoutSeconds and MaxLifetimeSeconds are the row's
	// [terminal.sandbox.sandhold] values in effect.
	Template           string `json:"template,omitempty"`
	TimeoutSeconds     int    `json:"timeout_seconds"`
	MaxLifetimeSeconds int    `json:"max_lifetime_seconds"`
	// Connect is the dashboard sign-in in progress, so a reloaded page shows
	// its code again (nil when none runs).
	Connect *sandholdFlowView `json:"connect,omitempty"`
	// Via is how this machine reaches the node: "key" (a key from the
	// node's browser sign-in, kept in the keystore), "org" (short-lived
	// tokens from the organization's Agent Access, no key kept) or "env"
	// (SANDHOLD_API_KEY in the daemon's environment). Empty when not
	// connected.
	Via string `json:"via,omitempty"`
	// OrgConnection is the org connection's state (SandHold phase 3):
	// available or not and why, the organization's published node and
	// whether it requires the org connection. Read from local facts.
	OrgConnection *sandholdOrgState `json:"org_connection,omitempty"`
	// Plan is where the connected account stands, as last read (at
	// connect or the tab's refresh), in usage-credits words; nil without
	// one (sandbox_sandhold_advise.go).
	Plan *sandholdPlanView `json:"plan,omitempty"`
	// Credits is what a SandHold sandbox costs, in usage-credits words,
	// and BillingPage where a card is added (single billing). For an org
	// connection, Credits is the organization's line and BillingPage is
	// empty.
	Credits     string `json:"credits"`
	BillingPage string `json:"billing_page"`
	// Use is where Use SandHold stands (sandbox_sandhold_use.go): what it
	// would change, or what Stop using SandHold would put back. Nil when the
	// config could not be read.
	Use *sandholdUseView `json:"use,omitempty"`
}

// sandholdDashboardRoutes are the row's routes on the dashboard. The
// /api/terminal/sandbox prefix puts them under the terminals.sandbox
// component's guard, and the terminals section's governance.
func sandholdDashboardRoutes(configPath string, caller sandholdCaller) []dashapi.ExtraRoute {
	sec := dashapi.Section("terminals")
	return append([]dashapi.ExtraRoute{
		{Pattern: "GET /api/terminal/sandbox/sandhold", Capability: dashapi.CapabilityLocal, Section: sec, Handler: func(w http.ResponseWriter, r *http.Request) {
			sandholdPlaceHandler(w, r, configPath)
		}},
	}, append(append(sandholdConnectRoutes(configPath, caller), sandholdProfilesRoutes(configPath, caller)...), sandholdAdviseRoutes(configPath)...)...)
}

// sandholdComponentActive reports whether the SandHold sandboxes component
// is selected under the config at cfgPath (a variable so tests set it).
var sandholdComponentActive = func(cfgPath string) bool {
	cfg, _, err := config.LoadGovernance(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		return false
	}
	return sandboxDriverSelected(componentSnapshotForConfig(cfg), sandholdComponent)
}

// sandholdPlace is the row's view over local facts only.
func sandholdPlace(observerDir string, now time.Time) sandholdPlaceView {
	v := sandholdPlaceView{Offers: []sandholdOfferView{}, ConnectCommand: sandholdConnectCommand, Credits: sandhold.CreditsTerms, BillingPage: sandhold.CreditsBillingPage}
	conn, err := sandholdLoadConnection(observerDir)
	v.FromEnv = sandholdEnvKeySet()
	switch {
	case err != nil:
		v.Problem = "the SandHold connection record could not be read (" + sandhold.PlainLine(err.Error()) + "); connect again"
	case conn != nil:
		v.Connected = true
		// The panel says "signed in as <user> in <org>": a self-serve person
		// by name, "your own account", with no org id.
		v.Node = conn.URL
		v.User, v.Org = conn.Who()
		v.KeyStore = sandhold.PlainLine(conn.KeyStore)
		v.TargetsError = sandhold.PlainLine(conn.TargetsError)
		if !conn.ExpiresAt.IsZero() {
			v.ExpiresAt = conn.ExpiresAt.UTC().Format(time.RFC3339)
			v.Expired = conn.Expired(now)
		}
		v.Via = "key"
		if conn.ViaOrg() {
			v.Via = "org"
		}
		for _, o := range conn.Offers {
			v.Offers = append(v.Offers, sandholdOfferView{
				Tier: sandhold.PlainLine(o.Tier), Title: sandhold.TierTitle(sandhold.PlainLine(o.Tier)),
				Means: sandhold.PlainLine(o.Means), Networks: o.Networks, Default: o.Default,
			})
		}
	}
	if v.FromEnv {
		if node := sandholdNode(observerDir); node != "" {
			v.Connected, v.Node, v.Via = true, node, "env"
		}
	}
	// An org connection's SandHold use is the organization's: its line,
	// never the usage-credits terms or the Billing page (sandholdPlanFor).
	if v.Via == "org" {
		v.Credits, v.BillingPage = sandhold.OrgBillingLine, ""
	}
	if conn != nil && err == nil {
		v.Plan = sandholdPlanFor(conn.Plan, v.Via == "org")
	}
	return v
}

func sandholdPlaceHandler(w http.ResponseWriter, r *http.Request, configPath string) {
	tok := hostedConfirmToken(w, r)
	c, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil {
		sandholdDashJSON(w, http.StatusInternalServerError, map[string]string{"error": "load config: " + err.Error()})
		return
	}
	// The directory connect wrote (sandholdDefaultDeps): with a custom
	// [observer] db_path it is not ~/.observer.
	v := sandholdPlace(sandholdObserverDir(c), time.Now())
	v.ComponentActive = sandholdComponentActive(configPath)
	v.ConfirmToken = tok
	v.OrgConnection = sandholdOrgView(r.Context(), configPath, sandholdObserverDir(c))
	s := c.Terminal.Sandbox.SandHold
	v.Template, v.TimeoutSeconds, v.MaxLifetimeSeconds = sandhold.PlainLine(s.Template), s.EffectiveTimeoutSeconds(), s.EffectiveMaxLifetimeSeconds()
	if f := sandholdFlow.current(); sandholdFlowRunning(f.State) {
		v.Connect = &f
	}
	if u, err := sandholdUsePlanView(r.Context(), configPath, sandholdObserverDir(c), sandholdUseRouteIO(configPath)); err == nil {
		v.Use = &u
	}
	// The answer carries node-sent words (the kept plan, the whoami names,
	// the offers, the targets error). Each write of the record scrubbed them
	// of the secret in hand there (sandholdScrubRecord); on the way out the
	// answer is scrubbed once more of SANDHOLD_API_KEY, a value in hand. No
	// keychain is read here (round 4, item 2).
	sandholdNodeJSON(w, http.StatusOK, v, sandholdPlaceSecrets())
}

// sandholdPlaceSecrets is what the place view is scrubbed of on its way
// out: the SANDHOLD_API_KEY value, already in the environment. It reads no
// keychain, so opening the tab never touches it (a locked keyring could
// otherwise prompt); the saved key and an org connection's tokens were
// scrubbed from the record where it was written (sandholdScrubRecord).
func sandholdPlaceSecrets() []string {
	if k := sandholdEnv(sandhold.EnvKey); k != "" {
		return []string{k}
	}
	return nil
}

// sandholdGetConfirmed checks the confirm token of a GET that calls the
// node: a page on another site could otherwise make the browser send it
// (an image, a link) and so make this daemon call the node. The token's
// header is one no other site can set.
func sandholdGetConfirmed(w http.ResponseWriter, r *http.Request) bool {
	h := strings.TrimSpace(r.Header.Get(hostedConfirmHeader))
	ck, err := r.Cookie(hostedConfirmCookie)
	if h == "" || err != nil || subtle.ConstantTimeCompare([]byte(h), []byte(strings.TrimSpace(ck.Value))) != 1 {
		sandholdDashJSON(w, http.StatusForbidden, map[string]string{"error": "missing or mismatched confirm token", "fix": "reload the page"})
		return false
	}
	return true
}

// sandholdDashJSON writes v as JSON. No answer is built from the key (the
// routes' tests look for it in every answer: sandholdConnectCall).
func sandholdDashJSON(w http.ResponseWriter, status int, v any) {
	// Not HTML-escaped: the command shown reads "<node-url>", and the page
	// renders text, never markup.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		http.Error(w, "the answer could not be encoded", http.StatusInternalServerError)
		return
	}
	b := buf.Bytes()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// The connect routes are the SandHold card's Connect and
// Disconnect buttons (Rahul, 2026-11-28: connecting runs from the dashboard,
// not the command line). The daemon runs the same browser sign-in
// `observer sandbox connect` runs (sandbox_sandhold_connect.go, one
// implementation); the card shows the code, opens the node's approval page in
// a new tab, and polls until the person approved, refused, or the code ran
// out.
//
//   - POST /api/terminal/sandbox/sandhold/connect {"node"?} starts a sign-in
//     (one at a time, at most sandholdFlowMax long) and answers once the node
//     gave the code.
//   - GET  /api/terminal/sandbox/sandhold/connect is where it stands.
//   - POST /api/terminal/sandbox/sandhold/connect/cancel stops it.
//   - POST /api/terminal/sandbox/sandhold/disconnect is
//     `observer sandbox disconnect`.
//
// The rules a state-changing local action follows here: every route is
// owner-local (CapabilityLocal: a paired remote viewer reaches none); each
// needs the confirm token in its header with its cookie (a double submit no
// other site can make, so it is the CSRF check), and a POST needs a JSON
// body; a connect an AI agent's process sent (the launch hold's caller
// attribution, Options.LaunchCaller) is refused, since connecting signs this
// machine in to an account and only a person does that (the guard asks too:
// rules_selfapproval.go). The key the node gives never reaches the browser:
// it goes from the sign-in into the keystore, and every answer is written
// through sandholdDashJSON.

// sandholdCaller resolves who sent a dashboard request (the launch hold's
// resolver): dashapi.InitiatorAgent when an AI agent's process sent it.
type sandholdCaller func(ctx context.Context, client, server netip.AddrPort) (initiator, parentSession string)

// The bounds of one dashboard sign-in.
const (
	// sandholdFlowMax is the longest a sign-in runs (a node's code works
	// ten minutes; this bounds a node that names a longer one).
	sandholdFlowMax = 15 * time.Minute
	// sandholdStartWait is how long the start waits for the node's code.
	sandholdStartWait = 30 * time.Second
)

// The states of a dashboard sign-in.
const (
	sandholdFlowIdle      = "idle"
	sandholdFlowStarting  = "starting"
	sandholdFlowWaiting   = "waiting"
	sandholdFlowConnected = "connected"
	sandholdFlowDenied    = "denied"
	sandholdFlowExpired   = "expired"
	sandholdFlowCancelled = "cancelled"
	sandholdFlowNoSignIn  = "no_sign_in"
	sandholdFlowFailed    = "failed"
)

// sandholdFlowRunning reports a state the sign-in is still in.
func sandholdFlowRunning(state string) bool {
	return state == sandholdFlowStarting || state == sandholdFlowWaiting
}

// sandholdFlowEnd is one row of how a sign-in ended: the first row whose
// test holds names the state and what the card says. An empty msg means
// the error's own words.
type sandholdFlowEnd struct {
	is              func(error) bool
	state, msg, fix string
}

func sandholdErrIs(target error) func(error) bool {
	return func(err error) bool { return errors.Is(err, target) }
}

// sandholdFlowEnds is the table, walked top down.
var sandholdFlowEnds = []sandholdFlowEnd{
	{is: func(err error) bool { return err == nil }, state: sandholdFlowConnected},
	{is: sandholdErrIs(sandhold.ErrNoBrowserSignIn), state: sandholdFlowNoSignIn, msg: "This node has no browser sign-in (it is switched off there, or the node is older).", fix: "Ask the node's operator."},
	{is: sandholdErrIs(sandhold.ErrDenied), state: sandholdFlowDenied, msg: "The sign-in was refused on the approval page. Nothing was kept.", fix: "Press Connect to start again."},
	{is: sandholdErrIs(sandhold.ErrExpired), state: sandholdFlowExpired, msg: "The code was not approved in time. Nothing was kept.", fix: "Press Connect for a new code."},
	{is: sandholdErrIs(context.DeadlineExceeded), state: sandholdFlowExpired, msg: "The code was not approved in time. Nothing was kept.", fix: "Press Connect for a new code."},
	{is: sandholdErrIs(context.Canceled), state: sandholdFlowCancelled, msg: "Connecting was stopped. Nothing was kept.", fix: "Press Connect to start again."},
	{is: func(error) bool { return true }, state: sandholdFlowFailed, fix: "Press Connect to try again."},
}

// sandholdFlowEndOf walks sandholdFlowEnds for err.
func sandholdFlowEndOf(err error) (state, msg, fix string) {
	for _, row := range sandholdFlowEnds {
		if row.is(err) {
			msg = row.msg
			if msg == "" && err != nil {
				msg = sandhold.PlainLine(err.Error())
			}
			return row.state, msg, row.fix
		}
	}
	return sandholdFlowFailed, sandhold.PlainLine(err.Error()), ""
}

// sandholdFlowView is where a dashboard sign-in stands (never the key, never
// the device code: only the code the person compares on the page).
type sandholdFlowView struct {
	State    string `json:"state"`
	Node     string `json:"node,omitempty"`
	UserCode string `json:"user_code,omitempty"`
	Page     string `json:"page,omitempty"`
	// SameNode: the page is under the node asked for. OpenPage: the card
	// may open it by itself (same node, a plain web address).
	SameNode  bool     `json:"same_node,omitempty"`
	OpenPage  bool     `json:"open_page,omitempty"`
	ExpiresAt string   `json:"expires_at,omitempty"`
	Message   string   `json:"message,omitempty"`
	Fix       string   `json:"fix,omitempty"`
	Notes     []string `json:"notes,omitempty"`
}

// sandholdFlowRun is one sign-in the daemon runs.
type sandholdFlowRun struct {
	view   sandholdFlowView
	cancel context.CancelFunc
	done   chan struct{}
}

// sandholdFlows owns the daemon's one dashboard sign-in.
type sandholdFlows struct {
	mu  sync.Mutex
	cur *sandholdFlowRun
}

// sandholdFlow is the daemon's sign-in.
var sandholdFlow = &sandholdFlows{}

// errSandholdFlowRunning refuses a second sign-in.
var errSandholdFlowRunning = errors.New("a SandHold sign-in is already running")

// current is a copy of where the sign-in stands (idle when none ran).
func (f *sandholdFlows) current() sandholdFlowView {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cur == nil {
		return sandholdFlowView{State: sandholdFlowIdle}
	}
	v := f.cur.view
	v.Notes = append([]string(nil), v.Notes...)
	return v
}

// running reports a sign-in in progress.
func (f *sandholdFlows) running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cur != nil && sandholdFlowRunning(f.cur.view.State)
}

// start begins a sign-in to node and answers once the node gave the code (or
// the sign-in ended first, or sandholdStartWait passed).
func (f *sandholdFlows) start(deps sandholdDeps, node string) (sandholdFlowView, error) {
	f.mu.Lock()
	if f.cur != nil && sandholdFlowRunning(f.cur.view.State) {
		f.mu.Unlock()
		return f.current(), errSandholdFlowRunning
	}
	ctx, cancel := context.WithTimeout(context.Background(), sandholdFlowMax)
	run := &sandholdFlowRun{
		view:   sandholdFlowView{State: sandholdFlowStarting, Node: node},
		cancel: cancel, done: make(chan struct{}),
	}
	f.cur = run
	f.mu.Unlock()
	if deps.now == nil {
		deps.now = time.Now
	}

	shownCh := make(chan struct{})
	var once sync.Once
	shown := func(s sandhold.Start, sameNode bool) {
		f.mu.Lock()
		page := s.Page()
		run.view.State = sandholdFlowWaiting
		run.view.UserCode, run.view.Page = sandhold.PlainLine(s.UserCode), page
		run.view.SameNode = sameNode
		run.view.OpenPage = sameNode && sandholdBrowserSafe.MatchString(page)
		run.view.ExpiresAt = deps.now().Add(time.Duration(sandholdCodeMinutes(s)) * time.Minute).UTC().Format(time.RFC3339)
		f.mu.Unlock()
		once.Do(func() { close(shownCh) })
	}
	note := func(n string) {
		f.mu.Lock()
		run.view.Notes = append(run.view.Notes, sandhold.PlainLine(n))
		f.mu.Unlock()
	}
	go func() {
		defer close(run.done)
		defer cancel()
		k, err := sandholdSignInKeep(ctx, deps, node, shown, note)
		state, msg, fix := sandholdFlowEndOf(err)
		if state == sandholdFlowConnected {
			msg = "Connected to " + node
			if who, in := k.conn.Who(); who != "" {
				msg += " as " + who
				if in != "" {
					msg += " in " + in
				}
			}
			msg += "."
		}
		f.mu.Lock()
		run.view.State, run.view.Message, run.view.Fix = state, msg, fix
		// The code is spent: never show it again.
		run.view.UserCode, run.view.OpenPage = "", false
		f.mu.Unlock()
	}()
	select {
	case <-shownCh:
	case <-run.done:
	case <-time.After(sandholdStartWait):
	}
	return f.current(), nil
}

// stop cancels a running sign-in and waits briefly for it to end.
func (f *sandholdFlows) stop() sandholdFlowView {
	f.mu.Lock()
	run := f.cur
	f.mu.Unlock()
	if run != nil {
		run.cancel()
		select {
		case <-run.done:
		case <-time.After(5 * time.Second):
		}
	}
	return f.current()
}

// sandholdDashDeps are the sign-in's seams for the dashboard (a variable so
// tests give a temporary keystore and no waiting): the CLI's, with no
// browser opened by the daemon (the card opens the page).
var sandholdDashDeps = func(configPath string) (sandholdDeps, error) {
	deps, err := sandholdDefaultDeps(configPath)
	deps.openBrowser = nil
	return deps, err
}

// sandholdConnectRoutes are the card's connect routes.
func sandholdConnectRoutes(configPath string, caller sandholdCaller) []dashapi.ExtraRoute {
	sec := dashapi.Section("terminals")
	routes := []dashapi.ExtraRoute{
		{Pattern: "POST /api/terminal/sandbox/sandhold/connect", Capability: dashapi.CapabilityLocal, Section: sec, Handler: sandholdConnectStartHandler(configPath, caller)},
		{Pattern: "GET /api/terminal/sandbox/sandhold/connect", Capability: dashapi.CapabilityLocal, Section: sec, Handler: sandholdConnectStateHandler},
		{Pattern: "POST /api/terminal/sandbox/sandhold/connect/cancel", Capability: dashapi.CapabilityLocal, Section: sec, Handler: sandholdConnectCancelHandler},
		{Pattern: "POST /api/terminal/sandbox/sandhold/disconnect", Capability: dashapi.CapabilityLocal, Section: sec, Handler: sandholdDisconnectHandler(configPath, caller)},
		sandholdOpenRoute(configPath, caller),
	}
	return append(routes, sandholdUseRoutes(configPath, caller)...)
}

// sandholdRequestEnds is a request's two ends (what the caller resolver
// walks from).
func sandholdRequestEnds(r *http.Request) (client, server netip.AddrPort) {
	return hostedRequestEnds(r)
}

// sandholdAgentRefusals are the words of an agent refusal, per action.
var sandholdAgentRefusals = map[string]struct{ asked, button string }{
	"connect":    {asked: "connect this machine to SandHold", button: "Connect"},
	"disconnect": {asked: "disconnect this machine from SandHold", button: "Disconnect"},
}

// sandholdAgentRefused refuses a connect or disconnect an AI agent's
// process sent (what names which, a key of sandholdAgentRefusals).
func sandholdAgentRefused(w http.ResponseWriter, r *http.Request, caller sandholdCaller, what string) bool {
	if caller == nil {
		return false
	}
	client, server := sandholdRequestEnds(r)
	if who, _ := caller(r.Context(), client, server); who != dashapi.InitiatorAgent {
		return false
	}
	words := sandholdAgentRefusals[what]
	sandholdDashJSON(w, http.StatusForbidden, map[string]string{
		"error": "An AI agent asked to " + words.asked + ". Only a person does that.",
		"fix":   "Press " + words.button + " on the SandHold card in Terminals > Settings > Sandboxes yourself.",
		"code":  "agent_initiated",
	})
	return true
}

// sandholdConnectBody is a connect's body: the node, or none for the node a
// sign-in would pick (SANDHOLD_URL, else the saved node; there is no default
// node).
type sandholdConnectBody struct {
	Node string `json:"node"`
}

// sandholdReadConnectBody reads the body ({} or {"node": ...}).
func sandholdReadConnectBody(w http.ResponseWriter, r *http.Request) (sandholdConnectBody, bool) {
	var b sandholdConnectBody
	dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil && !errors.Is(err, io.EOF) {
		sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "the request body is not {\"node\": \"<node address>\"}"})
		return b, false
	}
	b.Node = strings.TrimSpace(b.Node)
	if len(b.Node) > 512 || strings.ContainsFunc(b.Node, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": "the node address is too long or holds a control character"})
		return b, false
	}
	return b, true
}

func sandholdConnectStartHandler(configPath string, caller sandholdCaller) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hostedConfirmed(w, r) || sandholdAgentRefused(w, r, caller, "connect") {
			return
		}
		body, ok := sandholdReadConnectBody(w, r)
		if !ok {
			return
		}
		deps, err := sandholdDashDeps(configPath)
		if err != nil {
			sandholdDashJSON(w, http.StatusInternalServerError, map[string]string{"error": sandhold.PlainLine(err.Error())})
			return
		}
		if sandholdFlow.running() {
			sandholdDashJSON(w, http.StatusConflict, map[string]any{"error": errSandholdFlowRunning.Error(), "fix": "finish it on the approval page, or stop it", "connect": sandholdFlow.current()})
			return
		}
		node, err := sandholdConnectNode(deps, body.Node)
		if err != nil {
			sandholdDashJSON(w, http.StatusBadRequest, map[string]string{"error": sandhold.PlainLine(err.Error())})
			return
		}
		v, err := sandholdFlow.start(deps, node)
		if errors.Is(err, errSandholdFlowRunning) {
			sandholdDashJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "fix": "finish it on the approval page, or stop it", "connect": v})
			return
		}
		status := http.StatusAccepted
		if !sandholdFlowRunning(v.State) && v.State != sandholdFlowConnected {
			status = http.StatusUnprocessableEntity
		}
		sandholdDashJSON(w, status, v)
	}
}

func sandholdConnectStateHandler(w http.ResponseWriter, r *http.Request) {
	if !sandholdGetConfirmed(w, r) {
		return
	}
	sandholdDashJSON(w, http.StatusOK, sandholdFlow.current())
}

func sandholdConnectCancelHandler(w http.ResponseWriter, r *http.Request) {
	if !hostedConfirmed(w, r) {
		return
	}
	sandholdDashJSON(w, http.StatusOK, sandholdFlow.stop())
}

// sandholdDisconnectHandler is POST .../disconnect. Disconnecting revokes
// this machine's key at the node, the person's call like the connect
// (operator, 2026-12-07): an agent's process is refused here as well as by
// the guard.
func sandholdDisconnectHandler(configPath string, caller sandholdCaller) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hostedConfirmed(w, r) || sandholdAgentRefused(w, r, caller, "disconnect") {
			return
		}
		deps, err := sandholdDashDeps(configPath)
		if err != nil {
			sandholdDashJSON(w, http.StatusInternalServerError, map[string]string{"error": sandhold.PlainLine(err.Error())})
			return
		}
		sandholdFlow.stop()
		ctx, cancel := context.WithTimeout(r.Context(), sandholdNodeTimeout)
		defer cancel()
		var out bytes.Buffer
		if err := runSandholdDisconnect(ctx, &out, deps); err != nil {
			sandholdDashJSON(w, http.StatusInternalServerError, map[string]string{"error": strings.TrimPrefix(sandhold.PlainLine(err.Error()), "sandbox disconnect: ")})
			return
		}
		sandholdDashJSON(w, http.StatusOK, map[string]any{"connected": false, "message": sandholdLines(out.String())})
	}
}

// sandholdLines is a command's output as its non-empty lines, trimmed.
func sandholdLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}
