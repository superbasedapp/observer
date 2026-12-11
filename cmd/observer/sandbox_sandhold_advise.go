//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// sandbox_sandhold_advise.go is the node's advisor and the account's plan
// on the dashboard's Terminals > Sandboxes tab (ported from the SandHold
// fork, b06469ee2c and 3db0706a82):
//
//   - GET  /api/terminal/sandbox/sandhold/advise asks the connected node for
//     its three questions, and POST answers them and returns the node's
//     advice (the isolation, the network, why, and the command).
//   - GET  /api/terminal/sandbox/sandhold/plan reads where the account stands
//     with the node (GET /v1/offer) and keeps it in the connection record.
//
// Each runs only when the person presses the tab's button. The call goes from
// this daemon to the node the credential is bound to (a key, or an org
// connection's short-lived token); the browser never sees either, and every
// answer is scrubbed of the credential before it is written. All three are
// owner-local (a paired remote viewer reaches none) and need the confirm
// token in a header another site cannot send. Nothing here is logged.
//
// The plan is shown in usage-credits words (single billing,
// docs/credits-billing.md): never SandHold's prices, card check or billing
// page (sandhold/offer.go).

// The bounds of a set of answers the daemon forwards.
const (
	sandholdAnswerMax   = 64
	sandholdReachMax    = 32
	sandholdHostNameMax = 253
)

// sandholdPlanView is where the connected account stands, as the node last
// said (at connect, or the tab's refresh), in credits words. Nil for an
// account without one.
type sandholdPlanView struct {
	// Grant is the grant the account is on: "starter", "verified" or ""
	// (none, or a node older than the Starter offer).
	Grant string `json:"grant,omitempty"`
	// Credits is the usage-credits terms, or what a node that does not
	// bill says instead.
	Credits string `json:"credits"`
	// GrantLine names the grant in credits words ("" when none).
	GrantLine string `json:"grant_line,omitempty"`
	// Limits names what the grant limits a sandbox to ("" when the node
	// sent none). No money in it.
	Limits string `json:"limits,omitempty"`
	// CardLine is what the person may do about a card, on the Billing
	// page ("" when nothing).
	CardLine    string `json:"card_line,omitempty"`
	CardNeeded  bool   `json:"card_needed,omitempty"`
	BillingOff  bool   `json:"billing_off,omitempty"`
	BillingPage string `json:"billing_page"`
	CheckedAt   string `json:"checked_at,omitempty"`
	// Org: an org connection's plan (sandholdPlanFor): the organization's
	// billing line (Credits), what the node says about its charges
	// (Charges) and the limits only.
	Org bool `json:"org,omitempty"`
	// Charges is, for an org connection only, what the node says about
	// its charges when that is not the organization's line: it does not
	// bill, or it only simulates charges ("" otherwise).
	Charges string `json:"charges,omitempty"`
}

// sandholdPlanFor is p (nil for nil) in the words of the connection it came over: a key
// connection's usage credits (the grant, the card on the Billing page), or
// for an org connection the organization's billing line and the limits
// only. An org connection's SandHold use is the organization's (release
// lead ruling, v1.49.1 round 2), so it never shows a personal card, grant,
// Billing page or the usage-credits terms.
func sandholdPlanFor(p *sandhold.Plan, viaOrg bool) *sandholdPlanView {
	if p == nil {
		return nil
	}
	v := &sandholdPlanView{Limits: sandhold.PlainLine(p.LimitsLine()), BillingOff: p.BillingOff}
	if viaOrg {
		v.Credits, v.Org = sandhold.OrgBillingLine, true
		if c := p.OrgChargesLine(); c != sandhold.OrgBillingLine {
			v.Charges = c
		}
	} else {
		v.Grant, v.Credits, v.GrantLine = sandhold.PlainLine(p.Grant), p.ChargesLine(), p.GrantLine()
		v.CardLine, v.CardNeeded, v.BillingPage = p.CardLine(), p.CardNeeded, sandhold.CreditsBillingPage
	}
	if !p.CheckedAt.IsZero() {
		v.CheckedAt = p.CheckedAt.UTC().Format(time.RFC3339)
	}
	return v
}

// sandholdAdviseRoutes are the advisor's and the plan's routes. Only the
// Sandboxes tab reads them, so they go with it when the organization hides
// that tab.
func sandholdAdviseRoutes(configPath string) []dashapi.ExtraRoute {
	sec := dashapi.Section("terminals").WithTab("sandboxes")
	return []dashapi.ExtraRoute{
		{Pattern: "GET /api/terminal/sandbox/sandhold/advise", Capability: dashapi.CapabilityLocal, Section: sec, Handler: func(w http.ResponseWriter, r *http.Request) {
			sandholdAdviseQuestionsHandler(w, r, configPath)
		}},
		{Pattern: "POST /api/terminal/sandbox/sandhold/advise", Capability: dashapi.CapabilityLocal, Section: sec, Handler: func(w http.ResponseWriter, r *http.Request) {
			sandholdAdviseHandler(w, r, configPath)
		}},
		{Pattern: "GET /api/terminal/sandbox/sandhold/plan", Capability: dashapi.CapabilityLocal, Section: sec, Handler: func(w http.ResponseWriter, r *http.Request) {
			sandholdPlanHandler(w, r, configPath)
		}},
	}
}

// sandholdNodeCall is one call to the connected node: its client, the
// credential, the tokens an org connection's calls were signed with (nil
// for a key), whether it is an org connection and the observer dir.
type sandholdNodeCall struct {
	api    *sandhold.Client
	cred   sandboxremote.Credential
	used   *sandholdUsedTokens
	viaOrg bool
	obs    string
}

// Format prints the call without its credential or tokens, for any verb:
// fmt reaches unexported fields by reflection, past their own Format, so
// the call holding a key (cred.Fields) or the tokens must print itself
// (round 4, item 3).
func (c sandholdNodeCall) Format(f fmt.State, _ rune) {
	node := ""
	if c.api != nil {
		node = c.api.URL
	}
	_, _ = fmt.Fprintf(f, "sandhold node call to %s (org connection: %t, secrets not shown)", node, c.viaOrg)
}

// sandholdOrgSource is an org connection's credential source as the box
// signs with it: each call's token and proof, the guarded client, and the
// token itself (sandboxremote.CredentialSource).
type sandholdOrgSource interface {
	sandholdMintedSigner
	sandboxremote.CredentialSource
}

// sandholdUsedTokens wraps an org connection's source and keeps each token a
// call was signed with. The scrub set takes the very token the call carried
// from here, with no read of its own, so a refused token exchange costs
// one exchange, the call's (round 3, N-b).
type sandholdUsedTokens struct {
	sandholdOrgSource
	mu sync.Mutex
	// held is behind a pointer: fmt, when it expands the wrapper by
	// reflection (a wrong verb, %!s(...)), prints a nested pointer as an
	// address, never the tokens.
	held *sandholdTokenList
}

// sandholdTokenList holds the tokens a sandholdUsedTokens kept.
type sandholdTokenList struct{ tokens []string }

// SignCall signs through the wrapped source and keeps the token it used.
func (u *sandholdUsedTokens) SignCall(ctx context.Context, htm, htu string) (string, string, error) {
	tok, proof, err := u.sandholdOrgSource.SignCall(ctx, htm, htu)
	if err == nil && tok != "" {
		u.mu.Lock()
		if u.held == nil {
			u.held = &sandholdTokenList{}
		}
		if !slices.Contains(u.held.tokens, tok) {
			u.held.tokens = append(u.held.tokens, tok)
		}
		u.mu.Unlock()
	}
	return tok, proof, err
}

// sandholdUsedTokensText is how a sandholdUsedTokens prints: how many
// tokens it holds, never one of them.
func (u *sandholdUsedTokens) sandholdUsedTokensText() string {
	return fmt.Sprintf("sandhold org token source (%d tokens used, not shown)", len(u.used()))
}

// String prints no token (round 4, item 3).
func (u *sandholdUsedTokens) String() string { return u.sandholdUsedTokensText() }

// GoString prints no token for %#v.
func (u *sandholdUsedTokens) GoString() string { return u.sandholdUsedTokensText() }

// Format prints no token for any verb (%v, %+v, %#v, %s, %q, %x, ...).
func (u *sandholdUsedTokens) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, u.sandholdUsedTokensText())
}

// used is a copy of the tokens the calls were signed with.
func (u *sandholdUsedTokens) used() []string {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.held == nil {
		return nil
	}
	return slices.Clone(u.held.tokens)
}

// sandholdCallSecrets is what every answer of a node call is scrubbed of:
// the credential's fields (a key) and, for an org connection, each token
// its calls were signed with.
func sandholdCallSecrets(cred sandboxremote.Credential, used *sandholdUsedTokens) []string {
	var out []string
	for _, s := range append(cred.Secrets(), used.used()...) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// scrubSet is the call's secrets, read after the call.
func (c sandholdNodeCall) scrubSet() []string { return sandholdCallSecrets(c.cred, c.used) }

// sandholdWrapMinted wraps an org connection's source in a
// sandholdUsedTokens, so the tokens its calls carry can be scrubbed; a key
// credential comes back as it is, with nil.
func sandholdWrapMinted(cred sandboxremote.Credential) (sandboxremote.Credential, *sandholdUsedTokens) {
	if cred.Source != sandboxremote.SourceMinted {
		return cred, nil
	}
	s, ok := cred.Minted.(sandholdOrgSource)
	if !ok {
		return cred, nil
	}
	used := &sandholdUsedTokens{sandholdOrgSource: s}
	cred.Minted = used
	return cred, used
}

// sandholdNodeClient is a client of the connected node with this machine's
// credential (sandholdHostedCredentialAs: a key, or an org connection's
// token), or the refusal written when there is none. An org connection's
// source is wrapped so the scrub set knows the tokens the calls carried.
// An automatic call (the tab's own plan read) on an org connection is
// refused inside the credential build (errSandholdOrgAutomatic), so it
// builds nothing and calls nothing.
func sandholdNodeClient(w http.ResponseWriter, configPath string, automatic bool) (sandholdNodeCall, bool) {
	deps, err := sandholdDashDeps(configPath)
	if err != nil {
		sandholdNodeJSON(w, http.StatusInternalServerError, map[string]string{"error": sandhold.PlainLine(err.Error())}, nil)
		return sandholdNodeCall{}, false
	}
	cred, err := sandholdHostedCredentialAs(deps.observerDir, automatic)
	if errors.Is(err, errSandholdOrgAutomatic) {
		sandholdRefuseAutoPlan(w)
		return sandholdNodeCall{}, false
	}
	var used *sandholdUsedTokens
	if err == nil {
		cred, used = sandholdWrapMinted(cred)
	}
	var b *sandhold.Box
	if err == nil {
		b, err = sandholdNewBox(cred, cred.Endpoint)
	}
	if err != nil {
		sandholdNodeJSON(w, http.StatusConflict, map[string]string{
			"error": sandhold.PlainLine(sandboxremote.Redact(err.Error(), cred.Secrets())),
			"fix":   "press Connect on Terminals > Sandboxes, or run " + sandholdConnectCommand,
		}, cred.Secrets())
		return sandholdNodeCall{}, false
	}
	return sandholdNodeCall{
		api: b.API(), cred: cred, used: used,
		viaOrg: cred.Source == sandboxremote.SourceMinted, obs: deps.observerDir,
	}, true
}

// sandholdPlanAutoParam marks a plan read the tab makes on its own (on show,
// on focus, every 5 minutes, after a refused launch): `?auto=1`. A button
// press sends none.
const sandholdPlanAutoParam = "auto"

// sandholdPlanAutoOff is the refusal code of an automatic plan read for an
// org connection: its SandHold use is the organization's, so nothing reads
// its plan on a timer (round 3, S-1).
const sandholdPlanAutoOff = "plan_auto_off"

// sandholdRefuseAutoPlan writes the refusal of an automatic plan read for an
// org connection.
func sandholdRefuseAutoPlan(w http.ResponseWriter) {
	sandholdNodeJSON(w, http.StatusConflict, map[string]any{
		"error": "an org connection's plan is read only when you ask; its SandHold use is billed to your organization",
		"code":  sandholdPlanAutoOff, "org": true,
	}, nil)
}

// sandholdPlanHandler serves GET /api/terminal/sandbox/sandhold/plan: the
// account's plan, read from the node now and kept in the connection record.
// An automatic read (sandholdPlanAutoParam) of an org connection is refused
// inside the credential build, from the record the build reads, so it
// makes no key registration, no token exchange and no node call.
func sandholdPlanHandler(w http.ResponseWriter, r *http.Request, configPath string) {
	if !sandholdGetConfirmed(w, r) {
		return
	}
	auto := r.URL.Query().Get(sandholdPlanAutoParam) == "1"
	ctx, cancel := context.WithTimeout(r.Context(), sandholdNodeTimeout)
	defer cancel()
	c, ok := sandholdNodeClient(w, configPath, auto)
	if !ok {
		return
	}
	p, err := c.api.Offer(ctx)
	secrets := c.scrubSet()
	if err != nil {
		sandholdWriteNodeError(w, err, secrets, c.viaOrg)
		return
	}
	// Scrubbed before it is kept: the place route serves the kept plan
	// again and scrubs only the SANDHOLD_API_KEY value in hand (it reads
	// no keychain).
	p = sandholdScrubPlan(p, secrets)
	if p != nil {
		p.CheckedAt = time.Now().UTC()
	}
	sandholdKeepPlan(c.obs, c.api.URL, p)
	sandholdNodeJSON(w, http.StatusOK, map[string]any{"node": c.api.URL, "plan": sandholdPlanFor(p, c.viaOrg)}, secrets)
}

// sandholdKeepPlan keeps p in the connection record for the tab, only for
// the node the record names (sandholdUpdateConnection).
func sandholdKeepPlan(observerDir, node string, p *sandhold.Plan) {
	sandholdUpdateConnection(observerDir, node, func(conn *sandhold.Connection) { conn.Plan = p })
}

// sandholdScrubPlan is p with every secret replaced in each of its
// strings (nil for nil). It fails closed: a plan that does not survive the
// scrub's round trip is dropped (nil), never kept or shown as it came.
func sandholdScrubPlan(p *sandhold.Plan, secrets []string) *sandhold.Plan {
	return sandholdScrubValue(p, secrets)
}

// sandholdScrubValue is v with every secret replaced in each of its strings,
// through one encode, scrub and decode. It fails closed: a value that does
// not survive the round trip comes back as the zero value (nil for a
// pointer or a slice), never as it came.
func sandholdScrubValue[T any](v T, secrets []string) T {
	var zero T
	if len(secrets) == 0 {
		return v
	}
	b, err := sandholdEncode(v)
	if err != nil {
		return zero
	}
	var out T
	if json.Unmarshal(sandholdScrub(b, secrets), &out) != nil {
		return zero
	}
	return out
}

// sandholdScrubRecord scrubs, in place, every word of conn the node sent
// (who you are, the offers, the limits, the targets error and the plan) of
// secrets, before the record is written. The place route serves the record
// scrubbed of the SANDHOLD_API_KEY value only and reads no keychain (round
// 4, item 2), so each write scrubs it of the secret in hand there: the new
// key at connect, the org tokens at connect --org, the call's secrets at
// targets and at each plan read. A part that does not survive the scrub is
// dropped (sandholdScrubValue).
func sandholdScrubRecord(conn *sandhold.Connection, secrets []string) {
	if conn == nil || len(secrets) == 0 {
		return
	}
	red := func(s string) string { return sandboxremote.Redact(s, secrets) }
	conn.Org, conn.User, conn.Account = red(conn.Org), red(conn.User), red(conn.Account)
	conn.Name, conn.Email, conn.OrgName = red(conn.Name), red(conn.Email), red(conn.OrgName)
	conn.TargetsError = red(conn.TargetsError)
	conn.Offers = sandholdScrubValue(conn.Offers, secrets)
	conn.Starter = sandholdScrubValue(conn.Starter, secrets)
	conn.Plan = sandholdScrubPlan(conn.Plan, secrets)
}

// sandholdAdviseQuestionsHandler serves GET /api/terminal/sandbox/sandhold/advise.
func sandholdAdviseQuestionsHandler(w http.ResponseWriter, r *http.Request, configPath string) {
	if !sandholdGetConfirmed(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sandholdNodeTimeout)
	defer cancel()
	c, ok := sandholdNodeClient(w, configPath, false)
	if !ok {
		return
	}
	qs, err := c.api.AdviseQuestions(ctx)
	secrets := c.scrubSet()
	if err != nil {
		sandholdWriteNodeError(w, err, secrets, c.viaOrg)
		return
	}
	if qs == nil {
		qs = []sandhold.AdviseQuestion{}
	}
	sandholdNodeJSON(w, http.StatusOK, map[string]any{"node": c.api.URL, "questions": qs}, secrets)
}

// sandholdAdviseHandler serves POST /api/terminal/sandbox/sandhold/advise:
// {"runs", "trust", "reach": {"packages", "hosts"}}.
func sandholdAdviseHandler(w http.ResponseWriter, r *http.Request, configPath string) {
	if !hostedConfirmed(w, r) {
		return
	}
	var in sandhold.AdviseRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		sandholdNodeJSON(w, http.StatusBadRequest, map[string]string{"error": "the answers are not the JSON expected"}, nil)
		return
	}
	if msg := sandholdAnswersProblem(in); msg != "" {
		sandholdNodeJSON(w, http.StatusBadRequest, map[string]string{"error": msg}, nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sandholdNodeTimeout)
	defer cancel()
	c, ok := sandholdNodeClient(w, configPath, false)
	if !ok {
		return
	}
	a, err := c.api.Advise(ctx, in)
	secrets := c.scrubSet()
	if err != nil {
		sandholdWriteNodeError(w, err, secrets, c.viaOrg)
		return
	}
	sandholdNodeJSON(w, http.StatusOK, map[string]any{"node": c.api.URL, "advice": a}, secrets)
}

// sandholdAnswersProblem checks a set of answers before it goes to the
// node: short, plain words, a bounded reach. The node judges what they
// mean.
func sandholdAnswersProblem(in sandhold.AdviseRequest) string {
	bad := func(s string, limit int) bool {
		return len(s) > limit || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
	}
	switch {
	case bad(in.Runs, sandholdAnswerMax) || bad(in.Trust, sandholdAnswerMax):
		return "an answer is too long or holds a control character"
	case len(in.Reach.Packages) > sandholdReachMax || len(in.Reach.Hosts) > sandholdReachMax:
		return "too many places to reach"
	}
	for _, p := range in.Reach.Packages {
		if p == "" || bad(p, sandholdAnswerMax) {
			return "a package source is empty, too long or holds a control character"
		}
	}
	for _, h := range in.Reach.Hosts {
		if h == "" || bad(h, sandholdHostNameMax) || strings.ContainsAny(h, " /") {
			return "a host name is empty, too long or not a host name"
		}
	}
	return ""
}

// sandholdWriteNodeError writes a failed call: the node's refusal in its
// own words (why and the fix) as 422, a plan refusal in credits words (for
// an org connection, the organization's words, never a personal card), and
// anything else as 502.
func sandholdWriteNodeError(w http.ResponseWriter, err error, secrets []string, viaOrg bool) {
	if ae, ok := sandhold.PlanRefusal(err); ok {
		line := sandhold.CreditsRefusalLine(ae.Code)
		if viaOrg {
			line = sandhold.OrgRefusalLine(ae.Code)
		}
		sandholdNodeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": line, "node_status": ae.Status, "code": ae.Code}, secrets)
		return
	}
	var ae *sandhold.APIError
	if errors.As(err, &ae) {
		sandholdNodeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": sandhold.PlainLine(ae.Msg), "fix": sandhold.PlainLine(ae.Fix), "node_status": ae.Status, "code": ae.Code}, secrets)
		return
	}
	sandholdNodeJSON(w, http.StatusBadGateway, map[string]string{"error": sandhold.PlainLine(sandboxremote.Redact(err.Error(), secrets))}, secrets)
}

// sandholdNodeJSON is sandholdDashJSON for an answer built from a node
// call: every occurrence of a secret is replaced, so a node that echoes the
// key back (or an error that carries it) never puts it in the browser.
func sandholdNodeJSON(w http.ResponseWriter, status int, v any, secrets []string) {
	b, err := sandholdEncode(v)
	if err != nil {
		http.Error(w, "the answer could not be encoded", http.StatusInternalServerError)
		return
	}
	b = sandholdScrub(b, secrets)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	// nosniff: the encoding keeps node-sent `<` and `&` as written
	// (sandholdEncode), so a browser must never guess this is HTML.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(b) //nolint:gosec // G705: this route's own JSON encoding (the only request input reaching it is the ?auto=1 flag), served as application/json with nosniff and no-store to the owner-local dashboard; never HTML
}

// sandholdEncode is the one JSON encoding of a node answer (HTML not
// escaped), so a secret is searched for in the same encoding it is
// written in.
func sandholdEncode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// sandholdScrub replaces every secret in b: as it is, and as
// sandholdEncode writes it, should it hold a character JSON escapes. It
// follows Redact's rule (round 5, item 1): longest first, so a secret
// inside a longer one does not leave the longer one's rest behind, and a
// secret shorter than sandboxremote.RedactMinLen is left alone, since a
// short user-set SANDHOLD_API_KEY ("tier", "a") would otherwise replace
// JSON keys and ordinary words, emptying every offer's tier or breaking
// the plan so it is dropped.
func sandholdScrub(b []byte, secrets []string) []byte {
	sorted := slices.Clone(secrets)
	slices.SortStableFunc(sorted, func(x, y string) int { return len(y) - len(x) })
	for _, s := range sorted {
		if len(s) < sandboxremote.RedactMinLen {
			continue
		}
		b = bytes.ReplaceAll(b, []byte(s), []byte("[the key]"))
		if q, err := sandholdEncode(s); err == nil {
			b = bytes.ReplaceAll(b, bytes.Trim(bytes.TrimSpace(q), `"`), []byte("[the key]"))
		}
	}
	return b
}
