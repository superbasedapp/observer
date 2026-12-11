//go:build !sbo_omit_agentaccess_relay && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dpop"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/mcpegress"
	"github.com/marmutapp/superbased-observer/internal/mcprelay"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// sandbox_sandhold_org.go is the SandHold row's org connection (SandHold
// phase 3, ported from the fork's sandbox_sandhold_org.go): an enrolled
// member of an Observer org reaches the org's SandHold node with no
// SandHold credential of its own. The node exchanges its enrolment bearer
// at the org's Agent Access STS (RFC 8693, the exact node URL as the
// resource, an actor assertion, DPoP-bound to this machine's agent-access
// key, which lives in the keychain) for a short-lived token, and every call
// to the node carries that token with a fresh DPoP proof. The token client
// is the MCP relay's (internal/mcprelay): cached per resource, refreshed
// before expiry, a refusal (such as use:sandbox revoked) evicts it, so a
// revocation takes effect at the next token. Tokens live in memory only.
//
// Where the enrolment bearer may go (the issuer rule): only to the issuer
// the organization's signed managed body names (hosted_sandhold.issuer,
// filled by the org server) or to the enrolled org server's own origin;
// never to an address the person typed. The token goes only to the node it
// was issued for (its audience), in a header, never in an address, and no
// redirect is followed on either hop.

// sandholdTokens is the narrow token source the org credential signs calls
// with; production is *mcprelay.TokenClient.
type sandholdTokens interface {
	Token(ctx context.Context, resource, attestation string) (mcprelay.AccessToken, error)
	Proof(tok mcprelay.AccessToken, htm, htu string, corr *dpop.Correlation) (string, error)
}

func init() {
	sandholdOrgCredential = sandholdOrgCredentialFor
	sandholdOrgConnect = runSandholdConnectOrg
}

// orgSigner is the org credential: tokens for the node (the audience) and
// the guarded client the calls go over.
type orgSigner struct {
	audience string
	tokens   sandholdTokens
	httpc    *http.Client
}

// SignCall returns a token for the node and a DPoP proof bound to htm and
// htu (sandhold.DPoPSigner).
func (s *orgSigner) SignCall(ctx context.Context, htm, htu string) (string, string, error) {
	tok, err := s.tokens.Token(ctx, s.audience, "")
	if err != nil {
		return "", "", sandholdOrgTokenErr(err)
	}
	proof, err := s.tokens.Proof(tok, htm, htu, nil)
	if err != nil {
		return "", "", fmt.Errorf("the DPoP proof could not be made: %w", err)
	}
	return tok.Value, proof, nil
}

// Token is sandboxremote.CredentialSource (a minted credential's source).
func (s *orgSigner) Token(ctx context.Context) (string, error) {
	tok, err := s.tokens.Token(ctx, s.audience, "")
	if err != nil {
		return "", sandholdOrgTokenErr(err)
	}
	return tok.Value, nil
}

// HTTPClient is the guarded client the calls go over.
func (s *orgSigner) HTTPClient() *http.Client { return s.httpc }

// String names the credential without a token.
func (s *orgSigner) String() string { return "sandhold org token source for " + s.audience }

// sandholdOrgTokenErr says an STS refusal in plain words: a refused
// exchange is the member's permission (or the node's registration), an
// unavailable STS is Agent Access or the org server.
func sandholdOrgTokenErr(err error) error {
	var ee *mcprelay.ExchangeError
	switch {
	case errors.As(err, &ee) && ee.Code == "invalid_target":
		return fmt.Errorf("your organization's Agent Access does not issue tokens for this SandHold node (it is not joined, or your role lacks use:sandbox for it): %w", err)
	case errors.As(err, &ee):
		return fmt.Errorf("your organization's Agent Access refused a token for this SandHold node (%s; your role needs use:sandbox): %w", ee.Code, err)
	case errors.Is(err, mcprelay.ErrSTSUnavailable):
		return fmt.Errorf("your organization's Agent Access could not be reached (is it on?): %w", err)
	}
	return err
}

// sandholdOrgReasonOf classifies a failed org connect: an STS refusal is
// the member's permission, an unavailable STS is Agent Access, a node's
// 401 or 403 is the node not trusting the org, anything else the node not
// answering.
func sandholdOrgReasonOf(err error) string {
	var ee *mcprelay.ExchangeError
	var ae *sandhold.APIError
	var se *sandholdOrgSetupError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &se):
		return se.code
	case errors.As(err, &ee):
		return sandholdOrgNoUseSandbox
	case errors.Is(err, mcprelay.ErrSTSUnavailable):
		return sandholdOrgSTSUnreachable
	case errors.As(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden):
		return sandholdOrgNodeRefused
	}
	return sandholdOrgNodeUnreachable
}

// sandholdOrgTargetReason is the org check a refused target records: the
// organization's Agent Access off, or no node published and none named; a
// node address the person typed wrong is theirs to fix and records nothing.
func sandholdOrgTargetReason(pub config.TerminalSandboxSandHoldPublished, raw string) string {
	switch {
	case pub.Offered && pub.Issuer == "":
		return sandholdOrgAgentAccessOff
	case !pub.Offered && strings.TrimSpace(raw) == "":
		return sandholdOrgNoPublishedNode
	}
	return ""
}

// sandholdOrgWhoamiWords says what went wrong when the node was asked who
// this member is, by the closed reason: the token was not given, or the
// node did not answer, or it refused the token.
func sandholdOrgWhoamiWords(reason, node string) string {
	switch reason {
	case sandholdOrgNoUseSandbox:
		return "your organization's Agent Access gave no token for " + node + " (the use:sandbox permission is needed)"
	case sandholdOrgSTSUnreachable:
		return "your organization's Agent Access did not answer, so no token for " + node + " was given"
	case sandholdOrgNodeRefused:
		return node + " did not accept this member's token"
	}
	return node + " did not answer"
}

// sandholdOrgUseFacts are what an org connection's use is decided from:
// the connection record, and the signed body and the enrolment in force now.
type sandholdOrgUseFacts struct {
	conn *sandhold.Connection
	pub  config.TerminalSandboxSandHoldPublished
	enr  *store.Enrolment
}

// sandholdOrgPublished reports that the organization's signed body in
// force now publishes this connection's node with this connection's
// issuer.
func sandholdOrgPublished(f sandholdOrgUseFacts) bool {
	return f.pub.Offered && f.pub.Issuer != "" && f.pub.NodeURL == f.conn.URL && f.pub.Issuer == f.conn.OrgIssuer
}

// sandholdOrgUseRules decide, top-down, whether an org connection may ask
// for a token now (the issuer rule). The enrolment bearer goes only to the
// issuer the body in force publishes for this node, or to the enrolled org
// server's origin, and only for the organization the connection was made
// with; and while the body publishes a node, only for that node (the
// launch's "org node changed" rule, so a running terminal stops at its next
// exchange too, even when its issuer is the org server's own origin).
// Nothing saved at connect is trusted for this. A body withdrawn outright
// stops a run only when its issuer was not the org server's origin: with
// the default single-origin issuer, the org server rule still passes.
var sandholdOrgUseRules = []struct {
	name    string
	refuses func(f sandholdOrgUseFacts) bool
	words   func(f sandholdOrgUseFacts) string
}{
	{"not enrolled", func(f sandholdOrgUseFacts) bool { return f.enr == nil }, func(sandholdOrgUseFacts) string {
		return "this machine is no longer enrolled with an Observer org, so the org connection has ended; enroll, then connect again: observer sandbox connect --org"
	}},
	{"another organization", func(f sandholdOrgUseFacts) bool {
		return !sandholdSameOrg(f.conn, f.enr)
	}, func(sandholdOrgUseFacts) string {
		return "this org connection was made for another Observer organization than the one this machine is enrolled with now; connect again: observer sandbox connect --org"
	}},
	{"org node changed", func(f sandholdOrgUseFacts) bool {
		return f.pub.Offered && f.pub.NodeURL != f.conn.URL
	}, func(f sandholdOrgUseFacts) string {
		return "your organization's SandHold node is " + f.pub.NodeURL + ", and this machine's org connection is to " + f.conn.URL + "; connect again: observer sandbox connect --org"
	}},
	{"no issuer", func(f sandholdOrgUseFacts) bool { return f.conn.OrgIssuer == "" }, func(sandholdOrgUseFacts) string {
		return "no token issuer is known for your organization (Agent Access is off, or the org server serves no issuer)"
	}},
	{"issuer not published nor the org server", func(f sandholdOrgUseFacts) bool {
		return !sandholdOrgPublished(f) && !sameOrigin(f.conn.OrgIssuer, f.enr.OrgServerURL)
	}, func(f sandholdOrgUseFacts) string {
		return "the token issuer " + f.conn.OrgIssuer + " is neither the one your organization publishes now for " + f.conn.URL + " nor your org server; connect again: observer sandbox connect --org"
	}},
}

// sandholdOrgUse applies sandholdOrgUseRules; published says the node is
// the one the body in force publishes (it may then sit on a private
// address). Pure.
func sandholdOrgUse(f sandholdOrgUseFacts) (published bool, err error) {
	for _, r := range sandholdOrgUseRules {
		if r.refuses(f) {
			return false, errors.New(r.words(f))
		}
	}
	return sandholdOrgPublished(f), nil
}

// sameOrigin reports two URLs with the same scheme, host and port.
func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	return errA == nil && errB == nil && ua.Host != "" && strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

// sandholdOrgTokens builds the token source and the node's guarded client
// of an org connection. The issuer rule runs first, on the signed body and
// the enrolment in force now (sandholdOrgUse): nothing is registered and
// no bearer leaves this machine when it refuses.
var sandholdOrgTokens = func(ctx context.Context, conn *sandhold.Connection) (sandholdTokens, *http.Client, error) {
	pub, enr, err := sandholdOrgEnv(ctx, conn.OrgConfig)
	if err != nil {
		return nil, nil, err
	}
	published, err := sandholdOrgUse(sandholdOrgUseFacts{conn: conn, pub: pub, enr: enr})
	if err != nil {
		return nil, nil, err
	}
	tc, err := sandholdOrgTokenClient(ctx, conn, enr)
	if err != nil {
		return nil, nil, err
	}
	return tc, sandholdNodeEgress(conn.URL, published, enr), nil
}

// sandholdOrgTokenParts are what the token client is built from: the
// machine's agent-access registration and key, the enrolment bearer as it
// was when the client was built, and the issuer's guarded client.
type sandholdOrgTokenParts struct {
	reg    orgclient.AgentAccessRegistration
	keys   mcprelay.KeyStore
	bearer string
	httpc  *http.Client
}

// sandholdOrgTokenPartsFor registers this machine's agent-access key with
// the org (idempotent), loads the enrolment bearer once and builds the
// issuer's guarded client (a variable so tests use a fake STS, never an
// enrolment). A user action only.
var sandholdOrgTokenPartsFor = func(ctx context.Context, conn *sandhold.Connection, enr *store.Enrolment) (sandholdOrgTokenParts, error) {
	cfg, database, cleanup, err := loadConfigAndDB(ctx, conn.OrgConfig)
	if err != nil {
		return sandholdOrgTokenParts{}, fmt.Errorf("the Observer config and database: %w", err)
	}
	defer cleanup()
	st := store.New(database)
	logger := slog.New(slog.DiscardHandler)
	deps := defaultMCPRelayRemoteDeps(cfg, st, logger)
	keys, err := deps.keys()
	if err != nil {
		return sandholdOrgTokenParts{}, sandholdOrgSetupFailed(err)
	}
	reg, err := deps.register(ctx, keys)
	if err != nil {
		return sandholdOrgTokenParts{}, sandholdOrgSetupFailed(err)
	}
	bearer, err := deps.bearer()
	if err != nil || bearer == "" {
		return sandholdOrgTokenParts{}, &sandholdOrgSetupError{code: sandholdOrgKeyStore, reason: "the enrolment bearer could not be read from this machine's key store", err: err}
	}
	tokenURL := strings.TrimRight(conn.OrgIssuer, "/") + "/oauth2/token"
	return sandholdOrgTokenParts{reg: reg, keys: keys, bearer: bearer, httpc: deps.egress(tokenURL, enr)}, nil
}

// sandholdOrgSetupError is a failure before any token was asked for: the
// agent-access key store, the registration or the bearer, in plain words,
// with the closed reason the org check records.
type sandholdOrgSetupError struct {
	code   string
	reason string
	err    error
}

// sandholdOrgSetupRefusals map a key store or registration error to its
// closed reason, walked top-down; anything else is the org server not
// answering.
var sandholdOrgSetupRefusals = []struct {
	is   error
	code string
}{
	{orgclient.ErrAgentAccessKeychainUnavailable, sandholdOrgKeyStore},
	{orgclient.ErrNotEnrolled, sandholdOrgNotEnrolled},
	{orgclient.ErrAgentAccessUnsupported, sandholdOrgRegistration},
	{orgclient.ErrAgentAccessDeviceRevoked, sandholdOrgRegistration},
	{orgclient.ErrAgentAccessDeviceLimit, sandholdOrgRegistration},
	{orgclient.ErrAgentAccessRejected, sandholdOrgRegistration},
	{orgclient.ErrAuthFailed, sandholdOrgRegistration},
}

// sandholdOrgSetupFailed wraps a key store or registration error with its
// reason and the plain words classifyRemoteErr gives it.
func sandholdOrgSetupFailed(err error) error {
	code := sandholdOrgServerUnreach
	for _, r := range sandholdOrgSetupRefusals {
		if errors.Is(err, r.is) {
			code = r.code
			break
		}
	}
	return &sandholdOrgSetupError{code: code, reason: classifyRemoteErr(err), err: err}
}

func (e *sandholdOrgSetupError) Error() string { return e.reason }
func (e *sandholdOrgSetupError) Unwrap() error { return e.err }

// sandholdOrgTokenClient builds the token client for the connection's
// issuer. Its subject token is sandholdOrgGatedBearer: the bearer captured
// now, released for each exchange only while the org connection may still
// be used (sandholdOrgUse), so a run that outlives a switch, an unenrol, or a
// body that now names another node never sends a bearer to the former
// issuer. A body withdrawn outright stops it only when its issuer was not
// the org server's origin.
func sandholdOrgTokenClient(ctx context.Context, conn *sandhold.Connection, enr *store.Enrolment) (sandholdTokens, error) {
	p, err := sandholdOrgTokenPartsFor(ctx, conn, enr)
	if err != nil {
		return nil, err
	}
	tc, err := buildMCPRelayTokenClient(p.reg, enr.UserID, conn.OrgIssuer, p.keys, sandholdOrgGatedBearer(conn, enr, p.bearer), p.httpc, slog.New(slog.DiscardHandler))
	if err != nil {
		return nil, fmt.Errorf("token client: %w", err)
	}
	return tc, nil
}

// sandholdOrgGatedBearer is the subject token of one org connection's token
// client. Before each exchange it reads the signed body and the enrolment
// in force again and applies sandholdOrgUse, and it refuses when the
// machine is now enrolled as another member. It returns the bearer that
// was captured when the client was built, never the machine's current one:
// enrolment saves the new bearer before the new enrolment row, so reading
// it here could pair a new organization's bearer with the former one's
// still-valid row.
func sandholdOrgGatedBearer(conn *sandhold.Connection, built *store.Enrolment, bearer string) func() (string, error) {
	return func() (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		pub, enr, err := sandholdOrgEnv(ctx, conn.OrgConfig)
		if err != nil {
			return "", fmt.Errorf("the org connection to %s could not be checked: %w", conn.URL, err)
		}
		if _, err := sandholdOrgUse(sandholdOrgUseFacts{conn: conn, pub: pub, enr: enr}); err != nil {
			return "", err
		}
		if enr.UserID != built.UserID {
			return "", errors.New("this machine is now enrolled as another member; connect again: observer sandbox connect --org")
		}
		return bearer, nil
	}
}

// sandholdNodeEgress is the node's guarded client (a variable so tests
// reach a loopback fake).
var sandholdNodeEgress = sandholdNodeEgressClient

// sandholdNodeEgressClient is the guarded client for the org's node: public
// addresses, and a private one only when the node is the one the org's
// signed body named or sits on the enrolled org server's own host. No
// redirect is followed.
func sandholdNodeEgressClient(node string, published bool, enr *store.Enrolment) *http.Client {
	allowPrivate := published || (enr != nil && sameHost(node, enr.OrgServerURL))
	policy := mcpegress.DialPolicyFor(mcpegress.Options{Transport: mcpegress.TransportStreamableHTTP, AllowPrivateNetwork: allowPrivate})
	return mcpegress.NewClient(policy, mcpegress.ClientConfig{UserAgent: sandhold.UserAgent, Proxy: http.ProxyFromEnvironment})
}

// sandholdOrgCredentialFor is the minted credential of an org connection,
// bound to the connected node.
func sandholdOrgCredentialFor(_ string, conn *sandhold.Connection) (sandboxremote.Credential, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tokens, httpc, err := sandholdOrgTokens(ctx, conn)
	if err != nil {
		return sandboxremote.Credential{}, fmt.Errorf("%w: the org connection to %s: %w", sandboxremote.ErrCredentialMissing, conn.URL, err)
	}
	s := &orgSigner{audience: conn.URL, tokens: tokens, httpc: httpc}
	return sandboxremote.Credential{Provider: sandboxremote.VendorSandHold, Endpoint: conn.URL, Source: sandboxremote.SourceMinted, Minted: s}, nil
}

// sandholdOrgTargetFacts are what `connect --org` picks the node and the
// issuer from.
type sandholdOrgTargetFacts struct {
	raw       string
	pub       config.TerminalSandboxSandHoldPublished
	orgServer string
}

// sandholdOrgTarget picks the node and the issuer of an org connection:
// the organization's published node and issuer when its body is in force,
// else the node named and the enrolled org server as the issuer. Pure.
func sandholdOrgTarget(f sandholdOrgTargetFacts) (node, issuer string, published bool, err error) {
	raw := strings.TrimSpace(f.raw)
	if f.pub.Offered {
		if raw != "" {
			if u, nerr := sandhold.NodeURL(raw); nerr != nil || u != f.pub.NodeURL {
				return "", "", false, fmt.Errorf("your organization publishes the SandHold node %s; an org connection goes only there (leave the address out)", f.pub.NodeURL)
			}
		}
		if f.pub.Issuer == "" {
			return "", "", false, errors.New("your organization's Agent Access is off (its org server serves no token issuer for the SandHold node); ask your org admin to turn Agent Access on")
		}
		return f.pub.NodeURL, f.pub.Issuer, true, nil
	}
	if raw == "" {
		return "", "", false, errors.New("your organization publishes no SandHold node for this machine; name the node: observer sandbox connect --org <node-url>")
	}
	u, nerr := sandhold.NodeURL(raw)
	if nerr != nil {
		return "", "", false, nerr
	}
	o, perr := url.Parse(f.orgServer)
	if perr != nil || o.Host == "" {
		return "", "", false, errors.New("the enrolled org server's address does not parse; enroll again")
	}
	return u, o.Scheme + "://" + o.Host, false, nil
}

// runSandholdConnectOrg is `observer sandbox connect --org`: it picks the
// node and issuer, gets a token for the node, asks the node who it is
// (which proves the token is accepted) and what isolation it offers, and
// keeps the connection record (no key, no token). A key this machine kept
// for a node is revoked and removed: one connection at a time.
func runSandholdConnectOrg(ctx context.Context, w io.Writer, deps sandholdDeps, cfgPath, raw string) error {
	out := sandhold.PlainWriter(w)
	if deps.now == nil {
		deps.now = time.Now
	}
	// The record names the config file a run loads the enrolment from: a
	// relative --config would resolve against the daemon's directory.
	if cfgPath != "" {
		abs, aerr := filepath.Abs(cfgPath)
		if aerr != nil {
			return fmt.Errorf("sandbox connect --org: the config path %s: %w", cfgPath, aerr)
		}
		cfgPath = abs
	}
	// Every way this fails that the status can name is recorded as the
	// last org check, so `observer sandbox status` and the card say why.
	fail := func(reason string, err error) error {
		if reason != "" {
			sandholdRecordOrgCheck(deps.observerDir, reason, deps.now())
		}
		return err
	}
	pub, enr, err := sandholdOrgEnv(ctx, cfgPath)
	if err != nil {
		return fmt.Errorf("sandbox connect --org: %w", err)
	}
	if enr == nil {
		return fail(sandholdOrgNotEnrolled, errors.New("sandbox connect --org: this machine is not enrolled with an Observer org (run `observer org enroll <url> <token>` first)"))
	}
	// Whether the node is the published one is not kept: every use decides
	// it again from the body in force then (sandholdOrgUse).
	node, issuer, _, err := sandholdOrgTarget(sandholdOrgTargetFacts{raw: raw, pub: pub, orgServer: enr.OrgServerURL})
	if err != nil {
		return fail(sandholdOrgTargetReason(pub, raw), fmt.Errorf("sandbox connect --org: %w", err))
	}
	conn := sandhold.Connection{URL: node, OrgIssuer: issuer, ObserverOrgID: enr.OrgID, ObserverOrgServer: enr.OrgServerURL, OrgConfig: cfgPath}
	cred, err := sandholdOrgCredentialFor(deps.observerDir, &conn)
	if err != nil {
		return fail(sandholdOrgReasonOf(err), fmt.Errorf("sandbox connect --org: %w", err))
	}
	s := cred.Minted.(*orgSigner)
	// The calls sign through used, which keeps the tokens they carried, so
	// what the node sends back is scrubbed of them before it is kept
	// (round 4, item 5).
	used := &sandholdUsedTokens{sandholdOrgSource: s}
	c := sandhold.NewClientAuth(node, sandhold.DPoP(used), s.HTTPClient())
	who, err := c.Whoami(ctx)
	if err != nil {
		// The reason is read from the error itself; the line printed is
		// redacted of the token the call carried (round 5, item 2), so the
		// error is not wrapped: nothing above this reads its chain.
		reason := sandholdOrgReasonOf(err)
		return fail(reason, fmt.Errorf("sandbox connect --org: %s: %s", sandholdOrgWhoamiWords(reason, node), sandboxremote.Redact(err.Error(), used.used())))
	}
	conn.Org, conn.User, conn.Account, conn.Name, conn.Email, conn.OrgName = who.Org, who.User, who.Account, who.Name, who.Email, who.OrgName
	conn.ConnectedAt = deps.now().UTC()
	targets, terr := c.Targets(ctx)
	if terr == nil {
		conn.Offers = sandhold.Offers(targets)
	} else {
		conn.TargetsError = sandhold.PlainLine(sandboxremote.Redact(terr.Error(), used.used()))
	}
	sandholdScrubRecord(&conn, used.used())
	saved, _ := sandholdLoadCredential(deps.observerDir)
	if err := sandholdSaveConnection(deps.observerDir, conn); err != nil {
		return fmt.Errorf("sandbox connect --org: the connection record could not be written: %w", err)
	}
	sandholdRecordOrgCheck(deps.observerDir, "", deps.now())
	if saved != nil {
		if saved.KeyID != "" {
			if err := sandhold.NewClient(saved.URL, saved.Key).RevokeKey(ctx, saved.KeyID); err != nil {
				fmt.Fprintf(out, "Note: the key this machine held for %s could not be revoked (%s); revoke it in that node's portal under API access.\n", saved.URL, sandhold.PlainLine(err.Error()))
			}
		}
		if err := sandholdKeystoreOpen(deps.observerDir).Delete(sandhold.KeystoreRecord); err != nil && !errors.Is(err, keystore.ErrNotFound) {
			fmt.Fprintf(out, "Note: the earlier key could not be removed from this machine (%s).\n", sandhold.PlainLine(err.Error()))
		}
	}
	fmt.Fprintf(out, "Connected to %s", node)
	if who, in := conn.Who(); who != "" {
		fmt.Fprintf(out, " as %s", who)
		if in != "" {
			fmt.Fprintf(out, " in %s", in)
		}
	}
	fmt.Fprintf(out, ", through your Observer org.\n  No key is kept: each call carries a short-lived token from %s, bound to this machine's key.\n", issuer)
	fmt.Fprintln(out, "  Disconnect any time with: observer sandbox disconnect.")
	fmt.Fprintln(out)
	switch {
	case terr != nil:
		fmt.Fprintf(out, "The isolation this node offers could not be read: %s\n", conn.TargetsError)
	case len(conn.Offers) == 0:
		fmt.Fprintln(out, "This node offers you no isolation right now (no target is active for you); ask its operator.")
	default:
		fmt.Fprintln(out, "Isolation this node offers you:")
		for _, o := range conn.Offers {
			fmt.Fprintf(out, "  %s\n", o.Line())
		}
	}
	return nil
}
