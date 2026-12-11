//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// sandbox_sandhold_connect.go is the one implementation of connecting this
// machine to a SandHold node by the node's browser sign-in (RFC 8628 device
// flow). Two callers share it: `observer sandbox connect`
// (runSandholdConnect, which prints) and the dashboard's Connect button
// (sandbox_sandhold_routes.go, which runs it in the daemon and shows the
// code on the SandHold card). Both pick the node the same way
// (sandholdConnectNode) and keep what an approval gives the same way
// (sandholdSignInKeep): the key in the keystore, the connection record
// beside it, the old key revoked. There is no default node: the person
// names theirs (or SANDHOLD_URL, or the saved connection's).

// sandholdKept is what one approved sign-in set up on this machine.
type sandholdKept struct {
	conn    sandhold.Connection
	where   string
	expires time.Time
	// whoErr is the node's refusal to say who the key belongs to.
	whoErr error
	// targetsFailed: the isolation the node offers could not be read.
	targetsFailed bool
}

// errSandholdNoNode is a connect with no node named anywhere.
var errSandholdNoNode = errors.New("no SandHold node named: give your node's address (observer sandbox connect <node-url>), or set " + sandhold.EnvURL)

// sandholdConnectNode picks the node a sign-in goes to (sandholdConnectTarget)
// and checks its address.
func sandholdConnectNode(deps sandholdDeps, raw string) (string, error) {
	saved, _ := sandholdLoadCredential(deps.observerDir)
	raw = sandholdConnectTarget(deps, raw, saved)
	if raw == "" {
		return "", errSandholdNoNode
	}
	return sandhold.NodeURL(raw)
}

// sandholdSignInKeep runs the node's browser sign-in for node: shown gets the
// page and the code once the node gave them, and note gets each sentence
// worth telling the person on the way (an old key that could not be revoked).
// An approval's key is kept in the keystore and only then is the connection
// record written; a key this machine cannot keep is revoked at once.
func sandholdSignInKeep(ctx context.Context, deps sandholdDeps, node string, shown func(s sandhold.Start, sameNode bool), note func(string)) (sandholdKept, error) {
	if deps.now == nil {
		deps.now = time.Now
	}
	if note == nil {
		note = func(string) {}
	}
	saved, savedErr := sandholdLoadCredential(deps.observerDir)
	si := &sandhold.SignIn{
		Client:   sandhold.NewClient(node, ""),
		ClientID: sandholdClientID(deps.hostname),
		Sleep:    deps.sleep, Now: deps.now,
		Shown: shown,
	}
	g, err := si.Run(ctx)
	if err != nil {
		return sandholdKept{}, err
	}

	c := sandhold.NewClient(node, g.Key)
	conn := sandhold.Connection{URL: node, KeyID: g.KeyID, Org: g.Org, User: g.User, ExpiresAt: g.ExpiresAt, ConnectedAt: deps.now().UTC()}
	where, err := sandholdSaveCredential(deps.observerDir, sandhold.Credential{URL: node, Key: g.Key, KeyID: g.KeyID})
	if err != nil {
		// Never leave a key working that this machine cannot keep.
		if rerr := c.RevokeKey(ctx, g.KeyID); rerr != nil {
			return sandholdKept{}, fmt.Errorf("%w; the new key could not be revoked either (%w): revoke it in the node's portal, %s/app (API access)", err, rerr, node)
		}
		return sandholdKept{}, fmt.Errorf("%w (the new key was revoked at the node)", err)
	}
	conn.KeyStore = where
	k := sandholdKept{where: where, expires: g.ExpiresAt}
	if who, err := c.Whoami(ctx); err == nil {
		conn.Org, conn.User = firstNonEmpty(who.Org, conn.Org), firstNonEmpty(who.User, conn.User)
		conn.KeyID = firstNonEmpty(conn.KeyID, who.KeyID)
		conn.Account, conn.Name, conn.Email, conn.OrgName = who.Account, who.Name, who.Email, who.OrgName
	} else {
		k.whoErr = err
	}
	targets, limits, terr := c.TargetsAndLimits(ctx)
	if terr == nil {
		// Only what the account may use: a starter account is not offered
		// the host-kernel tiers or an open network.
		conn.Offers, conn.Starter = sandhold.OffersWithin(targets, limits), limits
	} else {
		conn.TargetsError = sandhold.PlainLine(sandboxremote.Redact(terr.Error(), []string{g.Key}))
		k.targetsFailed = true
	}
	// Where the account stands (GET /v1/offer), shown in usage-credits
	// words; a node without it, or a failed read, leaves no plan. Scrubbed
	// of the key before it is kept: the connection record never holds the
	// key, and a node that echoes it is dropped rather than kept (round 3,
	// S-2).
	if p, err := c.Offer(ctx); err == nil && p != nil {
		if p = sandholdScrubPlan(p, []string{g.Key}); p != nil {
			p.CheckedAt = deps.now().UTC()
			conn.Plan = p
		}
	}
	// Every node-sent word is scrubbed of the new key before the record is
	// written: the place route reads no keychain to scrub it later (round
	// 4, item 2).
	sandholdScrubRecord(&conn, []string{g.Key})
	if err := sandholdSaveConnection(deps.observerDir, conn); err != nil {
		return sandholdKept{}, fmt.Errorf("the key is kept, but the connection record could not be written: %w", err)
	}
	// A new sign-in revokes the key it replaces, sent only to the node that
	// issued it. Best effort: the old node may be gone.
	if savedErr == nil && saved != nil && saved.Key != g.Key && saved.KeyID != "" {
		old := sandhold.NewClient(saved.URL, saved.Key)
		if err := old.RevokeKey(ctx, saved.KeyID); err != nil {
			note(fmt.Sprintf("Note: the key this machine held for %s could not be revoked (%s); revoke it in that node's portal under API access.", saved.URL, sandhold.PlainLine(err.Error())))
		}
	}
	k.conn = conn
	return k, nil
}

// runSandholdConnect is `observer sandbox connect`.
func runSandholdConnect(ctx context.Context, w io.Writer, deps sandholdDeps, raw string, noBrowser bool) error {
	out := sandhold.PlainWriter(w)
	node, err := sandholdConnectNode(deps, raw)
	if err != nil {
		return fmt.Errorf("sandbox connect: %w", err)
	}
	shown := func(s sandhold.Start, sameNode bool) {
		fmt.Fprintf(out, "To connect, approve this machine in your browser:\n\n  %s\n\nCode: %s   (the page must show this same code)\n\n", s.Page(), sandhold.PlainLine(s.UserCode))
		switch {
		case !sameNode:
			fmt.Fprintf(out, "Note: that page is not under %s, the address you gave. Open it only if it is your node.\n", node)
		case !noBrowser && deps.openBrowser != nil && sandholdBrowserSafe.MatchString(s.Page()):
			deps.openBrowser(s.Page())
			fmt.Fprintln(out, "Your browser should open that page; if it does not, open it yourself.")
		}
		fmt.Fprintf(out, "Waiting for your approval (the code works for %d minutes; Ctrl-C to stop)...\n", sandholdCodeMinutes(s))
	}
	k, err := sandholdSignInKeep(ctx, deps, node, shown, func(n string) { fmt.Fprintln(out, n) })
	switch {
	case errors.Is(err, sandhold.ErrNoBrowserSignIn):
		return fmt.Errorf("sandbox connect: %s has no browser sign-in (it is switched off there, or the node is older); to fix: ask the node's operator, or use the node's own `sandhold login --key-stdin`", node)
	case errors.Is(err, sandhold.ErrDenied):
		return fmt.Errorf("sandbox connect: not connected: %w", err)
	case errors.Is(err, sandhold.ErrExpired):
		// The node's own words for this repeat ours ("not approved in
		// time; start again"), so they are not printed: one sentence and
		// the fix.
		return fmt.Errorf("sandbox connect: not connected: %w; to fix: run observer sandbox connect %s again", sandhold.ErrExpired, node)
	case err != nil:
		return fmt.Errorf("sandbox connect: %w", err)
	}
	sandholdPrintConnected(out, node, k.where, k.conn, k.expires, k.whoErr, k.targetsFailed)
	return nil
}

// sandholdCodeMinutes is how long the sign-in code works, in whole minutes
// (ten when the node named no expiry).
func sandholdCodeMinutes(s sandhold.Start) int {
	if mins := s.ExpiresIn / 60; mins > 0 {
		return mins
	}
	return 10
}

// sandholdConnectTarget picks the node `observer sandbox connect` signs in
// to: the one named, else SANDHOLD_URL, else the saved connection's node;
// "" when none (there is no default node).
func sandholdConnectTarget(deps sandholdDeps, raw string, saved *sandhold.Credential) string {
	if strings.TrimSpace(raw) == "" && deps.lookupEnv != nil {
		raw, _ = deps.lookupEnv(sandhold.EnvURL)
	}
	if strings.TrimSpace(raw) == "" && saved != nil {
		raw = saved.URL
	}
	return strings.TrimSpace(raw)
}

// sandholdPrintConnected prints what `observer sandbox connect` set up:
// who the key belongs to, where it is kept and the isolation the node
// offers.
func sandholdPrintConnected(out io.Writer, node, where string, conn sandhold.Connection, expires time.Time, whoErr error, targetsFailed bool) {
	fmt.Fprintf(out, "\nConnected to %s", node)
	if who, in := conn.Who(); who != "" {
		fmt.Fprintf(out, " as %s", who)
		if in != "" {
			fmt.Fprintf(out, " in %s", in)
		}
	}
	fmt.Fprintln(out, ".")
	fmt.Fprintf(out, "  The key is kept in %s and sent only to %s", where, node)
	if !expires.IsZero() {
		fmt.Fprintf(out, "; it works until %s", expires.UTC().Format("2 Jan 2006"))
	}
	fmt.Fprintln(out, ".")
	fmt.Fprintln(out, "  Disconnect any time with: observer sandbox disconnect (it revokes the key at the node).")
	if whoErr != nil {
		fmt.Fprintf(out, "  Note: the node did not say who the key belongs to (%s).\n", sandhold.PlainLine(whoErr.Error()))
	}
	fmt.Fprintln(out)
	switch {
	case targetsFailed:
		fmt.Fprintf(out, "The isolation this node offers could not be read: %s\n", conn.TargetsError)
	case len(conn.Offers) == 0:
		fmt.Fprintln(out, "This node offers you no isolation right now (no target is active for you); ask its operator.")
	default:
		fmt.Fprintln(out, "Isolation this node offers you:")
		for _, o := range conn.Offers {
			fmt.Fprintf(out, "  %s\n", o.Line())
		}
		if conn.Starter != nil && !conn.Starter.OpenNetwork {
			fmt.Fprintf(out, "  (Your account's Starter limits: %s or stronger, and an allow list of package sources and model APIs, never the whole internet.)\n", sandhold.TierTitle(conn.Starter.Isolation))
		}
	}
	sandholdPrintPlan(out, conn.Plan)
	fmt.Fprintln(out, "\nThe node appears in Observer's sandbox backends as \"sandhold\" (observer sandbox status --backend sandhold).")
	fmt.Fprintln(out, "Next: list \"sandhold\" in [terminal.sandbox].backends and choose SandHold in New Terminal. Before its first run, agree to what is sent to the node: `observer sandbox hosted consent sandhold --workspace <project folder>`.")
}

// sandholdPrintPlan prints where the account stands in usage-credits words
// (single billing: never SandHold's prices, card check or billing page);
// nothing for an account without a plan.
func sandholdPrintPlan(out io.Writer, p *sandhold.Plan) {
	if p == nil {
		return
	}
	fmt.Fprintf(out, "\nCredits: %s\n", p.ChargesLine())
	for _, l := range []string{p.GrantLine(), p.LimitsLine(), p.CardLine()} {
		if l = sandhold.PlainLine(l); l != "" {
			fmt.Fprintf(out, "  %s\n", l)
		}
	}
}
