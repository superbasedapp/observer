package store_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/cloudtestpg"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// telemetry_parity_test.go holds the cloud telemetry lane's ported reporter
// features (fork step F006) on PostgreSQL: linked machines, view tokens and
// their SQL scope, deletion and sweep of the new rows, and the staff
// console's read-only view as sbci_staff.

// newTelemetryPool is a migrated throwaway database.
func newTelemetryPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return cloudtestpg.NewDB(t)
}

// parityInstall exchanges a fresh device key and ingests one golden batch
// (five events on 2026-09-14) for it.
func parityInstall(t *testing.T, s *store.Store, n int, now time.Time) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(nil)
	x := telemetryExchange(t, s, pub, now)
	batch := fmt.Sprintf("0b5c3d1e-1111-4222-8333-4444555570%02d", n)
	if _, err := s.IngestTelemetry(context.Background(), x.InstallID, goldenEnvelope(t, x.InstallID, batch, 1), now); err != nil {
		t.Fatalf("ingest %d: %v", n, err)
	}
	return x.InstallID
}

// septemberFilter covers the golden batch's day.
func septemberFilter(t *testing.T, install string, now time.Time) store.OpsFilter {
	t.Helper()
	f, err := store.ParseOpsFilter("2026-09-01", "2026-09-30", install, now)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	return f
}

func TestTelemetryLinkGroupLifecycle(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	a, b := parityInstall(t, s, 1, now), parityInstall(t, s, 2, now)

	v, err := s.LinkViewForInstall(ctx, a, now)
	if err != nil || v.Linked || len(v.Machines) != 0 {
		t.Fatalf("unlinked view = %+v, %v", v, err)
	}
	code, err := s.IssueLinkCode(ctx, a, now)
	if err != nil || !strings.HasPrefix(code, store.LinkCodePrefix) {
		t.Fatalf("issue = %q, %v", code, err)
	}
	// A pasted code in another spelling joins the same group.
	if err := s.JoinLinkGroup(ctx, b, strings.ToLower(strings.ReplaceAll(code, "-", " ")), now); err != nil {
		t.Fatalf("join: %v", err)
	}
	v, err = s.LinkViewForInstall(ctx, a, now)
	if err != nil || !v.Linked || len(v.Machines) != 2 || v.CodeHint != store.LinkCodeHint(code) {
		t.Fatalf("linked view = %+v, %v", v, err)
	}
	byCode, err := s.LinkViewForCode(ctx, code, now)
	if err != nil || len(byCode.Machines) != 2 {
		t.Fatalf("code view = %+v, %v", byCode, err)
	}
	// A new code replaces the old one at once.
	code2, err := s.IssueLinkCode(ctx, b, now)
	if err != nil || code2 == code {
		t.Fatalf("reissue = %q, %v", code2, err)
	}
	if _, err := s.LinkViewForCode(ctx, code, now); !errors.Is(err, store.ErrLinkCodeInvalid) {
		t.Fatalf("old code view err = %v; want ErrLinkCodeInvalid", err)
	}
	if err := s.JoinLinkGroup(ctx, a, "sbl-not-a-code", now); !errors.Is(err, store.ErrLinkCodeInvalid) {
		t.Fatalf("bad code join err = %v", err)
	}
	// A member removes another; a stranger cannot be removed. The removal
	// replaces the code in the same transaction.
	code3, err := s.RemoveLinkMember(ctx, a, b, now)
	if err != nil || !strings.HasPrefix(code3, store.LinkCodePrefix) || code3 == code2 {
		t.Fatalf("remove = %q, %v", code3, err)
	}
	if _, err := s.RemoveLinkMember(ctx, a, b, now); !errors.Is(err, store.ErrLinkNotMember) {
		t.Fatalf("second remove err = %v; want ErrLinkNotMember", err)
	}
	// The removed machine cannot rejoin with the code it knew, and that code
	// no longer opens the web view.
	if err := s.JoinLinkGroup(ctx, b, code2, now); !errors.Is(err, store.ErrLinkCodeInvalid) {
		t.Fatalf("rejoin with the old code err = %v; want ErrLinkCodeInvalid", err)
	}
	if _, err := s.LinkViewForCode(ctx, code2, now); !errors.Is(err, store.ErrLinkCodeInvalid) {
		t.Fatalf("old code view after remove err = %v; want ErrLinkCodeInvalid", err)
	}
	if v, err := s.LinkViewForCode(ctx, code3, now); err != nil || len(v.Machines) != 1 {
		t.Fatalf("new code view = %+v, %v", v, err)
	}
	// The last member out deletes the group and its code.
	if err := s.LeaveLinkGroup(ctx, a); err != nil {
		t.Fatalf("leave: %v", err)
	}
	if _, err := s.LinkViewForCode(ctx, code3, now); !errors.Is(err, store.ErrLinkCodeInvalid) {
		t.Fatalf("code of a deleted group err = %v", err)
	}
}

func TestTelemetryViewTokenScopeIsInSQL(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	a, b, c := parityInstall(t, s, 1, now), parityInstall(t, s, 2, now), parityInstall(t, s, 3, now)
	code, err := s.IssueLinkCode(ctx, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.JoinLinkGroup(ctx, b, code, now); err != nil {
		t.Fatal(err)
	}

	mint := func(install, scope string) store.ViewScope {
		t.Helper()
		tok, info, err := s.MintViewToken(ctx, install, scope, 0, now)
		if err != nil || !strings.HasPrefix(tok, store.ViewTokenPrefix) || info.Status != "live" {
			t.Fatalf("mint %s %s = %+v, %v", install, scope, info, err)
		}
		sc, err := s.AuthViewToken(ctx, tok, now)
		if err != nil || sc.Install != install || sc.Scope != scope {
			t.Fatalf("auth = %+v, %v", sc, err)
		}
		return sc
	}
	onlyA, groupA, onlyC := mint(a, store.ViewScopeInstall), mint(a, store.ViewScopeGroup), mint(c, store.ViewScopeInstall)

	cases := []struct {
		name string
		sc   store.ViewScope
		want []string
	}{
		{"install scope", onlyA, []string{a}},
		{"group scope", groupA, []string{a, b}},
		{"other person", onlyC, []string{c}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := s.UserScope(ctx, tc.sc)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]bool{}
			for _, m := range v.Machines {
				got[m.InstallID] = true
			}
			if len(got) != len(tc.want) {
				t.Fatalf("machines = %v; want %v", got, tc.want)
			}
			for _, w := range tc.want {
				if !got[w] {
					t.Fatalf("machines = %v; want %v", got, tc.want)
				}
			}
			o, err := s.TelemetryUserOverview(ctx, tc.sc, septemberFilter(t, "", now), now)
			if err != nil {
				t.Fatal(err)
			}
			if o.Totals.Events != int64(5*len(tc.want)) || o.Totals.Machines != int64(len(tc.want)) {
				t.Fatalf("overview totals = %+v; want %d machines", o.Totals, len(tc.want))
			}
		})
	}
	// An install outside the token's scope reads as no such install, on
	// every page that takes an install filter.
	f := septemberFilter(t, c, now)
	if _, err := s.TelemetryUserOverview(ctx, groupA, f, now); !errors.Is(err, store.ErrOpsNoInstall) {
		t.Fatalf("overview of a foreign install err = %v", err)
	}
	if _, err := s.TelemetryUserEvents(ctx, onlyA, septemberFilter(t, b, now), "", 1, 0, now); !errors.Is(err, store.ErrOpsNoInstall) {
		t.Fatalf("events of a group member through an install token err = %v", err)
	}
	ev, err := s.TelemetryUserEvents(ctx, groupA, septemberFilter(t, b, now), "", 1, 0, now)
	if err != nil || ev.Page.Total != 5 {
		t.Fatalf("group events of b = %+v, %v", ev.Page, err)
	}
	// A member that leaves drops out of the group token at once.
	if err := s.LeaveLinkGroup(ctx, b); err != nil {
		t.Fatal(err)
	}
	if v, err := s.UserScope(ctx, groupA); err != nil || len(v.Machines) != 1 {
		t.Fatalf("after b left: %+v, %v", v, err)
	}
	// Revoking the minting install ends its tokens.
	if err := s.RevokeTelemetryInstall(ctx, a, now); err != nil {
		t.Fatal(err)
	}
	ts, err := s.ListViewTokens(ctx, a, now)
	if err != nil || len(ts) != 2 || ts[0].Status != "revoked" {
		t.Fatalf("tokens after revoke = %+v, %v", ts, err)
	}
	if v, err := s.UserScope(ctx, onlyA); err != nil || len(v.Machines) != 0 {
		t.Fatalf("revoked install's token still scopes %+v, %v", v, err)
	}
}

func TestTelemetryViewTokenLimitsAndRevoke(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	a := parityInstall(t, s, 1, now)
	for _, bad := range []struct {
		scope string
		ttl   time.Duration
	}{{"org", 0}, {"install", time.Minute}, {"install", 31 * 24 * time.Hour}} {
		if _, _, err := s.MintViewToken(ctx, a, bad.scope, bad.ttl, now); !errors.Is(err, store.ErrViewTokenRequest) {
			t.Fatalf("mint %+v err = %v; want ErrViewTokenRequest", bad, err)
		}
	}
	var first string
	for i := 0; i < store.ViewTokenMaxLive; i++ {
		tok, _, err := s.MintViewToken(ctx, a, "", time.Hour, now)
		if err != nil {
			t.Fatalf("mint %d: %v", i, err)
		}
		if i == 0 {
			first = tok
		}
	}
	if _, _, err := s.MintViewToken(ctx, a, "", time.Hour, now); !errors.Is(err, store.ErrViewTokenLimit) {
		t.Fatalf("11th mint err = %v; want ErrViewTokenLimit", err)
	}
	if n, err := s.RevokeViewTokens(ctx, a, store.ViewTokenID(first), now); err != nil || n != 1 {
		t.Fatalf("revoke one = %d, %v", n, err)
	}
	if _, err := s.AuthViewToken(ctx, first, now); !errors.Is(err, store.ErrViewTokenInvalid) {
		t.Fatalf("revoked token auth err = %v", err)
	}
	if _, err := s.RevokeViewTokens(ctx, a, "0123456789ab", now); !errors.Is(err, store.ErrViewTokenNotFound) {
		t.Fatalf("unknown id err = %v", err)
	}
	if n, err := s.RevokeViewTokens(ctx, a, "", now); err != nil || n != store.ViewTokenMaxLive-1 {
		t.Fatalf("revoke all = %d, %v", n, err)
	}
	// Expiry: a live token stops at its expiry.
	tok, _, err := s.MintViewToken(ctx, a, "", 5*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthViewToken(ctx, tok, now.Add(6*time.Minute)); !errors.Is(err, store.ErrViewTokenInvalid) {
		t.Fatalf("expired token auth err = %v", err)
	}
	if _, err := s.AuthViewToken(ctx, "sbv-short", now); !errors.Is(err, store.ErrViewTokenInvalid) {
		t.Fatalf("malformed token auth err = %v", err)
	}
}

func TestTelemetryDeleteAndSweepCoverLinkAndView(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	a := parityInstall(t, s, 1, now)
	code, err := s.IssueLinkCode(ctx, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.MintViewToken(ctx, a, "", time.Hour, now); err != nil {
		t.Fatal(err)
	}
	d, err := s.DeleteTelemetryInstall(ctx, a)
	if err != nil || d.ViewTokens != 1 || d.Install != 1 || d.Events != 5 {
		t.Fatalf("delete = %+v, %v", d, err)
	}
	// The group went with its only member.
	if _, err := s.LinkViewForCode(ctx, code, now); !errors.Is(err, store.ErrLinkCodeInvalid) {
		t.Fatalf("group survived its last member: %v", err)
	}

	// Sweep: a view token a week past its expiry goes.
	b := parityInstall(t, s, 2, now)
	if _, _, err := s.MintViewToken(ctx, b, "", 5*time.Minute, now.Add(-9*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	r, err := s.SweepTelemetry(ctx, now)
	if err != nil || r.ViewTokens != 1 {
		t.Fatalf("sweep = %+v, %v", r, err)
	}
}

func TestStaffTelemetryReadsAsStaffRole(t *testing.T) {
	pool := newTelemetryPool(t)
	s, err := store.NewForRole(pool, store.RoleAPI)
	if err != nil {
		t.Fatal(err)
	}
	staff, err := store.NewForRole(pool, store.RoleStaff)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	a, b := parityInstall(t, s, 1, now), parityInstall(t, s, 2, now)
	code, err := s.IssueLinkCode(ctx, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.JoinLinkGroup(ctx, b, code, now); err != nil {
		t.Fatal(err)
	}
	if err := s.QuarantineTelemetry(ctx, a, "bad_schema", 10); err != nil {
		t.Fatal(err)
	}

	all := septemberFilter(t, "", now)
	o, err := staff.StaffTelemetryOverview(ctx, all, now)
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if o.Totals.Installs != 2 || o.Totals.Events != 10 || o.Totals.LinkGroups != 1 || o.Totals.LinkedInstalls != 2 {
		t.Fatalf("overview totals = %+v", o.Totals)
	}
	m, err := staff.StaffTelemetryModels(ctx, all, now)
	if err != nil || len(m.Models) != 1 || m.Models[0].Cycles != 2 || len(m.Tools) != 1 || len(m.Adapters) != 1 {
		t.Fatalf("models = %+v, %v", m, err)
	}
	e, err := staff.StaffTelemetryErrors(ctx, all, now)
	if err != nil || e.Total != 2 {
		t.Fatalf("errors = %+v, %v", e, err)
	}
	p, err := staff.StaffTelemetryInstall(ctx, septemberFilter(t, a, now), store.OpsInstallOpts{}, now)
	if err != nil || p.Install.InstallID != a || p.LinkGroup == nil || len(p.LinkGroup.Members) != 2 || p.EventsPage.Total != 5 {
		t.Fatalf("install page = %+v, %v", p, err)
	}
	// Batches are placed by received_at (today), events by event_ts.
	today := now.Format("2006-01-02")
	if f, err := store.ParseOpsFilter(today, today, a, now); err != nil {
		t.Fatal(err)
	} else if p, err := staff.StaffTelemetryInstall(ctx, f, store.OpsInstallOpts{}, now); err != nil || len(p.Batches) != 1 {
		t.Fatalf("install page today = %+v, %v", p.Batches, err)
	}
	if _, err := staff.StaffTelemetryInstall(ctx, septemberFilter(t, "inst-000000000000", now), store.OpsInstallOpts{}, now); !errors.Is(err, store.ErrOpsNoInstall) {
		t.Fatalf("unknown install err = %v", err)
	}

	// sbci_staff never reads a deep-disclosure event (the one that carries a
	// truncated command line), not even by asking for it.
	if _, err := pool.Exec(ctx, `INSERT INTO telemetry_events (install_id, batch_uuid, seq, event, event_ts, deep_only, fields)
		SELECT install_id, batch_uuid, 990, 'diag_command', '2026-09-14T12:00:00Z', true,
		       '{"argv_trunc":"git status","exit":0,"tool_name":"Bash"}'
		  FROM telemetry_batches WHERE install_id = $1 LIMIT 1`, a); err != nil {
		t.Fatalf("seed deep event: %v", err)
	}
	var deep, seen int
	if err := staff.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE deep_only), count(*) FROM telemetry_events`).Scan(&deep, &seen)
	}); err != nil || deep != 0 || seen != 10 {
		t.Fatalf("staff deep-only events = %d of %d, %v; want 0 of 10", deep, seen, err)
	}
	if p, err := staff.StaffTelemetryInstall(ctx, septemberFilter(t, a, now), store.OpsInstallOpts{}, now); err != nil || p.EventsPage.Total != 5 {
		t.Fatalf("install page with a deep event = %+v, %v; want 5 events", p.EventsPage, err)
	}

	// sbci_staff reads the usage columns only, and writes nothing.
	denied := []string{
		`SELECT public_key FROM telemetry_installs LIMIT 1`,
		`SELECT thumbprint FROM telemetry_installs LIMIT 1`,
		`SELECT code_hash FROM telemetry_link_groups LIMIT 1`,
		`SELECT token_hash FROM telemetry_tokens LIMIT 1`,
		`SELECT token_hash FROM telemetry_view_tokens LIMIT 1`,
		`DELETE FROM telemetry_events`,
	}
	for _, q := range denied {
		err := staff.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, q)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("as sbci_staff %q: err = %v; want permission denied", q, err)
		}
	}
}

// TestGroupViewTokenIsFixedWhenMade (v1.49.2 review S4): a group token shows
// the members of the minting install's group that had joined by the time it
// was made, while the minting install is still such a member. A machine
// that joins (or rejoins) later is never in it, and a minting install that
// leaves narrows it to itself for good.
func TestGroupViewTokenIsFixedWhenMade(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Add(-time.Hour)
	a, b, d, e := parityInstall(t, s, 1, now), parityInstall(t, s, 2, now), parityInstall(t, s, 3, now), parityInstall(t, s, 4, now)
	at := func(m int) time.Time { return now.Add(time.Duration(m) * time.Minute) }
	code, err := s.IssueLinkCode(ctx, a, at(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.JoinLinkGroup(ctx, b, code, at(0)); err != nil {
		t.Fatal(err)
	}
	mint := func(install string, m int) store.ViewScope {
		t.Helper()
		tok, _, err := s.MintViewToken(ctx, install, store.ViewScopeGroup, 0, at(m))
		if err != nil {
			t.Fatal(err)
		}
		sc, err := s.AuthViewToken(ctx, tok, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return sc
	}
	scope := func(sc store.ViewScope) []string {
		t.Helper()
		v, err := s.UserScope(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range v.Machines {
			out = append(out, m.InstallID)
		}
		slices.Sort(out)
		return out
	}
	want := func(name string, sc store.ViewScope, ids ...string) {
		t.Helper()
		slices.Sort(ids)
		if got := scope(sc); !slices.Equal(got, ids) {
			t.Errorf("%s: token shows %v, want %v", name, got, ids)
		}
	}
	t1 := mint(a, 1)
	want("made with a and b", t1, a, b)
	// d joins later with the code: not in t1.
	if err := s.JoinLinkGroup(ctx, d, code, at(2)); err != nil {
		t.Fatal(err)
	}
	want("after d joined", t1, a, b)
	// b is removed (the code is replaced) and rejoins with the new code: not
	// back in t1.
	code2, err := s.RemoveLinkMember(ctx, a, b, at(3))
	if err != nil {
		t.Fatal(err)
	}
	want("after b was removed", t1, a)
	if err := s.JoinLinkGroup(ctx, b, code2, at(4)); err != nil {
		t.Fatal(err)
	}
	want("after b rejoined", t1, a)
	t2 := mint(a, 5)
	want("made with a, b and d", t2, a, b, d)
	// The minting install leaves and rejoins: the token shows it alone.
	if err := s.LeaveLinkGroup(ctx, a); err != nil {
		t.Fatal(err)
	}
	want("after a left", t2, a)
	if err := s.JoinLinkGroup(ctx, a, code2, at(6)); err != nil {
		t.Fatal(err)
	}
	want("after a rejoined", t2, a)
	// A group token made while unlinked shows its install alone, also after
	// that install joins a group.
	t3 := mint(e, 7)
	want("made unlinked", t3, e)
	if err := s.JoinLinkGroup(ctx, e, code2, at(8)); err != nil {
		t.Fatal(err)
	}
	want("unlinked token after e joined", t3, e)
}

// TestViewTokenSeesOnlyItself (v1.49.2 review S7): a bearer lists only its
// own token and revokes only itself; the install lists and revokes them all.
func TestViewTokenSeesOnlyItself(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	a := parityInstall(t, s, 1, now)
	tok1, _, err := s.MintViewToken(ctx, a, "", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	tok2, _, err := s.MintViewToken(ctx, a, "", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := s.AuthViewToken(ctx, tok1, now)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := s.ListViewTokensFor(ctx, sc)
	if err != nil || len(ts) != 1 || ts[0].ID != store.ViewTokenID(tok1) || !ts[0].Current || ts[0].Status != "live" {
		t.Fatalf("bearer's list = %+v, %v; want its own token only", ts, err)
	}
	// The bearer's use is stamped without the install's context.
	all, err := s.ListViewTokens(ctx, a, now)
	if err != nil || len(all) != 2 {
		t.Fatalf("install's list = %+v, %v", all, err)
	}
	for _, x := range all {
		if x.ID == store.ViewTokenID(tok1) && x.LastUsedAt == nil {
			t.Error("the bearer's use was not stamped")
		}
	}
	if err := s.RevokeViewTokenFor(ctx, sc, store.ViewTokenID(tok2)); !errors.Is(err, store.ErrViewTokenSibling) {
		t.Fatalf("revoke a sibling err = %v; want ErrViewTokenSibling", err)
	}
	if _, err := s.AuthViewToken(ctx, tok2, now); err != nil {
		t.Fatalf("sibling stopped working: %v", err)
	}
	if err := s.RevokeViewTokenFor(ctx, sc, ""); err != nil {
		t.Fatalf("sign out: %v", err)
	}
	if _, err := s.AuthViewToken(ctx, tok1, now); !errors.Is(err, store.ErrViewTokenInvalid) {
		t.Fatalf("signed-out token err = %v; want ErrViewTokenInvalid", err)
	}
	if err := s.RevokeViewTokenFor(ctx, sc, ""); !errors.Is(err, store.ErrViewTokenNotFound) {
		t.Fatalf("second sign out err = %v; want ErrViewTokenNotFound", err)
	}
}

// TestTelemetryReadsSurviveOddNumbers (v1.49.2 review S1): a number field the
// contract never bounded before 1.4.0 (a fractional duration, a counter past
// bigint) is already stored on 1.49.1. Every read sums it as numeric and
// clamps it, so no page fails with 22P02 or 22003.
func TestTelemetryReadsSurviveOddNumbers(t *testing.T) {
	pool := newTelemetryPool(t)
	s, err := store.NewForRole(pool, store.RoleAPI)
	if err != nil {
		t.Fatal(err)
	}
	staff, err := store.NewForRole(pool, store.RoleStaff)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	a := parityInstall(t, s, 1, now)
	if _, err := pool.Exec(ctx, `INSERT INTO telemetry_events (install_id, batch_uuid, seq, event, event_ts, deep_only, fields)
		SELECT install_id, batch_uuid, 900 + n + off, ev, at, false, f::jsonb
		  FROM telemetry_batches,
		       -- September for the filtered pages, the last hour for the
		       -- linked-machines page (it reads the last 30 days).
		       (VALUES ('2026-09-14T12:00:00Z'::timestamptz, 0), ($2::timestamptz, 50)) AS t(at, off),
		       (VALUES (1, 'session_end', '{"duration_ms":1.5}'),
		               (2, 'token_use', '{"model_tier":"standard","tokens_in":1e19,"tokens_out":1e19,"cache_read":1e19}'),
		               (3, 'token_use', '{"model_tier":"standard","tokens_in":1e19,"tokens_out":2.5}'),
		               (4, 'tool_use', '{"tool_name":"Bash","count":1e19}'),
		               (5, 'tool_use', '{"tool_name":"Bash","count":0.5}'),
		               (6, 'batch_meta', '{"dropped_count":1e19}'),
		               (7, 'batch_meta', '{"dropped_count":-1e19}'),
		               (8, 'prompt_cycle', '{"end_to_end_duration_ms":1e300,"retry_count":1e19,"input_size":1.5,"output_size":1e19}')) AS v(n, ev, f)
		 WHERE install_id = $1`, a, now.Add(-time.Hour)); err != nil {
		t.Fatalf("seed odd numbers: %v", err)
	}
	code, err := s.IssueLinkCode(ctx, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.LinkViewForInstall(ctx, a, now); err != nil || len(v.Machines) != 1 {
		t.Errorf("link view = %+v, %v", v, err)
	}
	if _, err := s.LinkViewForCode(ctx, code, now); err != nil {
		t.Errorf("link view by code: %v", err)
	}
	all := septemberFilter(t, "", now)
	if _, err := staff.StaffTelemetryOverview(ctx, all, now); err != nil {
		t.Errorf("staff overview: %v", err)
	}
	if _, err := staff.StaffTelemetryModels(ctx, all, now); err != nil {
		t.Errorf("staff models: %v", err)
	}
	if _, err := staff.StaffTelemetryErrors(ctx, all, now); err != nil {
		t.Errorf("staff errors: %v", err)
	}
	if _, err := staff.StaffTelemetryInstall(ctx, septemberFilter(t, a, now), store.OpsInstallOpts{}, now); err != nil {
		t.Errorf("staff install page: %v", err)
	}
	tok, _, err := s.MintViewToken(ctx, a, store.ViewScopeInstall, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := s.AuthViewToken(ctx, tok, now)
	if err != nil {
		t.Fatal(err)
	}
	mine := septemberFilter(t, "", now)
	if _, err := s.TelemetryUserOverview(ctx, sc, mine, now); err != nil {
		t.Errorf("user overview: %v", err)
	}
	if _, err := s.TelemetryUserModels(ctx, sc, mine, now); err != nil {
		t.Errorf("user models: %v", err)
	}
	if _, err := s.TelemetryUserErrors(ctx, sc, mine, now); err != nil {
		t.Errorf("user errors: %v", err)
	}
	if _, err := s.TelemetryUserCompare(ctx, sc, mine, mine, now); err != nil {
		t.Errorf("user compare: %v", err)
	}
	if _, err := s.TelemetrySelfView(ctx, a, true, 50); err != nil {
		t.Errorf("self view: %v", err)
	}
}

// TestTelemetryUserExportPagesInOrder: the export reads by keyset across
// several pages (each its own transaction) and yields every event in range
// once, oldest first, including events that share a timestamp.
func TestTelemetryUserExportPagesInOrder(t *testing.T) {
	pool := newTelemetryPool(t)
	s, err := store.NewForRole(pool, store.RoleAPI)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	a, b := parityInstall(t, s, 1, now), parityInstall(t, s, 2, now)
	code, err := s.IssueLinkCode(ctx, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.JoinLinkGroup(ctx, b, code, now); err != nil {
		t.Fatal(err)
	}
	// 2,400 more events across both installs, three to a second.
	if _, err := pool.Exec(ctx, `INSERT INTO telemetry_events (install_id, batch_uuid, seq, event, event_ts, deep_only, fields)
		SELECT install_id, batch_uuid, 1000 + g, 'tool_use',
		       '2026-09-15T00:00:00Z'::timestamptz + (g / 3) * interval '1 second', false, '{"tool_name":"Bash","count":1}'
		  FROM telemetry_batches, generate_series(1, 1200) g
		 WHERE install_id IN ($1, $2)`, a, b); err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.MintViewToken(ctx, a, store.ViewScopeGroup, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := s.AuthViewToken(ctx, tok, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		event   string
		install string
		want    int
	}{
		{"", "", 2410},
		{"tool_use", "", 2402},
		{"", b, 1205},
	} {
		var (
			got  []store.UserEvent
			seen = map[string]bool{}
			ms   int
		)
		f := septemberFilter(t, tc.install, now)
		err := s.TelemetryUserExport(ctx, sc, f, tc.event,
			func(m []store.UserMachine) error { ms = len(m); return nil },
			func(e store.UserEvent) error { got = append(got, e); return nil })
		if err != nil {
			t.Fatalf("export %+v: %v", tc, err)
		}
		if len(got) != tc.want {
			t.Errorf("export %+v: %d events, want %d", tc, len(got), tc.want)
		}
		if want := map[bool]int{true: 2, false: 1}[tc.install == ""]; ms != want {
			t.Errorf("export %+v: %d machines, want %d", tc, ms, want)
		}
		for i, e := range got {
			k := fmt.Sprintf("%s/%d", e.InstallID, e.Seq)
			if seen[k] {
				t.Fatalf("export %+v: %s twice", tc, k)
			}
			seen[k] = true
			if i > 0 {
				p := got[i-1]
				if e.EventTS.Before(p.EventTS) || (e.EventTS.Equal(p.EventTS) && (e.InstallID < p.InstallID || (e.InstallID == p.InstallID && e.Seq <= p.Seq))) {
					t.Fatalf("export %+v: out of order at %d", tc, i)
				}
			}
		}
	}
}
