package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/govern"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/zenpass"
)

// TestZenPassOrgFactsRows pins the operator ruling for v1.49.2 (ZEN-3), one
// row per posture: a managed node whose organization has enforce.egress or
// enforce.admission in force refuses the pass-through, and a managed node
// without those authorities and an individual node keep the switch.
func TestZenPassOrgFactsRows(t *testing.T) {
	for _, tc := range []struct {
		name        string
		eff         govern.Effective
		wantRule    string
		wantRefused bool
	}{
		{"managed with enforce.egress", govern.Effective{Managed: true, Authority: []string{govern.AuthorityEnforceEgress}}, "org_egress", true},
		{"managed with enforce.admission", govern.Effective{Managed: true, Authority: []string{govern.AuthorityEnforceAdmission}}, "org_admission", true},
		{"managed without either", govern.Effective{Managed: true, Authority: []string{govern.AuthorityEnforceBudget, govern.AuthorityEnforceRouting}}, "on", false},
		{"individual, even with the tokens", govern.Effective{Authority: []string{govern.AuthorityEnforceEgress, govern.AuthorityEnforceAdmission}}, "on", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := zenPassOrgFacts(tc.eff)
			f.Switch, f.Lane = true, true
			got := zenpass.Pass(f)
			if got.Rule != tc.wantRule || got.Refused != tc.wantRefused {
				t.Fatalf("Pass = %+v, want rule %q refused=%v", got, tc.wantRule, tc.wantRefused)
			}
			// The switch only matters where the organization does not rule:
			// off, a governed node still refuses (never sent around the
			// proxy); otherwise the launch goes direct as before.
			f.Switch = false
			off := zenpass.Pass(f)
			if off.Refused != tc.wantRefused || off.On {
				t.Fatalf("switch off: Pass = %+v, want refused=%v", off, tc.wantRefused)
			}
		})
	}
}

// TestOpencodeZenPassVerdict: the launcher's verdict combines the
// organization half with this node's switch and lane, and a refusal names
// why and what to do.
func TestOpencodeZenPassVerdict(t *testing.T) {
	prev := opencodeZenLaunchFacts
	t.Cleanup(func() { opencodeZenLaunchFacts = prev })
	for _, tc := range []struct {
		name    string
		org     zenpass.PassFacts
		switchO bool
		want    string
	}{
		{"managed with egress", zenpass.PassFacts{EgressEnforced: true}, true, "org_egress"},
		{"managed with admission, switch off", zenpass.PassFacts{AdmissionEnforced: true}, false, "org_admission"},
		{"unreadable policy", zenpass.PassFacts{PolicyUnread: true}, true, "policy_unread"},
		{"managed without either", zenpass.PassFacts{}, true, "on"},
		{"individual, switch off", zenpass.PassFacts{}, false, "switch_off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opencodeZenLaunchFacts = func(context.Context, config.Config) zenpass.PassFacts { return tc.org }
			cfg := config.Default()
			cfg.Proxy.ZenPassThrough = tc.switchO
			got := opencodeZenPassVerdict(context.Background(), cfg)
			if got.Rule != tc.want {
				t.Fatalf("verdict = %+v, want rule %q", got, tc.want)
			}
			if got.Refused {
				msg := opencodeZenRefusal(got.Reason)
				for _, want := range []string{"not started", got.Reason, "Zen key", "admin"} {
					if !strings.Contains(msg, want) {
						t.Fatalf("refusal %q lacks %q", msg, want)
					}
				}
			}
		})
	}
}

// TestZenPassGovernedRefusalStore: the daemon's per-tunnel answer reads the
// store. An unenrolled node refuses nothing, and keeps refusing nothing once
// its store cannot be read (v1.49.2 FU-S2: it keeps its last good reading, or
// the default when it has none); the launcher, which has no earlier reading,
// still fails closed on a store it cannot read.
func TestZenPassGovernedRefusalStore(t *testing.T) {
	ctx := context.Background()
	database, err := db.Open(ctx, db.Options{Path: filepath.Join(t.TempDir(), "observer.db")})
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(database)
	if why := zenPassGovernedRefusal(st)(); why != "" {
		t.Fatalf("unenrolled node refused: %q", why)
	}
	if f := zenPassStoreFacts(ctx, st, time.Now().UTC()); f != (zenpass.PassFacts{}) {
		t.Fatalf("unenrolled facts = %+v", f)
	}
	clock := time.Now()
	refuse := zenPassGovernedRefusalFrom(func(ctx context.Context, now time.Time) (zenpass.PassFacts, error) {
		return zenPassReadFacts(ctx, st, now)
	}, func() time.Time { return clock })
	if why := refuse(); why != "" {
		t.Fatalf("unenrolled node refused: %q", why)
	}
	_ = database.Close()
	if _, err := zenPassReadFacts(ctx, st, time.Now().UTC()); err == nil {
		t.Fatal("a closed store read without an error")
	}
	clock = clock.Add(2 * zenPassGovernedTTL)
	if why := refuse(); why != "" {
		t.Fatalf("unreadable store after a good reading: refusal %q, want the last good decision", why)
	}
	if why := zenPassGovernedRefusal(st)(); why != "" {
		t.Fatalf("unreadable store with no good reading: refusal %q, want the default", why)
	}
	if f := zenPassStoreFacts(ctx, st, time.Now().UTC()); !f.PolicyUnread {
		t.Fatalf("launcher facts on an unreadable store = %+v, want PolicyUnread", f)
	}
}

// TestZenPassGovernedRefusalReadError pins the operator ruling for a store
// error (v1.49.2 FU-S2), one sequence of readings per row, each a fresh
// reading past zenPassGovernedTTL: only a node whose last good reading had
// enforce.egress or enforce.admission in force fails closed; every other node
// keeps its last good decision, or the default when it has none. An open
// tunnel asks this on every tick and closes only on a refusal, so "" here is
// a tunnel left open.
func TestZenPassGovernedRefusalReadError(t *testing.T) {
	const (
		egress    = "this machine's organization enforces egress"
		admission = "this machine's organization enforces admission"
		unread    = "could not read"
	)
	errStore := errors.New("database is locked")
	type reading struct {
		facts zenpass.PassFacts
		err   error
	}
	good := func(f zenpass.PassFacts) reading { return reading{facts: f} }
	bad := reading{err: errStore}
	for _, tc := range []struct {
		name  string
		reads []reading
		want  []string
	}{
		{"individual or managed without the authorities keeps serving", []reading{good(zenpass.PassFacts{}), bad, bad, bad, bad, bad, bad, bad}, []string{"", "", "", "", "", "", "", ""}},
		{"managed with enforce.egress fails closed", []reading{good(zenpass.PassFacts{EgressEnforced: true}), bad, bad}, []string{egress, unread, unread}},
		{"managed with enforce.admission fails closed", []reading{good(zenpass.PassFacts{AdmissionEnforced: true}), bad}, []string{admission, unread}},
		{"no good reading yet: the default", []reading{bad, bad, good(zenpass.PassFacts{EgressEnforced: true}), bad}, []string{"", "", egress, unread}},
		{"an enforcement lifted before the error keeps serving", []reading{good(zenpass.PassFacts{EgressEnforced: true}), good(zenpass.PassFacts{}), bad}, []string{egress, "", ""}},
		{"an enforcement granted after errors fails closed", []reading{good(zenpass.PassFacts{}), bad, good(zenpass.PassFacts{AdmissionEnforced: true}), bad}, []string{"", "", admission, unread}},
		{"a good reading after the error decides again", []reading{good(zenpass.PassFacts{EgressEnforced: true}), bad, good(zenpass.PassFacts{})}, []string{egress, unread, ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := time.Now()
			n := 0
			refuse := zenPassGovernedRefusalFrom(func(context.Context, time.Time) (zenpass.PassFacts, error) {
				r := tc.reads[n]
				n++
				return r.facts, r.err
			}, func() time.Time { return clock })
			for i, want := range tc.want {
				got := refuse()
				if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
					t.Fatalf("reading %d: refusal %q, want %q", i, got, want)
				}
				// Within the TTL the decision is the cached one, read once.
				clock = clock.Add(zenPassGovernedTTL / 2)
				if again := refuse(); again != got {
					t.Fatalf("reading %d: cached refusal %q, want %q", i, again, got)
				}
				clock = clock.Add(zenPassGovernedTTL)
			}
			if n != len(tc.reads) {
				t.Fatalf("read the store %d times, want %d", n, len(tc.reads))
			}
		})
	}
}

// TestOpencodeZenLaunchFactsNoDatabase: a node with no database is not
// enrolled, so nothing is in force and the launcher opens nothing.
func TestOpencodeZenLaunchFactsNoDatabase(t *testing.T) {
	cfg := config.Default()
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "absent", "observer.db")
	if f := opencodeZenLaunchFacts(context.Background(), cfg); f != (zenpass.PassFacts{}) {
		t.Fatalf("facts = %+v, want none", f)
	}
	cfg.Observer.DBPath = ""
	if f := opencodeZenLaunchFacts(context.Background(), cfg); f != (zenpass.PassFacts{}) {
		t.Fatalf("facts with no path = %+v, want none", f)
	}
}
