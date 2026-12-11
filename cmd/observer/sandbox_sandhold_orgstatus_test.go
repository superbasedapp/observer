//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestSandholdOrgStateRules: one case per row of sandholdOrgRules, in order.
func TestSandholdOrgStateRules(t *testing.T) {
	pub := config.TerminalSandboxSandHoldPublished{Offered: true, NodeURL: "https://sandhold.example.com", Issuer: "https://org.example.com", RequireOrgConnection: true}
	noIssuer := pub
	noIssuer.Issuer = ""
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	check := func(r string) *sandholdOrgCheck { return &sandholdOrgCheck{At: at, Reason: r} }
	orgConn := &sandhold.Connection{URL: pub.NodeURL, OrgIssuer: pub.Issuer}
	keyConn := &sandhold.Connection{URL: pub.NodeURL}
	for _, c := range []struct {
		name  string
		f     sandholdOrgFacts
		want  string
		ok    bool
		words string
	}{
		{"connected", sandholdOrgFacts{built: true, enrolled: 1, pub: pub, conn: orgConn}, sandholdOrgConnected, true, "connected through your Observer org"},
		{"not in build", sandholdOrgFacts{enrolled: 1, pub: pub}, sandholdOrgNotInBuild, false, "Agent Access relay"},
		{"not enrolled", sandholdOrgFacts{built: true, enrolled: 0, pub: pub}, sandholdOrgNotEnrolled, false, "observer org enroll"},
		{"agent access off", sandholdOrgFacts{built: true, enrolled: 1, pub: noIssuer}, sandholdOrgAgentAccessOff, false, "Agent Access is off"},
		{"no use:sandbox", sandholdOrgFacts{built: true, enrolled: 1, pub: pub, conn: keyConn, last: check(sandholdOrgNoUseSandbox)}, sandholdOrgNoUseSandbox, false, "use:sandbox"},
		{"connected, failed since", sandholdOrgFacts{built: true, enrolled: 1, pub: pub, conn: orgConn, last: check(sandholdOrgNoUseSandbox)}, sandholdOrgNoUseSandbox, false, "use:sandbox"},
		{"failed, connected since", sandholdOrgFacts{built: true, enrolled: 1, pub: pub, conn: &sandhold.Connection{URL: pub.NodeURL, OrgIssuer: pub.Issuer, ConnectedAt: at.Add(time.Minute)}, last: check(sandholdOrgNoUseSandbox)}, sandholdOrgConnected, true, "connected"},
		{"sts unreachable", sandholdOrgFacts{built: true, enrolled: 1, pub: pub, last: check(sandholdOrgSTSUnreachable)}, sandholdOrgSTSUnreachable, false, "could not be reached"},
		{"node unreachable", sandholdOrgFacts{built: true, enrolled: 1, pub: pub, last: check(sandholdOrgNodeUnreachable)}, sandholdOrgNodeUnreachable, false, "did not answer"},
		{"node refused", sandholdOrgFacts{built: true, enrolled: 1, pub: pub, last: check(sandholdOrgNodeRefused)}, sandholdOrgNodeRefused, false, "joined to your org"},
		{"no published node", sandholdOrgFacts{built: true, enrolled: 1}, sandholdOrgNoPublishedNode, true, "connect --org <node-url>"},
		{"available", sandholdOrgFacts{built: true, enrolled: sandholdOrgEnrolmentUnknown, pub: pub}, sandholdOrgAvailable, true, pub.NodeURL},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := sandholdOrgStateFor(c.f)
			if st.Reason != c.want || st.Available != c.ok || !strings.Contains(st.Why, c.words) {
				t.Fatalf("%+v", st)
			}
			if strings.Contains(st.Why, "—") {
				t.Fatalf("an em-dash in %q", st.Why)
			}
		})
	}
	if st := sandholdOrgStateFor(sandholdOrgFacts{built: true, enrolled: 1, pub: pub}); !st.Required || st.Node != pub.NodeURL {
		t.Fatalf("required/node not carried: %+v", st)
	}
}

// TestSandholdOrgHintAndCheck: an individual node's row reads as before; a
// failed check is kept and cleared; the dashboard says "org" for an org
// connection.
func TestSandholdOrgHintAndCheck(t *testing.T) {
	deps, _ := sandholdTestDeps(t)
	dir := deps.observerDir
	if h := sandholdOrgHint(dir, config.TerminalSandboxSandHoldPublished{}); h != "" {
		t.Fatalf("individual node hint %q", h)
	}
	if got := sandholdJoinHint("connected to x.", ""); got != "connected to x." {
		t.Fatal(got)
	}
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	// A failed org connect on a machine that is not enrolled adds no line.
	sandholdRecordOrgCheck(dir, sandholdOrgNotEnrolled, now)
	if h := sandholdOrgHint(dir, config.TerminalSandboxSandHoldPublished{}); h != "" {
		t.Fatalf("not enrolled hint %q", h)
	}
	sandholdRecordOrgCheck(dir, sandholdOrgNodeUnreachable, now)
	if c := sandholdLoadOrgCheck(dir); !c.is(sandholdOrgNodeUnreachable) || !c.At.Equal(now) {
		t.Fatalf("check %+v", c)
	}
	want := "did not answer"
	if sandholdOrgCredential == nil {
		want = "Agent Access relay is not in it"
	}
	if h := sandholdOrgHint(dir, config.TerminalSandboxSandHoldPublished{}); !strings.HasPrefix(h, "org connection: ") || !strings.Contains(h, want) {
		t.Fatalf("hint %q", h)
	}
	if got := sandholdJoinHint("not connected.", "org connection: y"); got != "not connected; org connection: y" {
		t.Fatal(got)
	}
	sandholdRecordOrgCheck(dir, "", now)
	if c := sandholdLoadOrgCheck(dir); c != nil {
		t.Fatalf("not cleared: %+v", c)
	}
	if err := sandholdSaveConnection(dir, sandhold.Connection{URL: "https://sandhold.example.com", OrgIssuer: "https://org.example.com"}); err != nil {
		t.Fatal(err)
	}
	if v := sandholdPlace(dir, now); v.Via != "org" || !v.Connected {
		t.Fatalf("place %+v", v)
	}
}

// TestSandholdLeaveCleanup: leaving the organization removes an org
// connection and its failed check; a direct sign-in stays.
func TestSandholdLeaveCleanup(t *testing.T) {
	deps, _ := sandholdTestDeps(t)
	var cfg config.Config
	cfg.Observer.DBPath = filepath.Join(deps.observerDir, "observer.db")
	if got := sandholdObserverDir(cfg); got != deps.observerDir {
		t.Fatalf("observer dir %q, want %q", got, deps.observerDir)
	}
	if !slices.ContainsFunc(leaveCleanups, func(f func(config.Config) (string, error)) bool { return f != nil }) {
		t.Fatal("no leave cleanup registered")
	}
	if err := sandholdSaveConnection(deps.observerDir, sandhold.Connection{URL: "https://sandhold.example.com", OrgIssuer: "https://org.example.com"}); err != nil {
		t.Fatal(err)
	}
	sandholdRecordOrgCheck(deps.observerDir, sandholdOrgNodeRefused, time.Now())
	done, err := sandholdLeaveCleanup(cfg)
	if err != nil || !strings.Contains(done, "https://sandhold.example.com") {
		t.Fatalf("done %q err %v", done, err)
	}
	if c, _ := sandholdLoadConnection(deps.observerDir); c != nil {
		t.Fatalf("the org connection stayed: %+v", c)
	}
	if sandholdLoadOrgCheck(deps.observerDir) != nil {
		t.Fatal("the failed check stayed")
	}
	// A direct sign-in is the person's own.
	if err := sandholdSaveConnection(deps.observerDir, sandhold.Connection{URL: "https://sandhold.example.com", KeyID: "k1"}); err != nil {
		t.Fatal(err)
	}
	if done, err := sandholdLeaveCleanup(cfg); done != "" || err != nil {
		t.Fatalf("a direct sign-in was touched: %q %v", done, err)
	}
	if c, _ := sandholdLoadConnection(deps.observerDir); c == nil {
		t.Fatal("the direct sign-in was removed")
	}
}

// TestSandholdOrgChangedStatus (SH3 re-review note): an org connection made
// through another organization, or kept while the machine is not enrolled,
// never reads as connected; enrolling in another organization removes it,
// and enrolling again in the same one keeps it.
func TestSandholdOrgChangedStatus(t *testing.T) {
	conn := &sandhold.Connection{URL: "https://node.example.com", OrgIssuer: "https://org.example.com", ObserverOrgID: "org-acme", ObserverOrgServer: "https://org.example.com", ConnectedAt: time.Now()}
	acme := &store.Enrolment{OrgID: "org-acme", OrgServerURL: "https://org.example.com/"}
	other := &store.Enrolment{OrgID: "org-other", OrgServerURL: "https://other.example.com"}
	for _, c := range []struct {
		name     string
		enrolled int
		enr      *store.Enrolment
		want     string
	}{
		{"same organization", 1, acme, sandholdOrgConnected},
		{"another organization", 1, other, sandholdOrgChanged},
		{"not enrolled", 0, nil, sandholdOrgChanged},
		{"enrolment not read (CLI)", sandholdOrgEnrolmentUnknown, nil, sandholdOrgConnected},
	} {
		st := sandholdOrgStateFor(sandholdOrgFacts{built: true, enrolled: c.enrolled, enr: c.enr, conn: conn})
		if st.Reason != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, st.Reason, st.Why, c.want)
		}
	}

	deps, _ := sandholdTestDeps(t)
	cfg := config.Default()
	cfg.Observer.DBPath = filepath.Join(deps.observerDir, "observer.db")
	if err := sandholdSaveConnection(deps.observerDir, *conn); err != nil {
		t.Fatal(err)
	}
	if line, err := sandholdEnrolCleanup(cfg, acme); err != nil || line != "" {
		t.Fatalf("same organization: %q %v", line, err)
	}
	if c, _ := sandholdLoadConnection(deps.observerDir); c == nil {
		t.Fatal("enrolling again in the same organization removed the org connection")
	}
	sandholdRecordOrgCheck(deps.observerDir, sandholdOrgNodeUnreachable, time.Now())
	if line, err := sandholdEnrolCleanup(cfg, other); err != nil || !strings.Contains(line, "former organization") {
		t.Fatalf("another organization: %q %v", line, err)
	}
	if c, _ := sandholdLoadConnection(deps.observerDir); c != nil {
		t.Fatal("the org connection through the former organization was kept")
	}
	if c := sandholdLoadOrgCheck(deps.observerDir); c != nil {
		t.Fatalf("the last org check was kept: %+v", c)
	}
}

// TestSandholdDashboardSwitchRemovesOrgConnection (SH3 round 4 SHOULD 1): a
// switch made from Settings > Enrolment, not only `observer org enroll`,
// removes the SandHold org connection made through the former organization
// and says so as a note, so status no longer reads it as connected.
func TestSandholdDashboardSwitchRemovesOrgConnection(t *testing.T) {
	org := newEnrolFakeOrg(t, orgcontract.TenancyIndividual, nil)
	d, _, cfgPath := testEnrolDashboard(t)
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	dir := sandholdObserverDir(cfg)
	former := sandhold.Connection{URL: "https://node.example.com", OrgIssuer: "https://former.example.com", ObserverOrgID: "org-former", ObserverOrgServer: "https://former.example.com", ConnectedAt: time.Now()}
	if err := sandholdSaveConnection(dir, former); err != nil {
		t.Fatal(err)
	}
	out, err := d.Enrol(context.Background(), dashapi.EnrolRequest{Method: "code", OrgURL: org.url, Token: idpTestEnrolCode})
	if err != nil {
		t.Fatal(err)
	}
	said := false
	for _, n := range out.Notes {
		said = said || (n.Level == "info" && strings.Contains(n.Text, "Removed the SandHold org connection to https://node.example.com"))
	}
	if !said {
		t.Fatalf("no note for the removed org connection: %+v", out.Notes)
	}
	if c, _ := sandholdLoadConnection(dir); c != nil {
		t.Fatalf("the org connection through the former organization was kept: %+v", c)
	}
}
