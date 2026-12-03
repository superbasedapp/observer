package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/dbtemplate"
	"github.com/marmutapp/superbased-observer/internal/govern"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/policyaccept"
	"github.com/marmutapp/superbased-observer/internal/store"
)

const (
	policyTestOrgID  = "org-policy-test"
	policyTestOrgURL = "https://org.example.test"
)

// policyFamilyFixture is one node: a temp config, a temp database and
// (optionally) an enrolment with a grant the org key really signed.
type policyFamilyFixture struct {
	dir     string
	cfgPath string
	cfg     config.Config
	st      *store.Store
	orgKey  string
	gen     int64
	priv    ed25519.PrivateKey
}

// policyFixtureShape says which enrolment the fixture writes.
type policyFixtureShape struct {
	enrolled bool
	tenancy  string
	grant    bool
	consent  string
	expired  bool
	// ownerManaged is the enrolment row's UNSIGNED copy (EnrollResponse /
	// PushResponse owner_managed).
	ownerManaged bool
	// signedOwner signs owner_managed into the grant.
	signedOwner bool
	// tamperOwner stores owner_managed=1 on a grant whose signature does
	// not cover it (a database edit).
	tamperOwner bool
	// noKeyMaterial leaves the org key material out (grant integrity then
	// reads unchecked).
	noKeyMaterial bool
	// authority is the grant's authority (ManagedEnrolmentAuthoritySet when
	// nil).
	authority []string
}

func newPolicyFamilyFixture(t *testing.T, shape policyFixtureShape, cfgBody string) policyFamilyFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "observer.db")
	cfgPath := filepath.Join(dir, "config.toml")
	body := "# operator's own comment, kept by every write\n[observer]\ndb_path = \"" + filepath.ToSlash(dbPath) + "\"\n" + cfgBody
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	database, err := dbtemplate.Open(ctx, db.Options{Path: dbPath})
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	f := policyFamilyFixture{dir: dir, cfgPath: cfgPath, cfg: cfg, st: store.New(database)}
	if !shape.enrolled {
		return f
	}
	f.orgKey = orgclient.OrgKey(policyTestOrgURL, policyTestOrgID)
	if err := f.st.WriteEnrolment(ctx, store.Enrolment{
		OrgID: policyTestOrgID, OrgName: "Policy Test", OrgServerURL: policyTestOrgURL, UserID: "member-1",
		Tenancy: shape.tenancy, OwnerManaged: shape.ownerManaged,
	}); err != nil {
		t.Fatalf("WriteEnrolment: %v", err)
	}
	f.gen, err = f.st.BumpEnrolmentGeneration(ctx, f.orgKey, false)
	if err != nil {
		t.Fatalf("BumpEnrolmentGeneration: %v", err)
	}
	if shape.grant {
		f.priv = writeSignedPolicyGrant(t, f, shape)
	}
	return f
}

// writeSignedPolicyGrant records the org key material and writes a grant the
// key signed, the way storeGrantOffer stores an accepted offer.
func writeSignedPolicyGrant(t *testing.T, f policyFamilyFixture, shape policyFixtureShape) ed25519.PrivateKey {
	t.Helper()
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := orgcontract.PublicKeyPinHash(pub)
	if !shape.noKeyMaterial {
		if _, _, err := f.st.EstablishOrgPolicyKeyPin(ctx, policyTestOrgURL+"#policy-key", pin, "enrolment"); err != nil {
			t.Fatalf("EstablishOrgPolicyKeyPin: %v", err)
		}
		if _, err := f.st.RecordGuardPolicyState(ctx, store.GuardPolicyStateRow{
			Layer: "org", Path: policyTestOrgURL + orgclient.OrgKeyMaterialSuffix,
			Version: base64.StdEncoding.EncodeToString(pub), ContentHash: pin, LoadedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("RecordGuardPolicyState: %v", err)
		}
	}
	authority := shape.authority
	if authority == nil {
		authority = govern.ManagedEnrolmentAuthoritySet()
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(24 * time.Hour)
	if shape.expired {
		expires = now.Add(-time.Hour)
	}
	wire := orgcontract.EnrolmentGrant{
		OrgID: policyTestOrgID, OrgServerURL: policyTestOrgURL, KeyPinSHA256: pin,
		Authority: orgcontract.CanonicalAuthority(authority),
		GrantedAt: now.Add(-48 * time.Hour).Format(time.RFC3339), ExpiresAt: expires.Format(time.RFC3339),
		OwnerManaged: shape.signedOwner,
	}
	wire.Signature = orgcontract.SignEnrolmentGrant(priv, wire)
	if err := f.st.WriteEnrolmentGrant(ctx, store.EnrolmentGrant{
		OrgKey: f.orgKey, Generation: f.gen, OrgID: policyTestOrgID, OrgName: "Policy Test", OrgServerURL: policyTestOrgURL,
		KeyPinSHA256: pin, Authority: wire.Authority, ConsentMode: shape.consent,
		GrantedAt: parseRFC3339OrNow(wire.GrantedAt), ExpiresAt: expires, Signature: wire.Signature,
		ReceiptHash: orgcontract.EnrolmentGrantReceiptHash(wire), OwnerManaged: shape.signedOwner || shape.tamperOwner,
	}); err != nil {
		t.Fatalf("WriteEnrolmentGrant: %v", err)
	}
	return priv
}

var (
	managedConsentMode = consentModeForTenancy(orgcontract.TenancyManaged)
	// shapeOwner is a personal organization whose grant SIGNS owner_managed
	// (and whose latest unsigned statement agrees), with the default
	// managed authority (no enforce.admission).
	shapeOwner = policyFixtureShape{
		enrolled: true, tenancy: orgcontract.TenancyManaged, grant: true,
		consent: managedConsentMode, ownerManaged: true, signedOwner: true,
	}
	shapeTeam = policyFixtureShape{
		enrolled: true, tenancy: orgcontract.TenancyManaged, grant: true, consent: managedConsentMode,
	}
	shapeIndividual = policyFixtureShape{enrolled: true, tenancy: orgcontract.TenancyIndividual, ownerManaged: true}
)

// withAdmission is a shape whose grant also carries enforce.admission, so
// the grant governs admission.input.
func withAdmission(s policyFixtureShape) policyFixtureShape {
	s.authority = append(govern.ManagedEnrolmentAuthoritySet(), govern.AuthorityEnforceAdmission)
	return s
}

func (f policyFamilyFixture) env() policyFamilyEnv {
	return policyFamilyEnv{CfgPath: f.cfgPath, Cfg: f.cfg, Store: f.st, DaemonRunning: func() bool { return true }}
}

func (f policyFamilyFixture) id() policyFamilyIdentity {
	return policyFamilyIdentity{OrgKey: f.orgKey, Generation: f.gen, OrgID: policyTestOrgID}
}

func (f policyFamilyFixture) lists(t *testing.T) (acc, pre []string) {
	t.Helper()
	return loadPolicyLists(t, f.cfgPath)
}

func (f policyFamilyFixture) record(t *testing.T) policyFamilyRecord {
	t.Helper()
	rec, err := readPolicyFamilyRecord(policyFamilyRecordPath(f.cfg), f.id())
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// setRecord applies mutate to the record for the fixture's identity and
// writes it, through the same lock and opener the code uses.
func (f policyFamilyFixture) setRecord(t *testing.T, mutate func(*policyFamilyRecord)) {
	t.Helper()
	recPath := policyFamilyRecordPath(f.cfg)
	id := f.id()
	if err := withPolicyFamilyLock(recPath, func() error {
		rec, _, err := openPolicyFamilyRecordLocked(f.cfgPath, recPath, &id, time.Now())
		if err != nil {
			return err
		}
		mutate(&rec)
		return writePolicyFamilyFile(recPath, rec, time.Now())
	}); err != nil {
		t.Fatal(err)
	}
}

// acknowledge records the owner disclosure, as the enrolment command does.
func (f policyFamilyFixture) acknowledge(t *testing.T) {
	t.Helper()
	f.setRecord(t, func(r *policyFamilyRecord) { r.OwnerDisclosedAt = time.Now().UTC().Format(time.RFC3339) })
}

// TestLoadPolicyFamilyNodeClass derives the class from real store rows. The
// owner class needs the grant's SIGNED owner_managed statement, re-verified
// under the pinned key (review finding 1): the unsigned enrolment-row copy
// alone, a database edit, or a grant that cannot be checked is a team.
func TestLoadPolicyFamilyNodeClass(t *testing.T) {
	unsignedOnly := shapeTeam
	unsignedOnly.ownerManaged = true
	pushLowered := shapeOwner
	pushLowered.ownerManaged = false
	tampered := shapeTeam
	tampered.ownerManaged, tampered.tamperOwner = true, true
	unchecked := shapeOwner
	unchecked.noKeyMaterial = true
	cases := []struct {
		name  string
		shape policyFixtureShape
		want  policyaccept.NodeClass
	}{
		{"not enrolled", policyFixtureShape{}, policyaccept.ClassUnenrolled},
		{"individual tenancy (owner flag ignored)", shapeIndividual, policyaccept.ClassIndividual},
		{"managed, no grant", policyFixtureShape{enrolled: true, tenancy: orgcontract.TenancyManaged, ownerManaged: true}, policyaccept.ClassManagedNoConsent},
		{"managed, expired grant", policyFixtureShape{enrolled: true, tenancy: orgcontract.TenancyManaged, grant: true, consent: managedConsentMode, expired: true, ownerManaged: true, signedOwner: true}, policyaccept.ClassManagedNoConsent},
		{"organization of one (signed and stated)", shapeOwner, policyaccept.ClassOwner},
		{"team: only the unsigned envelope/push copy says owner", unsignedOnly, policyaccept.ClassTeam},
		{"team: the latest push lowered a signed owner grant", pushLowered, policyaccept.ClassTeam},
		{"team: owner_managed added to the stored grant in the database", tampered, policyaccept.ClassTeam},
		{"team: the grant cannot be re-verified (no key material)", unchecked, policyaccept.ClassTeam},
		{"team (no owner signal at all)", shapeTeam, policyaccept.ClassTeam},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPolicyFamilyFixture(t, tc.shape, "")
			n, err := loadPolicyFamilyNode(context.Background(), f.st, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if n.Class != tc.want {
				t.Fatalf("class = %q, want %q", n.Class, tc.want)
			}
		})
	}
}

// TestPolicyFamilyNodeGovernedOnlyFromAVerifiedGrant: the families the grant
// governs (the bound on automatic enforcement) come only from a grant that
// re-verifies.
func TestPolicyFamilyNodeGovernedOnlyFromAVerifiedGrant(t *testing.T) {
	f := newPolicyFamilyFixture(t, withAdmission(shapeTeam), "")
	n, err := loadPolicyFamilyNode(context.Background(), f.st, time.Now())
	if err != nil || !n.Governed["admission.input"] || !n.Governed["node.governance"] {
		t.Fatalf("verified grant: governed=%v err=%v", n.Governed, err)
	}
	unchecked := withAdmission(shapeTeam)
	unchecked.noKeyMaterial = true
	g := newPolicyFamilyFixture(t, unchecked, "")
	n, err = loadPolicyFamilyNode(context.Background(), g.st, time.Now())
	if err != nil || len(n.Governed) != 0 {
		t.Fatalf("unverifiable grant governs %v (err %v)", n.Governed, err)
	}
}

// TestApplyPolicyFamilyChanges pins the list arithmetic: the released keys
// for a released family, the _module_ twins otherwise, other entries and
// their order kept, decline removing from every list, an additive change
// removing nothing.
func TestApplyPolicyFamilyChanges(t *testing.T) {
	base := config.OrgClientPolicyConfig{
		AcceptFamilies:      []string{"node.governance", "node.features"},
		PreauthorizeEnforce: []string{"node.governance"},
	}
	cases := []struct {
		name                     string
		in                       config.OrgClientPolicyConfig
		change                   policyFamilyChange
		acc, pre, accMod, preMod []string
	}{
		{
			"accept with enforce, released family", base,
			policyFamilyChange{Family: "admission.input", Accept: true, Enforce: true},
			[]string{"node.governance", "node.features", "admission.input"},
			[]string{"node.governance", "admission.input"},
			nil, nil,
		},
		{
			"accept without enforce", base,
			policyFamilyChange{Family: "admission.input", Accept: true},
			[]string{"node.governance", "node.features", "admission.input"},
			[]string{"node.governance"},
			nil, nil,
		},
		{
			"accept without enforce drops an existing preauth", base,
			policyFamilyChange{Family: "node.governance", Accept: true},
			[]string{"node.features", "node.governance"},
			[]string{},
			nil, nil,
		},
		{
			"an additive accept without enforce keeps an existing preauth", base,
			policyFamilyChange{Family: "node.governance", Accept: true, Additive: true},
			[]string{"node.governance", "node.features"},
			[]string{"node.governance"},
			nil, nil,
		},
		{
			"an additive accept adds only what is missing", base,
			policyFamilyChange{Family: "node.features", Accept: true, Enforce: true, Additive: true},
			[]string{"node.governance", "node.features"},
			[]string{"node.governance", "node.features"},
			nil, nil,
		},
		{
			"decline removes from both", base,
			policyFamilyChange{Family: "node.governance"},
			[]string{"node.features"},
			[]string{},
			nil, nil,
		},
		{
			"module family goes to the module keys", base,
			policyFamilyChange{Family: "security.scanning", Accept: true, Enforce: true},
			[]string{"node.governance", "node.features"},
			[]string{"node.governance"},
			[]string{"security.scanning"},
			[]string{"security.scanning"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := applyPolicyFamilyChanges(tc.in, []policyFamilyChange{tc.change})
			eq := func(a, b []string) bool { return len(a) == len(b) && (len(a) == 0 || slices.Equal(a, b)) }
			if !eq(got.AcceptFamilies, tc.acc) || !eq(got.PreauthorizeEnforce, tc.pre) ||
				!eq(got.AcceptModuleFamilies, tc.accMod) || !eq(got.PreauthorizeModuleEnforce, tc.preMod) {
				t.Fatalf("got %+v", got)
			}
			if !slices.Equal(base.AcceptFamilies, []string{"node.governance", "node.features"}) {
				t.Fatalf("input aliased: %v", base.AcceptFamilies)
			}
		})
	}
}

// TestWritePolicyFamilyChangesKeepsTheFile writes through config.PatchFile:
// the operator's comment survives, the result loads, a repeat is a no-op.
func TestWritePolicyFamilyChangesKeepsTheFile(t *testing.T) {
	f := newPolicyFamilyFixture(t, policyFixtureShape{}, "\n[org_client.policy]\n# my families\naccept_families = [\"node.governance\"]\n")
	enforce := policyFamilyChange{Family: "admission.input", Accept: true, Enforce: true}
	changed, err := writePolicyFamilyChanges(f.cfgPath, []policyFamilyChange{enforce})
	if err != nil || !changed {
		t.Fatalf("write = %v, %v", changed, err)
	}
	body, _ := os.ReadFile(f.cfgPath)
	for _, want := range []string{"# operator's own comment", "# my families"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("comment %q lost:\n%s", want, body)
		}
	}
	acc, pre := f.lists(t)
	if !slices.Equal(acc, []string{"node.governance", "admission.input"}) || !slices.Equal(pre, []string{"admission.input"}) {
		t.Fatalf("accept=%v preauth=%v", acc, pre)
	}
	changed, err = writePolicyFamilyChanges(f.cfgPath, []policyFamilyChange{enforce})
	if err != nil || changed {
		t.Fatalf("repeat = %v, %v; want a no-op", changed, err)
	}
	if _, err := writePolicyFamilyChanges(f.cfgPath, []policyFamilyChange{{Family: "admission.input"}}); err != nil {
		t.Fatal(err)
	}
	acc, pre = f.lists(t)
	if slices.Contains(acc, "admission.input") || slices.Contains(pre, "admission.input") {
		t.Fatalf("decline left accept=%v preauth=%v", acc, pre)
	}
}

// deliveredUnaccepted is the poll result the operator's node produced: a
// verified admission.input v4 its lists did not accept.
func deliveredUnaccepted(f policyFamilyFixture, family string, version int64) orgclient.PolicyResourcePollResult {
	return orgclient.PolicyResourcePollResult{Family: family, Result: orgclient.PolicyResourceResult{
		Status: orgclient.PRDeliveredUnaccepted, Version: version, RejectCode: orgclient.PRRejectFamilyNotAccepted,
		Family: family, OrgKey: f.orgKey, Generation: f.gen,
	}}
}

// TestAutoAcceptorTable drives the daemon's live half for each class. An
// owner accepts only once told, and pre-authorizes enforcement only for a
// family its verified grant governs (finding 1's defence in depth).
func TestAutoAcceptorTable(t *testing.T) {
	cases := []struct {
		name        string
		shape       policyFixtureShape
		ack         bool
		team        policyaccept.TeamChoice
		declined    bool
		wantAccept  bool
		wantEnforce bool
		wantBy      string
	}{
		{"owner, grant governs the family: accept with enforcement", withAdmission(shapeOwner), true, "", false, true, true, policyDecidedByOwnerAuto},
		{"owner, grant does not govern it: accept without enforcement", shapeOwner, true, "", false, true, false, policyDecidedByOwnerAuto},
		{"owner never told: nothing until answered", withAdmission(shapeOwner), false, "", false, false, false, ""},
		{"owner keeps a decline", withAdmission(shapeOwner), true, "", true, false, false, ""},
		{"owner who chose accept-none", withAdmission(shapeOwner), true, policyaccept.TeamDeclined, false, false, false, ""},
		{"team undecided is not changed", withAdmission(shapeTeam), false, "", false, false, false, ""},
		{"team that answered yes", withAdmission(shapeTeam), false, policyaccept.TeamAcceptPublished, false, true, true, policyDecidedByTeamOnce},
		{"team that answered yes, grant does not govern it", shapeTeam, false, policyaccept.TeamAcceptPublished, false, true, false, policyDecidedByTeamOnce},
		{"team that answered no", withAdmission(shapeTeam), false, policyaccept.TeamDeclined, false, false, false, ""},
		{"unsigned owner flag only: a team, asked", func() policyFixtureShape { s := withAdmission(shapeTeam); s.ownerManaged = true; return s }(), true, "", false, false, false, ""},
		{"individual is never changed", shapeIndividual, false, "", false, false, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPolicyFamilyFixture(t, tc.shape, "")
			now := time.Now()
			f.setRecord(t, func(r *policyFamilyRecord) {
				r.Team = tc.team
				if tc.ack {
					r.OwnerDisclosedAt = now.UTC().Format(time.RFC3339)
				}
				if tc.declined {
					r.recordDecision("admission.input", policyaccept.DecisionDeclined, policyDecidedByOperator, now, false)
				}
			})
			kicks := 0
			a := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, func() { kicks++ }, nil)
			a.observe(context.Background(), deliveredUnaccepted(f, "admission.input", 4))
			acc, pre := f.lists(t)
			if got := slices.Contains(acc, "admission.input"); got != tc.wantAccept {
				t.Fatalf("accepted = %v (accept=%v), want %v", got, acc, tc.wantAccept)
			}
			if got := slices.Contains(pre, "admission.input"); got != tc.wantEnforce {
				t.Fatalf("enforce pre-authorized = %v (preauth=%v), want %v", got, pre, tc.wantEnforce)
			}
			rec := f.record(t)
			if rec.Published["admission.input"].Version != 4 {
				t.Fatalf("published not recorded: %+v", rec.Published)
			}
			if tc.wantAccept {
				if rec.Families["admission.input"].By != tc.wantBy || kicks != 1 {
					t.Fatalf("record %+v, kicks %d", rec.Families, kicks)
				}
			} else if kicks != 0 {
				t.Fatalf("kicked without a write")
			}
		})
	}
}

// TestAutoAcceptorRespectsAHandRemoval: after an automatic accept, an owner
// who removes the family by hand is not overridden by the next delivery.
func TestAutoAcceptorRespectsAHandRemoval(t *testing.T) {
	f := newPolicyFamilyFixture(t, withAdmission(shapeOwner), "")
	f.acknowledge(t)
	a := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, nil, nil)
	a.observe(context.Background(), deliveredUnaccepted(f, "admission.input", 4))
	if acc, _ := f.lists(t); !slices.Contains(acc, "admission.input") {
		t.Fatalf("not accepted: %v", acc)
	}
	if _, err := writePolicyFamilyChanges(f.cfgPath, []policyFamilyChange{{Family: "admission.input"}}); err != nil {
		t.Fatal(err)
	}
	a2 := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, nil, nil)
	a2.observe(context.Background(), deliveredUnaccepted(f, "admission.input", 5))
	if acc, _ := f.lists(t); slices.Contains(acc, "admission.input") {
		t.Fatalf("a hand removal was overridden: %v", acc)
	}
}

// TestAutoAcceptorInertNotPreauthorized: an owner whose family is accepted
// (by an earlier automatic accept) without pre-authorization gains it when
// the grant governs the family and an enforce-mode body installs inert.
func TestAutoAcceptorInertNotPreauthorized(t *testing.T) {
	f := newPolicyFamilyFixture(t, withAdmission(shapeOwner), "\n[org_client.policy]\naccept_families = [\"admission.input\"]\n")
	f.acknowledge(t)
	a := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, nil, nil)
	a.observe(context.Background(), orgclient.PolicyResourcePollResult{Family: "admission.input", Result: orgclient.PolicyResourceResult{
		Status: orgclient.PRAppliedInert, InertReason: "not_preauthorized", Version: 4,
		Family: "admission.input", OrgKey: f.orgKey, Generation: f.gen,
	}})
	if _, pre := f.lists(t); !slices.Contains(pre, "admission.input") {
		t.Fatalf("preauthorize_enforce = %v", pre)
	}
	if d := f.record(t).Families["admission.input"]; !d.WasListed {
		t.Fatalf("a family already listed by hand was not marked kept-on-leave: %+v", d)
	}
}

// runPolicyCmd runs the real cobra command tree against f's config.
func runPolicyCmd(t *testing.T, f policyFamilyFixture, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := newOrgPolicyCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append(args, "--config", f.cfgPath))
	err := cmd.ExecuteContext(context.Background())
	return out.String(), err
}

// TestDecidePolicyFamilyCLI runs the real cobra commands against a temp
// HOME: accept --enforce, list, decline.
func TestDecidePolicyFamilyCLI(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := newPolicyFamilyFixture(t, shapeTeam, "")
	run := func(args ...string) string {
		t.Helper()
		out, err := runPolicyCmd(t, f, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	out := run("accept", "admission.input", "--enforce")
	if !strings.Contains(out, "Updated [org_client.policy]") {
		t.Fatalf("accept output:\n%s", out)
	}
	acc, pre := f.lists(t)
	if !slices.Contains(acc, "admission.input") || !slices.Contains(pre, "admission.input") {
		t.Fatalf("accept=%v preauth=%v", acc, pre)
	}
	if d := f.record(t).Families["admission.input"]; d.Decision != policyaccept.DecisionAcceptedEnforce || d.By != policyDecidedByOperator {
		t.Fatalf("record = %+v", d)
	}
	out = run("list")
	if !strings.Contains(out, "admission.input") || !strings.Contains(out, "accepted, enforce allowed") {
		t.Fatalf("list output:\n%s", out)
	}
	run("decline", "admission.input")
	if acc, _ := f.lists(t); slices.Contains(acc, "admission.input") {
		t.Fatalf("decline left %v", acc)
	}
	out = run("accept", "--published")
	if !strings.Contains(out, "every family your organization publishes") {
		t.Fatalf("accept --published output:\n%s", out)
	}
	if rec := f.record(t); rec.Team != policyaccept.TeamAcceptPublished {
		t.Fatalf("team = %q", rec.Team)
	}
}

// TestDecidePolicyFamilyRefusals: unknown family / action are request errors.
func TestDecidePolicyFamilyRefusals(t *testing.T) {
	f := newPolicyFamilyFixture(t, shapeTeam, "")
	for _, req := range []dashapi.PolicyFamilyRequest{
		{Action: "accept", Family: "not.a.family"},
		{Action: "maybe", Family: "admission.input"},
		{Action: "accept", Family: "admission.input", Published: true},
		{Action: "accept", Published: true, RemoveAutoAccepted: true},
		{Action: "decline", Family: "admission.input", RemoveAutoAccepted: true},
	} {
		if _, err := decidePolicyFamily(context.Background(), f.env(), req, policyDecidedByOperator); !errors.Is(err, errPolicyFamilyRequest) {
			t.Fatalf("%+v: want a request error, got %v", req, err)
		}
	}
	u := newPolicyFamilyFixture(t, policyFixtureShape{}, "")
	if _, err := decidePolicyFamily(context.Background(), u.env(), dashapi.PolicyFamilyRequest{Action: "accept", Published: true}, policyDecidedByOperator); err == nil {
		t.Fatal("--published on an unenrolled node: want an error")
	}
}

// TestPolicyStatusRemedyNamesFamilyAndCommand: a published family not
// accepted here gets the exact command and the two config keys.
func TestPolicyStatusRemedyNamesFamilyAndCommand(t *testing.T) {
	f := newPolicyFamilyFixture(t, shapeTeam, "")
	f.setRecord(t, func(r *policyFamilyRecord) {
		r.Published = map[string]policyFamilyPublished{"admission.input": {Version: 4}}
	})
	st, err := buildPolicyFamiliesStatus(context.Background(), f.env())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Join(orgStatusPolicyLines(st), "\n")
	for _, want := range []string{
		"observer org policy accept admission.input --enforce",
		`"admission.input" to accept_families and to preauthorize_enforce`,
		"Not answered yet",
	} {
		if !strings.Contains(lines, want) {
			t.Fatalf("status lines lack %q:\n%s", want, lines)
		}
	}
	var row dashapi.PolicyFamilyRow
	for _, r := range st.Families {
		if r.Family == "admission.input" {
			row = r
		}
	}
	if !row.Published || row.PublishedVersion != 4 || row.Pending != string(policyaccept.ActionAsk) {
		t.Fatalf("row = %+v", row)
	}
}

// TestReconcileManagedPolicySkipsDeclined: the T-354 start-time backfill does
// not re-add a family the operator declined for this enrolment.
func TestReconcileManagedPolicySkipsDeclined(t *testing.T) {
	f := newPolicyFamilyFixture(t, shapeTeam, "")
	declined := govern.ManagedGovernedFamilies(govern.ManagedEnrolmentAuthoritySet())
	f.setRecord(t, func(r *policyFamilyRecord) {
		for _, fam := range declined {
			r.recordDecision(fam, policyaccept.DecisionDeclined, policyDecidedByOperator, time.Now(), false)
		}
	})
	reconcileManagedPolicyAtStart(context.Background(), f.cfgPath, &bytes.Buffer{})
	acc, _ := f.lists(t)
	for _, fam := range declined {
		if slices.Contains(acc, fam) {
			t.Fatalf("declined %s was backfilled: %v", fam, acc)
		}
	}
}

// TestAutoAcceptorReevaluatesAfterTheOwnerFlagArrives: a signed owner grant
// on a machine whose latest unsigned statement said "not the owner" is a
// team at the first delivery (nothing written); when a later push restates
// the owner, the next delivery of the SAME version is accepted without a
// daemon restart. The unsigned statement can lower, never raise on its own.
func TestAutoAcceptorReevaluatesAfterTheOwnerFlagArrives(t *testing.T) {
	shape := withAdmission(shapeOwner)
	shape.ownerManaged = false
	f := newPolicyFamilyFixture(t, shape, "")
	f.acknowledge(t)
	a := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, nil, nil)
	a.observe(context.Background(), deliveredUnaccepted(f, "admission.input", 4))
	if acc, _ := f.lists(t); slices.Contains(acc, "admission.input") {
		t.Fatalf("a team machine was changed: %v", acc)
	}
	enr, err := f.st.LoadEnrolment(context.Background())
	if err != nil || enr == nil {
		t.Fatalf("enrolment: %v", err)
	}
	if _, err := f.st.SetEnrolmentOwnerManaged(context.Background(), enr.OrgID, true); err != nil {
		t.Fatal(err)
	}
	a.observe(context.Background(), deliveredUnaccepted(f, "admission.input", 4))
	acc, pre := f.lists(t)
	if !slices.Contains(acc, "admission.input") || !slices.Contains(pre, "admission.input") {
		t.Fatalf("after the owner flag: accept=%v preauth=%v", acc, pre)
	}
}

// TestReleaseOnLeave (review finding 2): leaving removes the families this
// machine accepted automatically for the enrolment, keeps what the operator
// accepted and what was listed before, and keeps the organization's
// declines for a later re-enrolment.
func TestReleaseOnLeave(t *testing.T) {
	f := newPolicyFamilyFixture(t, withAdmission(shapeOwner), "\n[org_client.policy]\naccept_families = [\"tools.mcp_access\"]\n")
	f.acknowledge(t)
	a := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, nil, nil)
	for _, fam := range []string{"admission.input", "tools.mcp_access"} {
		a.observe(context.Background(), deliveredUnaccepted(f, fam, 4))
	}
	if _, err := decidePolicyFamily(context.Background(), f.env(), dashapi.PolicyFamilyRequest{Action: "accept", Family: "gateway.providers"}, policyDecidedByOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := decidePolicyFamily(context.Background(), f.env(), dashapi.PolicyFamilyRequest{Action: "decline", Family: "egress.routing_guardrail"}, policyDecidedByOperator); err != nil {
		t.Fatal(err)
	}
	if acc, _ := f.lists(t); !slices.Contains(acc, "admission.input") {
		t.Fatalf("setup: admission.input not accepted: %v", acc)
	}
	released, err := releasePolicyFamiliesAfterLeave(f.cfgPath, f.cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(released, []string{"admission.input"}) {
		t.Fatalf("released = %v, want [admission.input]", released)
	}
	acc, pre := f.lists(t)
	if slices.Contains(acc, "admission.input") || slices.Contains(pre, "admission.input") {
		t.Fatalf("the automatic accept outlived the enrolment: accept=%v preauth=%v", acc, pre)
	}
	for _, kept := range []string{"tools.mcp_access", "gateway.providers"} {
		if !slices.Contains(acc, kept) {
			t.Fatalf("%s (listed before, or the operator's) was removed: %v", kept, acc)
		}
	}
	// A re-enrolment into the same organization (a new generation) keeps
	// the decline (finding 3c) and starts everything else fresh.
	gen, err := f.st.BumpEnrolmentGeneration(context.Background(), f.orgKey, false)
	if err != nil {
		t.Fatal(err)
	}
	f.gen = gen
	rec := f.record(t)
	if rec.Families["egress.routing_guardrail"].Decision != policyaccept.DecisionDeclined {
		t.Fatalf("the decline did not survive re-enrolment: %+v", rec.Families)
	}
	if _, ok := rec.Families["admission.input"]; ok || rec.OwnerDisclosedAt != "" {
		t.Fatalf("the ended enrolment's record leaked: %+v", rec)
	}
	// Accepting the family clears the kept decline (the user clears it).
	if _, err := decidePolicyFamily(context.Background(), f.env(), dashapi.PolicyFamilyRequest{Action: "accept", Family: "egress.routing_guardrail"}, policyDecidedByOperator); err != nil {
		t.Fatal(err)
	}
	file, err := readPolicyFamilyFile(policyFamilyRecordPath(f.cfg))
	if err != nil || len(file.OrgDeclines[policyTestOrgID]) != 0 {
		t.Fatalf("org declines = %+v (err %v)", file.OrgDeclines, err)
	}
}

// TestReleaseOnTombstoneAndNewEnrolment: an enrolment that ends without a
// leave (a server tombstone) is noticed by the daemon's next poll result,
// which releases the automatic accepts; a family the lists still carry with
// no decision for the current enrolment is asked about again, not taken as
// accepted (finding 2).
func TestReleaseOnTombstoneAndNewEnrolment(t *testing.T) {
	f := newPolicyFamilyFixture(t, withAdmission(shapeTeam), "")
	f.setRecord(t, func(r *policyFamilyRecord) { r.Team = policyaccept.TeamAcceptPublished })
	kicks := 0
	a := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, func() { kicks++ }, nil)
	a.observe(context.Background(), deliveredUnaccepted(f, "admission.input", 4))
	if acc, _ := f.lists(t); !slices.Contains(acc, "admission.input") {
		t.Fatalf("setup: %v", acc)
	}
	if _, err := f.st.BumpEnrolmentGeneration(context.Background(), f.orgKey, true); err != nil {
		t.Fatal(err)
	}
	kicks = 0
	a.observe(context.Background(), orgclient.PolicyResourcePollResult{Family: "admission.input", Err: errors.New("not enrolled")})
	if acc, _ := f.lists(t); slices.Contains(acc, "admission.input") {
		t.Fatalf("a tombstoned enrolment's automatic accept was kept: %v", acc)
	}
	if kicks != 1 {
		t.Fatalf("kicks = %d, want 1", kicks)
	}

	// A new enrolment: a family the lists carry by hand with no decision
	// recorded for it is asked about again.
	g := newPolicyFamilyFixture(t, shapeTeam, "\n[org_client.policy]\naccept_families = [\"admission.input\"]\npreauthorize_enforce = [\"admission.input\"]\n")
	g.setRecord(t, func(r *policyFamilyRecord) {
		r.Published = map[string]policyFamilyPublished{"admission.input": {Version: 2}}
	})
	st, err := buildPolicyFamiliesStatus(context.Background(), g.env())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range st.Families {
		if r.Family == "admission.input" && r.Pending != string(policyaccept.ActionAsk) {
			t.Fatalf("a leftover family was taken as accepted: %+v", r)
		}
	}
}

// TestUnreadableRecordFailsClosed (finding 3a): a corrupt record turns off
// every automatic accept, refuses decisions with the repair command, is
// reported by the status, and `observer org policy repair` sets it aside.
func TestUnreadableRecordFailsClosed(t *testing.T) {
	f := newPolicyFamilyFixture(t, withAdmission(shapeOwner), "")
	f.acknowledge(t)
	recPath := policyFamilyRecordPath(f.cfg)
	if err := os.WriteFile(recPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, nil, nil)
	a.observe(context.Background(), deliveredUnaccepted(f, "admission.input", 4))
	if acc, _ := f.lists(t); slices.Contains(acc, "admission.input") {
		t.Fatalf("accepted over an unreadable record: %v", acc)
	}
	_, err := decidePolicyFamily(context.Background(), f.env(), dashapi.PolicyFamilyRequest{Action: "decline", Family: "admission.input"}, policyDecidedByOperator)
	if err == nil || !strings.Contains(err.Error(), policyFamilyRepairCommand) {
		t.Fatalf("decide over an unreadable record: %v", err)
	}
	if body, _ := os.ReadFile(recPath); string(body) != "{not json" {
		t.Fatalf("the unreadable record was overwritten: %q", body)
	}
	st, err := buildPolicyFamiliesStatus(context.Background(), f.env())
	if err != nil {
		t.Fatal(err)
	}
	if st.RecordError == "" || st.RepairCommand != policyFamilyRepairCommand || st.OwnerDisclosure {
		t.Fatalf("status = %+v", st)
	}
	for _, r := range st.Families {
		if r.Pending != string(policyaccept.ActionNone) {
			t.Fatalf("pending %q over an unreadable record: %+v", r.Pending, r)
		}
	}
	if !strings.Contains(strings.Join(orgStatusPolicyLines(st), "\n"), policyFamilyRepairCommand) {
		t.Fatal("org status does not name the repair command")
	}
	if declined, err := declinedPolicyFamilies(context.Background(), f.st, f.cfg); err == nil {
		t.Fatalf("declinedPolicyFamilies over an unreadable record: %v, nil", declined)
	}
	out, err := runPolicyCmd(t, f, "repair")
	if err != nil || !strings.Contains(out, ".corrupt-") {
		t.Fatalf("repair: %v\n%s", err, out)
	}
	if _, err := decidePolicyFamily(context.Background(), f.env(), dashapi.PolicyFamilyRequest{Action: "decline", Family: "admission.input"}, policyDecidedByOperator); err != nil {
		t.Fatalf("decide after repair: %v", err)
	}
	out, err = runPolicyCmd(t, f, "repair")
	if err != nil || !strings.Contains(out, "nothing to repair") {
		t.Fatalf("repair of a healthy record: %v\n%s", err, out)
	}
}

// TestPolicyFamilyLockSerializesProcesses (finding 3b): a decision waits for
// another holder of the cross-process lock and then reads the record fresh,
// so concurrent writers never lose one another's declines.
func TestPolicyFamilyLockSerializesProcesses(t *testing.T) {
	f := newPolicyFamilyFixture(t, shapeTeam, "")
	release, err := acquirePolicyFamilyFileLock(filepath.Dir(policyFamilyRecordPath(f.cfg)))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := decidePolicyFamily(context.Background(), f.env(), dashapi.PolicyFamilyRequest{Action: "decline", Family: "admission.input"}, policyDecidedByOperator)
		done <- err
	}()
	select {
	case err := <-done:
		release()
		t.Fatalf("decide did not wait for the lock holder (err %v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Concurrent declines of different families all land. The families come
	// from this build's own list: an edition compiles some out (the minimal
	// edition has no tools.mcp_access), and deciding one it does not accept
	// is refused before the lock is ever taken (L-459).
	var fams []string
	for _, fam := range []string{"egress.routing_guardrail", "gateway.providers", "tools.mcp_access", "node.features"} {
		if slices.Contains(acceptablePolicyFamilies(), fam) {
			fams = append(fams, fam)
		}
	}
	if len(fams) < 2 {
		t.Fatalf("this build accepts too few of the test's families to race: %v (accepts %v)", fams, acceptablePolicyFamilies())
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(fams))
	for _, fam := range fams {
		wg.Add(1)
		go func(fam string) {
			defer wg.Done()
			_, err := decidePolicyFamily(context.Background(), f.env(), dashapi.PolicyFamilyRequest{Action: "decline", Family: fam}, policyDecidedByOperator)
			errs <- err
		}(fam)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	rec := f.record(t)
	for _, fam := range append(fams, "admission.input") {
		if rec.Families[fam].Decision != policyaccept.DecisionDeclined {
			t.Fatalf("decline of %s was lost: %+v", fam, rec.Families)
		}
	}
}

// TestDeclinePublishedRemovesAutoAccepted (finding 4): decline --published
// offers, and with --remove-accepted performs, the removal of the families
// the one-time yes accepted.
func TestDeclinePublishedRemovesAutoAccepted(t *testing.T) {
	f := newPolicyFamilyFixture(t, withAdmission(shapeTeam), "")
	f.setRecord(t, func(r *policyFamilyRecord) { r.Team = policyaccept.TeamAcceptPublished })
	a := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, nil, nil)
	a.observe(context.Background(), deliveredUnaccepted(f, "admission.input", 4))
	if acc, _ := f.lists(t); !slices.Contains(acc, "admission.input") {
		t.Fatalf("setup: %v", acc)
	}
	out, err := runPolicyCmd(t, f, "decline", "--published")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "decline --published --remove-accepted") || !strings.Contains(out, "admission.input") {
		t.Fatalf("decline --published did not offer the removal:\n%s", out)
	}
	if acc, _ := f.lists(t); !slices.Contains(acc, "admission.input") {
		t.Fatalf("decline --published removed without the flag: %v", acc)
	}
	if _, err := runPolicyCmd(t, f, "decline", "--published", "--remove-accepted"); err != nil {
		t.Fatal(err)
	}
	if acc, _ := f.lists(t); slices.Contains(acc, "admission.input") {
		t.Fatalf("--remove-accepted kept %v", acc)
	}
	// And the next delivery does not put it back.
	a2 := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, nil, nil)
	a2.observe(context.Background(), deliveredUnaccepted(f, "admission.input", 5))
	if acc, _ := f.lists(t); slices.Contains(acc, "admission.input") {
		t.Fatalf("re-added after the withdrawal: %v", acc)
	}
}

// TestOwnerDisclosureOnUpgrade (nit 8): an owner machine that was never told
// shows a one-time disclosure in `observer org status` and the dashboard
// status, applies nothing until answered, and the disclosure goes once
// answered. The enrolment command's own notice counts as telling.
func TestOwnerDisclosureOnUpgrade(t *testing.T) {
	f := newPolicyFamilyFixture(t, withAdmission(shapeOwner), "")
	a := newPolicyFamilyAutoAcceptor(f.cfg, f.cfgPath, f.st, nil, nil)
	a.observe(context.Background(), deliveredUnaccepted(f, "admission.input", 4))
	if acc, _ := f.lists(t); slices.Contains(acc, "admission.input") {
		t.Fatalf("applied silently: %v", acc)
	}
	st, err := buildPolicyFamiliesStatus(context.Background(), f.env())
	if err != nil {
		t.Fatal(err)
	}
	if !st.OwnerDisclosure {
		t.Fatalf("no disclosure: %+v", st)
	}
	if lines := strings.Join(orgStatusPolicyLines(st), "\n"); !strings.Contains(lines, "observer org policy accept --published") {
		t.Fatalf("org status lacks the disclosure:\n%s", lines)
	}
	if _, err := decidePolicyFamily(context.Background(), f.env(), dashapi.PolicyFamilyRequest{Action: "accept", Published: true}, policyDecidedByOperator); err != nil {
		t.Fatal(err)
	}
	acc, pre := f.lists(t)
	if !slices.Contains(acc, "admission.input") || !slices.Contains(pre, "admission.input") {
		t.Fatalf("accept --published did not accept: accept=%v preauth=%v", acc, pre)
	}
	if d := f.record(t).Families["admission.input"]; d.By != policyDecidedByOwnerAuto {
		t.Fatalf("record = %+v", d)
	}
	st, _ = buildPolicyFamiliesStatus(context.Background(), f.env())
	if st.OwnerDisclosure {
		t.Fatal("the disclosure is still shown after the answer")
	}

	g := newPolicyFamilyFixture(t, withAdmission(shapeOwner), "")
	if err := recordOwnerDisclosure(context.Background(), g.env()); err != nil {
		t.Fatal(err)
	}
	st, _ = buildPolicyFamiliesStatus(context.Background(), g.env())
	if st.OwnerDisclosure {
		t.Fatal("told at enrolment, yet disclosed again")
	}
}
