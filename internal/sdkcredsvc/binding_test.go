package sdkcredsvc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// TestSignInForBindsTheKeyToTheApp: the app a sign-in names travels to the
// organization in the mint request's service, and the app the organization
// bound the key to is kept in the key's description (finding AE-2).
func TestSignInForBindsTheKeyToTheApp(t *testing.T) {
	s := newSvc(t)
	m := &fakeMinter{minted: orgcontract.SDKCredentialMinted{
		CredID: "c1", KeyID: "ik_abc", Credential: secret, OrgID: "o1", Service: "checkout",
		GatewayURL: "https://gw.example.com",
	}}
	st, err := s.SignInFor(context.Background(), m, SignInInput{App: "checkout"})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.mintReq) != 1 || m.mintReq[0].Service != "checkout" {
		t.Fatalf("mint request = %+v, want service checkout", m.mintReq)
	}
	if st.BoundService != "checkout" || s.Status().BoundService != "checkout" {
		t.Fatalf("bound service = %q / %q, want checkout", st.BoundService, s.Status().BoundService)
	}
	raw, _ := json.Marshal(st)
	if !strings.Contains(string(raw), `"bound_service":"checkout"`) {
		t.Fatalf("status json = %s", raw)
	}

	// A plain SignIn names no app: an unbound key, as before.
	m2 := &fakeMinter{minted: orgcontract.SDKCredentialMinted{KeyID: "ik_def", Credential: "ik_def.v2", GatewayURL: "https://gw.example.com"}}
	st, err = s.SignIn(context.Background(), m2)
	if err != nil {
		t.Fatal(err)
	}
	if m2.mintReq[0].Service != "" || st.BoundService != "" {
		t.Fatalf("plain sign-in: request %+v, bound %q", m2.mintReq[0], st.BoundService)
	}
}

// TestDiscoveryCarriesTheBoundApp: the Settings card reads the key's app
// from the discovery body (additive; the SDKs do not read it).
func TestDiscoveryCarriesTheBoundApp(t *testing.T) {
	s := newSvc(t)
	m := &fakeMinter{minted: orgcontract.SDKCredentialMinted{KeyID: "ik_abc", Credential: secret, Service: "checkout", GatewayURL: "https://gw.example.com"}}
	st, err := s.SignInFor(context.Background(), m, SignInInput{App: "checkout"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Observability.Enabled = true
	d := BuildDiscovery(cfg, st, "http://127.0.0.1:8081")
	if d.Online.BoundService != "checkout" {
		t.Fatalf("online.bound_service = %q", d.Online.BoundService)
	}
}

// TestSignInAppTable is one case per row of signInAppRules.
func TestSignInAppTable(t *testing.T) {
	boundHeld := Meta{KeyID: "ik_a", BoundService: "checkout"}
	adminHeld := Meta{KeyID: "ik_b", BoundService: "billing", Origin: KeyOriginAdminIssued}
	cases := []struct {
		name  string
		names []string
		given bool
		held  Meta
		want  string
		err   error
	}{
		{"two apps named", []string{"checkout", "billing"}, true, Meta{}, "", ErrOneAppPerKey},
		{"two apps in one comma list", []string{"checkout, billing"}, true, Meta{}, "", ErrOneAppPerKey},
		{"one app named twice in two spellings", []string{"Checkout", " checkout "}, true, Meta{}, "checkout", nil},
		{"one app named", []string{"Checkout"}, true, boundHeld, "checkout", nil},
		{"an empty name asks for no app", []string{""}, true, boundHeld, "", nil},
		{"nothing given keeps the held sign-in key's app", nil, false, boundHeld, "checkout", nil},
		{"nothing given and the held key is an admin's", nil, false, adminHeld, "", nil},
		{"nothing given and nothing held", nil, false, Meta{}, "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := SignInApp(c.names, c.given, c.held)
			if !errors.Is(err, c.err) || got != c.want {
				t.Fatalf("SignInApp(%q, %v) = %q, %v; want %q, %v", c.names, c.given, got, err, c.want, c.err)
			}
		})
	}
	if _, err := SignInApp([]string{strings.Repeat("a", 201)}, true, Meta{}); err == nil {
		t.Fatal("an app name over 200 characters is refused before the mint")
	}
}

// TestSignInNotesTable is one case per row of signInNoteRules: a key bound
// to an app says so; an unbound key says what will not work and exactly how
// to fix it, since this machine cannot see the organization's binding mode.
func TestSignInNotesTable(t *testing.T) {
	org := OrgDashboard{OrgID: "o1", Base: "https://acme.superbased.app"}
	bound := Status{SignedIn: true, Meta: Meta{KeyID: "ik_a", BoundService: "checkout"}}
	unbound := Status{SignedIn: true, Meta: Meta{KeyID: "ik_a"}}
	cases := []struct {
		name    string
		asked   string
		st      Status
		org     OrgDashboard
		want    []string
		notWant []string
	}{
		{"bound", "checkout", bound, org, []string{`bound to the app "checkout"`, "another app on this machine needs its own key"}, []string{"key_not_bound"}},
		{"asked but the organization bound nothing", "checkout", unbound, org, []string{`asked for a key bound to "checkout"`, "key_not_bound", "observer sdk sign-in --app"}, nil},
		{"unbound, dashboard known", "", unbound, org, []string{
			"not bound to an app", "key_not_bound", "observer sdk sign-in --app <your app's service.name>",
			"Settings > Apps & SDKs", "https://acme.superbased.app/settings?section=apps-sdks#sdk-unbound-keys",
			"cannot see",
		}, nil},
		{"unbound, no dashboard address", "", unbound, OrgDashboard{}, []string{"observer sdk sign-in --app", "Settings > Apps & SDKs"}, []string{"https://"}},
		{"not signed in", "", Status{}, org, nil, []string{"bound"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := strings.Join(SignInNotes(c.asked, c.st, c.org), "\n")
			if c.want == nil && got != "" {
				t.Fatalf("notes = %q, want none", got)
			}
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("notes lack %q:\n%s", w, got)
				}
			}
			for _, w := range c.notWant {
				if strings.Contains(got, w) {
					t.Errorf("notes carry %q:\n%s", w, got)
				}
			}
			if strings.Contains(got, "\u2014") {
				t.Error("no em dashes in user copy")
			}
		})
	}
}

// TestSignInAsIsTheOneSignInPath: the CLI and the dashboard sign in through
// SignInAs, which resolves the app, mints a key bound to it and says what
// the key can do; two apps are refused before anything is minted.
func TestSignInAsIsTheOneSignInPath(t *testing.T) {
	s := newSvc(t)
	org := OrgDashboard{OrgID: "o1", Base: "https://acme.superbased.app"}
	m := &fakeMinter{minted: orgcontract.SDKCredentialMinted{KeyID: "ik_a", Credential: secret, Service: "checkout", GatewayURL: "https://gw.example.com"}}
	res, err := s.SignInAs(context.Background(), m, SignInRequest{Apps: []string{" Checkout "}, AppGiven: true}, org)
	if err != nil {
		t.Fatal(err)
	}
	if m.mintReq[0].Service != "checkout" || res.App != "checkout" || res.Status.BoundService != "checkout" || len(res.Notes) != 1 {
		t.Fatalf("result = %+v, request = %+v", res, m.mintReq)
	}

	// A renewal that names nothing keeps the app.
	m.minted.KeyID = "ik_b"
	if _, err := s.SignInAs(context.Background(), m, SignInRequest{}, org); err != nil {
		t.Fatal(err)
	}
	if m.mintReq[1].Service != "checkout" || m.mintReq[1].KeyID != "ik_a" {
		t.Fatalf("renewal request = %+v", m.mintReq[1])
	}

	// Two apps: refused, nothing minted.
	_, err = s.SignInAs(context.Background(), m, SignInRequest{Apps: []string{"a", "b"}, AppGiven: true}, org)
	if !errors.Is(err, ErrOneAppPerKey) || len(m.mintReq) != 2 {
		t.Fatalf("two apps: err %v, %d mints", err, len(m.mintReq))
	}

	// No app on purpose: an unbound key and the guidance.
	m.minted.Service = ""
	res, err = s.SignInAs(context.Background(), m, SignInRequest{Apps: []string{""}, AppGiven: true}, org)
	if err != nil {
		t.Fatal(err)
	}
	if m.mintReq[2].Service != "" || res.Status.BoundService != "" || !strings.Contains(strings.Join(res.Notes, " "), "observer sdk sign-in --app") {
		t.Fatalf("unbound result = %+v", res)
	}
}
