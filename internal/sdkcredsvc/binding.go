package sdkcredsvc

import (
	"context"
	"errors"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// binding.go: the app a member's own SDK key is bound to (AI Apps
// governance seam, docs/plans/ai-apps-seam-build-contract-2026-12-02.md
// section 2.1; finding AE-2). The organization binds a key to one app when
// the mint names it (orgcontract.SDKCredentialRequest.Service, decision D3:
// any member may bind their own key). An organization in the require
// binding mode refuses an unbound key's admission checks with key_not_bound
// (decision D4), and every organization refuses an unbound key's policy
// pull, state report and budget lease. The machine cannot read the
// organization's binding mode (only admins can, on the org dashboard), so a
// sign-in that ends with an unbound key always says what may not work and
// how to fix it.
//
// One key per app: a machine holds one SDK key, and the organization's
// gateway refuses a bound key's traces, logs and metrics for any other
// service. So a sign-in names at most one app (SignInApp refuses two).
//
// Pure: no I/O beyond the Service's own SignIn.

// SignInInput is what a sign-in asks of the organization beyond the key.
type SignInInput struct {
	// App is the app the new key is bound to: the service.name its SDK
	// sends. "" asks for a key bound to no app.
	App string
}

// ErrOneAppPerKey refuses a sign-in that names more than one app.
var ErrOneAppPerKey = errors.New("name one app: this machine holds one SDK key, a key is bound to one app, and the organization refuses a bound key's data for any other app; give each other app its own key (run `superbased-sdk setup` in that app, or ask an admin for a key bound to it and set it as the app's SUPERBASED_API_KEY)")

// maxAppLen bounds an app name, the organization's own limit.
const maxAppLen = 200

// ErrAppTooLong refuses an app name the organization would refuse.
var ErrAppTooLong = errors.New("the app name is longer than 200 characters; use the app's service.name")

// signInAppFacts are the inputs of the signInAppRules table.
type signInAppFacts struct {
	apps  []string // distinct canonical names given
	given bool     // the developer answered (a flag, a prompt answer, a form field)
	held  Meta     // the key this machine holds (zero when none)
}

// signInAppRules decides the app a sign-in binds its key to, walked
// top-down; the first row that applies answers. One test case per row
// (TestSignInAppTable).
var signInAppRules = []struct {
	name    string
	applies func(f signInAppFacts) bool
	answer  func(f signInAppFacts) (string, error)
}{
	{"more than one app named", func(f signInAppFacts) bool { return f.given && len(f.apps) > 1 },
		func(signInAppFacts) (string, error) { return "", ErrOneAppPerKey }},
	{"one app named", func(f signInAppFacts) bool { return f.given && len(f.apps) == 1 },
		func(f signInAppFacts) (string, error) { return f.apps[0], nil }},
	// An empty answer that was given on purpose (`--app ''`, a cleared form
	// field) asks for a key bound to no app.
	{"no app named on purpose", func(f signInAppFacts) bool { return f.given },
		func(signInAppFacts) (string, error) { return "", nil }},
	// A renewal keeps the app of the member's own key this machine holds, so
	// signing in again never quietly unbinds it. An admin-issued key's app is
	// the admin's, never carried onto the member's own key.
	{"nothing named: keep the held sign-in key's app", func(f signInAppFacts) bool {
		return !f.held.AdminIssued() && f.held.BoundService != ""
	}, func(f signInAppFacts) (string, error) { return f.held.BoundService, nil }},
	{"nothing named, nothing to keep", func(signInAppFacts) bool { return true },
		func(signInAppFacts) (string, error) { return "", nil }},
}

// SignInApp resolves the app a sign-in binds its key to. names are what the
// developer gave (repeated flags, a prompt answer or a form field; each may
// be a comma list); given says whether they gave anything at all, so an
// explicit empty answer (no app) differs from no answer (keep the app of
// the key held). Names are compared in the organization's canonical
// spelling (trimmed, lower case). More than one distinct app is
// ErrOneAppPerKey.
func SignInApp(names []string, given bool, held Meta) (string, error) {
	f := signInAppFacts{given: given, held: held}
	for _, n := range names {
		for _, part := range strings.Split(n, ",") {
			c := orgcontract.CanonicalSDKService(part)
			if c == "" || contains(f.apps, c) {
				continue
			}
			if len(c) > maxAppLen {
				return "", ErrAppTooLong
			}
			f.apps = append(f.apps, c)
		}
	}
	for _, r := range signInAppRules {
		if r.applies(f) {
			return r.answer(f)
		}
	}
	return "", nil
}

func contains(set []string, s string) bool {
	for _, v := range set {
		if v == s {
			return true
		}
	}
	return false
}

// HeldMeta is the description of the key this machine holds (zero when
// none), for SignInApp's carry-over of a renewal.
func (s Service) HeldMeta() Meta {
	m, _ := s.heldMeta()
	return m
}

// SignInFor mints the member's SDK key bound to in.App ("" = no app) and
// stores it, as SignIn does.
func (s Service) SignInFor(ctx context.Context, m Minter, in SignInInput) (Status, error) {
	return s.signIn(ctx, m, orgcontract.CanonicalSDKService(in.App))
}

// SignInRequest is what a person asked of a sign-in about the key's app.
type SignInRequest struct {
	// Apps are the app names given: repeated --app flags, a prompt answer or
	// the dashboard's field; each may be a comma list.
	Apps []string
	// AppGiven says whether an app was given at all. An empty answer given
	// on purpose asks for a key bound to no app; nothing given keeps the app
	// of the sign-in key this machine holds.
	AppGiven bool
}

// SignInResult is what a sign-in did.
type SignInResult struct {
	// Status is the key now held.
	Status Status `json:"status"`
	// App is the app the sign-in asked the organization to bind the key to
	// ("" = none); Status.BoundService is what the organization bound.
	App string `json:"app"`
	// Notes are the plain lines about the key's app (SignInNotes).
	Notes []string `json:"notes"`
}

// SignInAs is the one sign-in path of `observer sdk sign-in` and the
// machine dashboard's Settings card: it resolves the app (SignInApp, which
// refuses two apps before anything is minted), mints and stores a key bound
// to it (SignInFor), and says what the key can do (SignInNotes, with org's
// dashboard address in the fix when known).
func (s Service) SignInAs(ctx context.Context, m Minter, req SignInRequest, org OrgDashboard) (SignInResult, error) {
	app, err := SignInApp(req.Apps, req.AppGiven, s.HeldMeta())
	if err != nil {
		return SignInResult{}, err
	}
	st, err := s.SignInFor(ctx, m, SignInInput{App: app})
	if err != nil {
		return SignInResult{}, err
	}
	return SignInResult{Status: st, App: app, Notes: SignInNotes(app, st, org)}, nil
}

// unboundKeysPath is the org dashboard's unbound keys table (Settings > Apps
// & SDKs), the sdkapi LinkUnboundKeys value.
const unboundKeysPath = "/settings?section=apps-sdks#sdk-unbound-keys"

// UnboundKeyFix is the plain next step for an SDK key bound to no app: the
// command any member may run on the machine that holds their own key, and
// the dashboard page where an admin binds any key (with its address when
// the machine knows the organization's dashboard).
func UnboundKeyFix(org OrgDashboard) string {
	page := "Settings > Apps & SDKs, Unbound SDK keys, on your organization's dashboard"
	if org.Base != "" {
		page = "Settings > Apps & SDKs, Unbound SDK keys (" + org.Base + unboundKeysPath + ")"
	}
	return "To bind it, run `observer sdk sign-in --app <your app's service.name>` on this machine (any member may), or ask an admin to bind it on " + page + "."
}

// unboundKeyNote says what an unbound key cannot do. The machine cannot
// read the organization's binding mode, so it names both modes.
const unboundKeyNote = "This SDK key is not bound to an app. Where your organization requires bound keys (organizations created on or after 2026-12-02 do unless an admin changed it; this machine cannot see the setting), an admission check sent to the organization is refused with key_not_bound. In every organization, the admission policy pull, the policy state report and the budget lease need a bound key. Traces, logs and metrics still send."

// signInNoteFacts are the inputs of the signInNoteRules table.
type signInNoteFacts struct {
	asked string // the app the sign-in asked for (canonical; "" = none)
	st    Status
	org   OrgDashboard
}

// signInNoteRules are the lines a sign-in prints about the key's app,
// walked top-down; the first row that applies answers. One test case per
// row (TestSignInNotesTable).
var signInNoteRules = []struct {
	name    string
	applies func(f signInNoteFacts) bool
	notes   func(f signInNoteFacts) []string
}{
	{"no key held", func(f signInNoteFacts) bool { return !f.st.SignedIn }, func(signInNoteFacts) []string { return nil }},
	{"bound", func(f signInNoteFacts) bool { return f.st.BoundService != "" }, func(f signInNoteFacts) []string {
		return []string{"This SDK key is bound to the app \"" + f.st.BoundService + "\": your organization accepts it only for that app's traces, logs, metrics, admission checks, policy and budget lease. Every app on this machine that uses this key must send service.name \"" + f.st.BoundService + "\"; another app on this machine needs its own key."}
	}},
	// An organization older than app binding ignores the service and mints
	// an unbound key.
	{"asked, but the organization bound nothing", func(f signInNoteFacts) bool { return f.asked != "" }, func(f signInNoteFacts) []string {
		return []string{
			"You asked for a key bound to \"" + f.asked + "\", but your organization answered a key bound to no app (its server may be older than app binding).",
			unboundKeyNote, UnboundKeyFix(f.org),
		}
	}},
	{"unbound", func(signInNoteFacts) bool { return true }, func(f signInNoteFacts) []string {
		return []string{unboundKeyNote, UnboundKeyFix(f.org)}
	}},
}

// SignInNotes are the plain lines a sign-in prints about the key's app: a
// bound key says which app it speaks for; an unbound key says what may not
// work and exactly how to fix it. asked is the app the sign-in asked for;
// org is what the machine's enrolment says about the organization's
// dashboard (its address goes into the fix when known).
func SignInNotes(asked string, st Status, org OrgDashboard) []string {
	f := signInNoteFacts{asked: orgcontract.CanonicalSDKService(asked), st: st, org: org}
	for _, r := range signInNoteRules {
		if r.applies(f) {
			return r.notes(f)
		}
	}
	return nil
}
