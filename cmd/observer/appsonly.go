package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/govern"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/planechoice"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// appsonly.go is app-only edge mode (apps seam build contract 2.10): a
// machine that runs AI Apps only. `[observer] apps_only = true` keeps, at
// the next `observer start`, the coding-agent capture from starting (hook
// auto-registration, the proxy on :8820, the watcher) while the obs
// receiver, admission, the AI Apps pages, the org push of AI Apps tiers and
// the governance pulls keep running. On a managed machine it is honoured
// only when the organization allows it (govern.Effective.AppsOnlyAllowed,
// decision D5, ledger APPSEAM-6).

// What app-only mode does not start. Walked by appsOnlySkips; one test row
// each (TestAppsOnlyStartSkipsHooksProxyWatcher).
const (
	appsOnlyHooks   = "hooks-auto-register"
	appsOnlyProxy   = "proxy"
	appsOnlyWatcher = "watcher"
)

// appsOnlyStops is the closed set of daemon pieces app-only mode keeps from
// starting. The names of the two loops are the gatedGroup loop names.
var appsOnlyStops = map[string]bool{
	appsOnlyHooks:   true,
	appsOnlyProxy:   true,
	appsOnlyWatcher: true,
}

// appsOnlySkips reports whether app-only mode (in force when on) keeps what
// from starting.
func appsOnlySkips(on bool, what string) bool { return on && appsOnlyStops[what] }

// appsOnlyRefusedReason is the status reason and the start log line of a
// managed machine whose organization does not allow app-only (D8: it says
// why and what to do).
func appsOnlyRefusedReason(org string) string {
	if strings.TrimSpace(org) == "" {
		org = "your organization"
	}
	return fmt.Sprintf("%s requires coding-agent capture on this machine", org)
}

// appsOnlyRefusedGuidance is the refusal with its next step and link (D8,
// planechoice guidance row apps_only_refused).
func appsOnlyRefusedGuidance(refused string) string {
	g, _ := planechoice.GuidanceFor(planechoice.GuidanceAppsOnlyRefused)
	return fmt.Sprintf("%s. %s Keep full capture with `%s`. See %s", refused, g.Next, g.Command, appsGuidanceLink(g.Link))
}

// appsGuidanceLink turns a guidance row's dashboard route into a full URL a
// terminal can open (docs links pass through).
func appsGuidanceLink(link string) string {
	if strings.HasPrefix(link, "/") {
		return "the dashboard at " + link + " (observer dashboard)"
	}
	return link
}

// appsOnlyGovernance reads the signed governance in effect (a seam for
// tests).
var appsOnlyGovernance = governanceEffectiveFor

// appsOnlyEnrolledManaged reports whether the node's stored enrolment is a
// managed one (enrolments.tenancy, written at enrol from the server's
// answer). A machine with no node database is not enrolled. A seam for
// tests.
var appsOnlyEnrolledManaged = func(ctx context.Context, configPath string) (bool, error) {
	_, database, cleanup, err := loadConfigAndDBNoCreate(ctx, configPath)
	if err != nil {
		if errors.Is(err, errNoNodeDatabase) {
			return false, nil
		}
		return false, err
	}
	defer cleanup()
	enr, err := store.New(database).LoadEnrolment(ctx)
	if err != nil {
		return false, err
	}
	return enr != nil && strings.TrimSpace(enr.Tenancy) == govern.TenancyManaged, nil
}

// appsOnlyPosture is the app-only decision for this config: effective is
// true when app-only is set and allowed; refused names why a set app-only is
// not honoured (empty otherwise). A seam for tests.
//
// The machine counts as managed when its org lock READS managed
// (lockReadsManaged: a verified managed tenancy, or a lock that expects an
// org but no longer verifies, so tampering with the lock never turns a
// managed machine individual; review H2) or when its stored enrolment is a
// managed one. A managed machine runs app-only only when the signed
// governance pins observer.apps_only = true; a posture or enrolment that
// cannot be read refuses (fail closed, decision D5, ledger APPSEAM-6).
var appsOnlyPosture = func(ctx context.Context, configPath string, cfg config.Config) (effective bool, refused string) {
	if !cfg.Observer.AppsOnly {
		return false, ""
	}
	managed := lockReadsManaged(cfg.Guard.Lock)
	if !managed {
		enrolled, err := appsOnlyEnrolledManaged(ctx, configPath)
		if err != nil {
			return false, appsOnlyRefusedReason("")
		}
		managed = enrolled
	}
	if !managed {
		return true, ""
	}
	eff, err := appsOnlyGovernance(ctx, configPath)
	if err != nil {
		return false, appsOnlyRefusedReason("")
	}
	// The machine is managed by the lock or the enrolment whatever the
	// governance's own grant says: a missing or unreadable grant must not
	// read as the individual default (AppsOnlyAllowed is true there).
	eff.Managed = true
	if !eff.AppsOnlyAllowed() {
		return false, appsOnlyRefusedReason(eff.OrgName)
	}
	return true, ""
}

// appsOnlyWriteRefusal is why setting apps_only = true is refused for cfg
// (decision D5: a managed machine runs AI Apps only only when its
// organization allows it, so the key is never written to be ignored at the
// next start; ledger APPSEAM-6), with the guidance; "" when allowed.
func appsOnlyWriteRefusal(ctx context.Context, configPath string, cfg config.Config) string {
	want := cfg
	want.Observer.AppsOnly = true
	if _, refused := appsOnlyPosture(ctx, configPath, want); refused != "" {
		return appsOnlyRefusedGuidance(refused)
	}
	return ""
}

// appsOnlyInitRefusal is the reason `observer init` refuses a hook or a
// proxy-route write while app-only is in force, or "".
func appsOnlyInitRefusal(ctx context.Context, configPath string, cfg config.Config) string {
	if on, _ := appsOnlyPosture(ctx, configPath, cfg); on {
		return "this machine runs AI Apps only ([observer] apps_only = true), so coding-agent hooks and proxy routes are not written; run `observer apps on --full` to capture coding agents again"
	}
	return ""
}

// signInLoader is govern.SignInState's loader over the node's enrolment row
// (apps seam 2.8): signed in when a row exists whose enrolment generation is
// not tombstoned (a leave in progress reads as signed out).
func signInLoader(st *store.Store) govern.EnrolmentLoader {
	return func(ctx context.Context) (govern.EnrolmentFacts, bool, error) {
		if st == nil {
			return govern.EnrolmentFacts{}, false, nil
		}
		enr, err := st.LoadEnrolment(ctx)
		if err != nil || enr == nil {
			return govern.EnrolmentFacts{}, false, err
		}
		if g, ok, gerr := st.LoadEnrolmentGeneration(ctx, orgclient.OrgKey(enr.OrgServerURL, enr.OrgID)); gerr == nil && ok && g.Tombstoned {
			return govern.EnrolmentFacts{}, false, nil
		}
		return govern.EnrolmentFacts{OrgName: enr.OrgName, DashboardURL: enr.OrgServerURL, Tenancy: enr.Tenancy}, true, nil
	}
}

// appsSignInStatus is the status's sign-in block (apps seam 2.8).
func appsSignInStatus(ctx context.Context, st *store.Store) planechoice.SignInStatus {
	si, err := govern.SignInState(ctx, signInLoader(st))
	if err != nil {
		return planechoice.SignInStatus{}
	}
	return planechoice.SignInStatus{SignedIn: si.SignedIn, Managed: si.Managed, OrgName: si.OrgName, DashboardURL: si.DashboardURL}
}

// appsAdmissionCopy is the status's sign-out copy record: set only while
// the machine is signed out and the local policy is still the copy.
func appsAdmissionCopy(cfg config.Config, signedIn bool) *planechoice.AdmissionCopy {
	c := cfg.Observability.Admission.CopiedFrom
	if signedIn || c.Version == 0 {
		return nil
	}
	judged := c.JudgedRemoved
	if judged == nil {
		judged = []string{}
	}
	return &planechoice.AdmissionCopy{Org: c.Org, Version: c.Version, JudgedRemoved: judged, CopiedAt: c.CopiedAt}
}
