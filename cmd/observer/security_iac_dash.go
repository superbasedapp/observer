//go:build !sbo_omit_security

package main

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/seciac"
)

// security_iac_dash.go is the dashboard seam of the IaC engines (lane
// GATES-SEC): the rows of the Code security page's data-driven Scanners
// card and the guided install's POST. A row for an engine that is not
// selected reads only the selection: nothing is probed, planned or written.

// iacDash returns the seam.
func iacDash(configPath string, database *sql.DB) *dashapi.IaC {
	return &dashapi.IaC{
		Rows: func(ctx context.Context) []dashapi.IaCScannerRow { return iacDashRows(ctx, configPath, database) },
		Install: func(ctx context.Context, engine, sha256 string) error {
			id, err := iacEngineFlag(engine)
			if err != nil {
				return err
			}
			e, err := iacEnvFor(configPath, database, id)
			if err != nil {
				return err
			}
			if e == nil {
				return errIaCNotSelected(id)
			}
			p := iacDashPlan(ctx, e)
			if !strings.EqualFold(p.Pin.AssetSHA256, strings.TrimSpace(sha256)) {
				return fmt.Errorf("the %s pin changed since the dialog was shown (now sha256 %q); nothing was recorded: review the new pin and accept again", id, p.Pin.AssetSHA256)
			}
			if p.Blocked != "" {
				return fmt.Errorf("the install is blocked: %s", seciac.BlockedWords(id, p.Blocked, runtime.GOOS, runtime.GOARCH))
			}
			// The consent and the download run as the page's job (it shows
			// the bytes and offers Cancel); the request returns at once. A
			// managed machine's bytes come through the org client, which
			// reports none, so its total is left unknown.
			var total int64
			if !e.managed {
				total = p.DownloadBytes
			}
			eng, _ := seciac.Lookup(id)
			return startSecurityDownload(context.WithoutCancel(ctx), string(id), total, false, "a "+eng.Title+" install is already running", func(bg context.Context) error {
				_, err := e.installIaCEngine(bg, "dashboard", true)
				return err
			})
		},
		// Cancel stops the engine's running download: the partial archive is
		// removed and the engine installed before (if any) stays as it was.
		Cancel: func(_ context.Context, engine string) error {
			id, err := iacEngineFlag(engine)
			if err != nil {
				return err
			}
			return cancelSecurityDownload(string(id))
		},
	}
}

func iacDashRows(ctx context.Context, configPath string, database *sql.DB) []dashapi.IaCScannerRow {
	var out []dashapi.IaCScannerRow
	for _, eng := range seciac.Engines() {
		_, compiled := iacBindings[eng.ID]
		row := dashapi.IaCScannerRow{Component: iacComponent(eng.ID), Driver: string(eng.ID), Kind: "process", Compiled: compiled, Platform: "untested", Beta: true, Labels: []string{}, OS: runtime.GOOS}
		e, err := iacEnvFor(configPath, database, eng.ID)
		switch {
		case !compiled:
			row.Platform, row.Note = "unsupported", "Not in this build."
		case err != nil || e == nil:
			row.Note = "Off: IaC checks are opt-in. Turn them on with this scanner's switch on the Code security Scanners tab. Nothing is installed, downloaded or run until then."
		default:
			row.Selected = true
			in := e.inspector().Inspect()
			row.Note = iacDashNote(eng, in)
			// The beta mark says what is untested: none once this machine's
			// self-check passed on a verified binary of the tested version.
			row.Platform, row.Beta = iacDashPlatform(in)
			if eng.RequireIsolation {
				row.Labels = append(row.Labels, "isolated only")
			}
			p := iacDashPlan(ctx, e)
			row.Installed = p.Installed
			row.Download = securityDownloads.Ptr(string(eng.ID))
			switch {
			case p.Blocked != "":
				row.InstallBlocked = seciac.BlockedWords(eng.ID, p.Blocked, runtime.GOOS, runtime.GOARCH)
				row.InstallBlockedCode = p.Blocked
				if p.Blocked == seciac.BlockNoVendorRelease {
					if bin := iacInstalledPath(eng.ID); bin != "" {
						row.SelfBuildDir = filepath.Dir(bin)
					}
					row.UnpinnedAllowed = e.allowUnpinned()
				}
			case p.Installed:
			case e.managed:
				row.InstallPin, row.InstallBytes, row.InstallConsent = p.Pin.AssetSHA256, p.DownloadBytes, iacManagedConsentText(eng, p)
			default:
				row.InstallPin, row.InstallBytes, row.InstallConsent = p.Pin.AssetSHA256, p.DownloadBytes, seciac.ConsentText(p)
			}
		}
		out = append(out, row)
	}
	return out
}

// iacDecisionWords are a decision's outcome and detail in plain words, for
// the dashboard's rows (the CLI keeps its codes).
var iacDecisionWords = map[string]string{
	string(seciac.StatusVerified):           "verified",
	string(seciac.StatusUnverifiedLabelled): "not verified: it runs, and every result is labelled unverified",
	string(seciac.StatusRefused):            "refused: it does not run",
	seciac.DetailRevoked:                    "the pinned release was withdrawn",
	seciac.DetailPinOwed:                    "Observer carries no checked release for this platform",
	seciac.DetailTooOld:                     "older than the lowest version Observer accepts",
	seciac.DetailManifest:                   "matches your organization's signed engine list",
	seciac.DetailCompiled:                   "matches the release pinned in this version of Observer",
	seciac.DetailNoMatch:                    "matches no pinned release",
	seciac.DetailTreeChanged:                "its files changed since it was checked",
	seciac.DetailTreeUnreadable:             "its files could not be read",
	seciac.DetailRecordUnreadable:           "Observer's record of its files could not be read",
	seciac.DetailInstalled:                  "the release Observer installed and checked",
	seciac.DetailChangedSinceFirstUse:       "it changed since its first use on this machine",
	seciac.DetailUnpinnedNotAllowed:         "no pinned release vouches for it, and running such a program is off",
}

// dashDecisionWords is an engine decision in plain words for the dashboard
// (the CLI's decisionWords keeps the codes): its outcome, and what it rests
// on in brackets.
func dashDecisionWords(d secengine.Decision) string {
	s := iacWords(string(d.Status))
	if d.Detail != "" {
		s += " (" + iacWords(d.Detail) + ")"
	}
	return s
}

// iacWords is a code's plain words (the code itself when none are known).
func iacWords(code string) string {
	if w, ok := iacDecisionWords[code]; ok {
		return w
	}
	return strings.ReplaceAll(code, "_", " ")
}

// iacDashNote is one engine's sentence on the dashboard: no codes, and for
// an engine that is not installed the page's own way to install it.
func iacDashNote(e seciac.Engine, in seciac.Inspection) string {
	switch {
	case in.Reason == seciac.ReasonNotInstalled:
		how := "build it yourself from its source (its card shows how)"
		if e.GuidedInstall() {
			how = "install it from the Set up scanning card on this tab"
		}
		return e.Title + " is on but not installed: no process starts and projects read not scanned. To use it, " + how + "."
	case in.Reason != "":
		return e.Title + " was found at " + in.Binary + " but cannot be used: " + iacWords(in.Reason) + "."
	}
	d := in.Decision
	s := e.Title + " at " + in.Binary + " is " + iacWords(string(d.Status))
	if d.Detail != "" {
		s += " (" + iacWords(d.Detail) + ")"
	}
	if d.Untested {
		s += "; this version has not been through Observer's test runs (tested: " + e.TestedVersion + ")"
	}
	if e.RequireIsolation {
		s += "; it runs only inside the isolation component's no-network run"
	}
	if !in.SelfTestAt.IsZero() {
		s += "; its self-check passed on " + in.SelfTestAt.UTC().Format("2006-01-02")
	}
	return s + "."
}

// iacPlatformRules decide a row's platform mark, top-down: the first row
// that holds names what is still untested here, with the beta mark; none
// once this machine's self-check passed on a verified binary of the tested
// version ("self_checked", no beta mark).
var iacPlatformRules = []struct {
	when func(in seciac.Inspection) bool
	mark string
}{
	{func(in seciac.Inspection) bool { return in.Reason != "" }, "not_self_checked"},
	{func(in seciac.Inspection) bool { return in.Decision.Untested }, "untested_version"},
	{func(in seciac.Inspection) bool { return in.Decision.Status != seciac.StatusVerified }, "unverified"},
	{func(in seciac.Inspection) bool { return in.SelfTestAt.IsZero() }, "not_self_checked"},
}

// iacDashPlatform is a row's platform mark and its beta flag
// (iacPlatformRules).
func iacDashPlatform(in seciac.Inspection) (string, bool) {
	for _, r := range iacPlatformRules {
		if r.when(in) {
			return r.mark, true
		}
	}
	return "self_checked", false
}

// iacPinFromOrgPending marks a dashboard plan whose pin is the compiled one,
// shown on a managed machine before the org mirror's engine manifest is on
// disk.
const iacPinFromOrgPending = "org_pending"

// iacDashPlan is the plan the page shows and accepts. On a managed machine
// whose organization names its mirror, the planner takes a pin only from the
// mirror's manifest, which the install itself fetches; before that the page
// shows the compiled pin for this platform, as the Opengrep card does, so the
// install can start. installFromMirror then fetches the manifest, re-plans
// and installs only what the manifest names.
func iacDashPlan(ctx context.Context, e *iacEnv) seciac.InstallPlan {
	in := e.installInput(ctx)
	p := seciac.PlanInstall(in)
	if p.Blocked != seciac.BlockPinOwed || !e.managed || !in.MirrorNamed || e.manifest != nil {
		return p
	}
	for _, pin := range seciac.CompiledPins(e.id) {
		if pin.OS == runtime.GOOS && pin.Arch == runtime.GOARCH && pin.AssetSHA256 != "" {
			p.Blocked, p.Pin, p.PinFrom = "", pin, iacPinFromOrgPending
			p.Source, p.DownloadBytes = seciac.SourceOrgMirror, max(pin.SizeBytes, pin.ApproxBytes)
			return p
		}
	}
	return p
}

// iacManagedConsentText is the dialog text of an install from the
// organization's mirror.
func iacManagedConsentText(eng seciac.Engine, p seciac.InstallPlan) string {
	return fmt.Sprintf("Your organization installs %s for its infrastructure-as-code checks from its own server. "+
		"Observer downloads the engine list your organization published, checks the vendor's signature on it, "+
		"then downloads %s %s for this machine (%s) from the same server and checks its sha256 before it installs it. "+
		"Nothing is downloaded from anywhere else.",
		eng.Title, eng.Title, p.Pin.Version, secengine.MB(p.DownloadBytes))
}
