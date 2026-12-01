package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/govern"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// admission_orgview.go keeps `observer obs admission status` and `test`
// honest on a machine an organization governs (e2e v1.47.0 finding I-5).
// Both used to read this machine's config file only, so a managed machine
// enforcing the organization's admission.input policy through the org relay
// printed `mode: observe`, `criteria: 0`, "no judge" and `enforce decision:
// allow`. The policy in force lives in the daemon (the org layer composed
// over the local one), and on a managed machine its Policies page, and so
// its admission status route, is hidden by default. So the CLI now:
//
//   - reads the running daemon's status first and prints THAT when the
//     daemon shows it (the org policy included);
//   - says plainly when the organization hides it, or when no daemon runs,
//     and labels what it prints as this machine's local config, naming the
//     organization's installed version from the node's own policy state;
//   - corrects the judge line when the organization's judge decides through
//     the org relay (govern.Effective.AdmissionJudgeRoute), which the
//     config-only view cannot see.
//
// No internal/obs import: the obs wiring point stays the only one.

// admissionFamily is the AI Apps admission policy family.
const admissionFamily = "admission.input"

// The daemon's answer to the admission status read.
const (
	// admissionDaemonLive: the daemon answered with the policy in force.
	admissionDaemonLive = "live"
	// admissionDaemonHidden: the daemon refused because the organization
	// hides the policy on this machine (governance_hidden).
	admissionDaemonHidden = "hidden"
	// admissionDaemonNone: no daemon serves this database, or it gave no
	// usable answer.
	admissionDaemonNone = "none"
)

// admissionDaemonView is what the running daemon says about admission (the
// GET /api/obs/admission/status body this CLI reads).
type admissionDaemonView struct {
	State         string                  `json:"-"`
	Available     bool                    `json:"available"`
	Enabled       bool                    `json:"enabled"`
	Mode          string                  `json:"mode"`
	JudgeHosting  string                  `json:"judge_hosting"`
	CriteriaCount int                     `json:"criteria_count"`
	PolicyHash    string                  `json:"policy_hash"`
	JudgeCounters *admissionJudgeCounters `json:"judge_counters"`
}

// daemonAdmissionView reads the admission status of the running daemon
// serving this config's database. A var so a test can replace it.
var daemonAdmissionView = func(ctx context.Context, configPath string) admissionDaemonView {
	none := admissionDaemonView{State: admissionDaemonNone}
	ctx, cancel := context.WithTimeout(ctx, daemonHandoffProbeTimeout+2*time.Second)
	defer cancel()
	t := resolveDaemonHandoff(ctx, configPath)
	if !t.Use {
		return none
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.Base+"/api/obs/admission/status", nil)
	if err != nil {
		return none
	}
	t.setDBIdentity(req)
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req) //nolint:gosec // G704: this node's own dashboard, resolved by resolveDaemonHandoff
	if err != nil {
		return none
	}
	defer func() { _ = resp.Body.Close() }()
	if isDBIdentityRefusal(resp, t.DBIdentity) {
		return none
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return admissionDaemonViewOf(resp.StatusCode, body)
}

// admissionDaemonViewOf classifies one status answer.
func admissionDaemonViewOf(status int, body []byte) admissionDaemonView {
	if status == http.StatusNotFound {
		var refusal struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &refusal) == nil && refusal.Error == "governance_hidden" {
			return admissionDaemonView{State: admissionDaemonHidden}
		}
		return admissionDaemonView{State: admissionDaemonNone}
	}
	if status != http.StatusOK {
		return admissionDaemonView{State: admissionDaemonNone}
	}
	var v admissionDaemonView
	if err := json.Unmarshal(body, &v); err != nil {
		return admissionDaemonView{State: admissionDaemonNone}
	}
	v.State = admissionDaemonLive
	return v
}

// admissionOrgFacts is what this machine's own records say about the
// organization's hand in admission, read cold (no daemon needed).
type admissionOrgFacts struct {
	// OrgName names the organization ("" when not governed).
	OrgName string
	// OrgVersion is the admission.input version this machine durably
	// accepted from its organization (0: none).
	OrgVersion int64
	// JudgeViaOrg is true when the organization's judge decides this
	// machine's judged criteria through the org relay because the machine is
	// managed and names no judge of its own (govern rule 4).
	JudgeViaOrg bool
	// ObsEnabled is [observability] enabled. With it off the daemon
	// registers no obs routes, so an app's admit() call is not served here
	// (it falls through to the dashboard's page fallback) whatever version
	// is installed.
	ObsEnabled bool
}

// admissionOrgFactsFor reads the facts. Failures read as "nothing known".
func admissionOrgFactsFor(ctx context.Context, cfg config.Config, database *sql.DB) admissionOrgFacts {
	f := admissionOrgFacts{ObsEnabled: cfg.Observability.Enabled}
	if database == nil {
		return f
	}
	st := store.New(database)
	if states, err := st.ListPolicyResourceStates(ctx); err == nil {
		for _, s := range states {
			if s.Family == admissionFamily && s.LastVersion > f.OrgVersion {
				f.OrgVersion = s.LastVersion
			}
		}
	}
	if !cfg.OrgClient.Enabled {
		return f
	}
	eff := enterpriseContentEffective(ctx, cfg, st, slog.New(slog.DiscardHandler))
	f.OrgName = eff.OrgName
	shared, override := cfg.Observability.Judge, cfg.Observability.Admission.Judge
	localJudge := shared.UseOrgRelay || override.UseOrgRelay ||
		strings.TrimSpace(shared.Model) != "" || strings.TrimSpace(override.Model) != ""
	f.JudgeViaOrg = eff.AdmissionJudgeRoute(localJudge).Route == govern.JudgeRouteOrgRelay
	return f
}

// admissionStatusNoticeRule is one row of the status command's source table,
// walked top down: which view the command prints, and what it says first.
type admissionStatusNoticeRule struct {
	match  func(v admissionDaemonView, f admissionOrgFacts) bool
	live   bool
	notice func(f admissionOrgFacts) []string
}

// orgLabel names the organization for a notice.
func orgLabel(f admissionOrgFacts) string {
	if f.OrgName != "" {
		return "your organization (" + f.OrgName + ")"
	}
	return "your organization"
}

// admitNotServedClause says why no admit() call is decided here when
// observability is off ("" when it is on).
func admitNotServedClause(f admissionOrgFacts) string {
	if f.ObsEnabled {
		return ""
	}
	return "admit() is not served here because observability is off ([observability] enabled = false)"
}

// orgVersionClause names the installed org version, "" when none. It says
// the version decides admit() calls only when this machine serves them.
func orgVersionClause(f admissionOrgFacts) string {
	switch {
	case f.OrgVersion == 0:
		return ""
	case !f.ObsEnabled:
		return fmt.Sprintf(" Its admission policy v%d is installed on this machine, but %s.", f.OrgVersion, admitNotServedClause(f))
	default:
		return fmt.Sprintf(" Its admission policy v%d is installed on this machine and decides admit() calls here.", f.OrgVersion)
	}
}

// orgEnforcesOnceRunning is rule 3's closing sentence: what the daemon does
// with the installed version once it runs.
func orgEnforcesOnceRunning(f admissionOrgFacts) string {
	if !f.ObsEnabled {
		return " Even then " + admitNotServedClause(f) + "."
	}
	return " The daemon enforces it once it runs."
}

var admissionStatusNoticeRules = []admissionStatusNoticeRule{
	{
		match: func(v admissionDaemonView, _ admissionOrgFacts) bool { return v.State == admissionDaemonLive },
		live:  true,
		notice: func(f admissionOrgFacts) []string {
			if f.OrgVersion > 0 {
				return []string{fmt.Sprintf("source:         the running daemon: the policy in force, %s admission policy v%d included", orgLabel(f)+"'s", f.OrgVersion)}
			}
			return []string{"source:         the running daemon: the policy in force"}
		},
	},
	{
		match: func(v admissionDaemonView, _ admissionOrgFacts) bool { return v.State == admissionDaemonHidden },
		notice: func(f admissionOrgFacts) []string {
			return []string{
				"note:           " + orgLabel(f) + " manages admission on this machine and hides its policy here, so this command cannot show the policy in force." + orgVersionClause(f),
				"source:         this machine's local config only (NOT what is enforced while the organization's policy applies)",
			}
		},
	},
	{
		match: func(_ admissionDaemonView, f admissionOrgFacts) bool { return f.OrgVersion > 0 },
		notice: func(f admissionOrgFacts) []string {
			return []string{
				fmt.Sprintf("note:           %s admission policy v%d is installed on this machine; no running daemon answered, so this command cannot show it.%s", orgLabel(f)+"'s", f.OrgVersion, orgEnforcesOnceRunning(f)),
				"source:         this machine's local config only (NOT what is enforced while the organization's policy applies)",
			}
		},
	},
	{
		match:  func(admissionDaemonView, admissionOrgFacts) bool { return true },
		notice: func(admissionOrgFacts) []string { return nil },
	},
}

// admissionStatusSource decides what the status command prints: the
// daemon's live view (live) or the local config, and the lines it says first.
func admissionStatusSource(v admissionDaemonView, f admissionOrgFacts) (live bool, notice []string) {
	for _, r := range admissionStatusNoticeRules {
		if r.match(v, f) {
			return r.live, r.notice(f)
		}
	}
	return false, nil
}

// admissionAppliesBeyondConfig reports whether admission is in force on this
// machine whatever its local config says: the organization installed a
// version here, or the running daemon reports admission enabled. The
// config-only judge view's "admission is off" is then not a fact.
func admissionAppliesBeyondConfig(v admissionDaemonView, f admissionOrgFacts) bool {
	return f.OrgVersion > 0 || (v.State == admissionDaemonLive && v.Enabled)
}

// withOrgJudgeRoute corrects the config-only judge in effect (I-5):
//
//   - when the organization's judge decides through the org relay (a managed
//     machine with no judge of its own), which the config view reads as
//     "no judge", whether local admission is on or the org's policy or the
//     daemon puts it in force;
//   - when local admission is off but the org's policy or the daemon puts
//     admission in force, so the config view's "admission is off: no check
//     runs here" would contradict the source line: the summary is then
//     labelled as this machine's local config and claims no judge.
func withOrgJudgeRoute(e admissionJudgeEffect, v admissionDaemonView, f admissionOrgFacts) admissionJudgeEffect {
	if e.Judge == judgeKindOrg {
		return e
	}
	beyond := admissionAppliesBeyondConfig(v, f)
	switch {
	case f.JudgeViaOrg && (e.AdmissionEnabled || beyond):
		e.Judge, e.Hosting, e.Model, e.Endpoint = judgeKindOrg, "org_relay", "", ""
		e.Source = "the managed default: this machine is managed and names no judge of its own"
		e.Summary = "your organization's admission judge, through the org relay"
		e.Warnings = []string{}
	case !e.AdmissionEnabled && beyond:
		in := "the running daemon's admission policy"
		if f.OrgVersion > 0 {
			in = fmt.Sprintf("%s admission policy v%d", orgLabel(f)+"'s", f.OrgVersion)
		}
		e.Summary = "this machine's local config has admission off ([observability.admission] enabled = false), but " +
			in + " applies here, so the local config cannot say which judge decides"
	}
	return e
}

// admissionTestNotice is what `observer obs admission test` says before its
// local dry run when the organization's policy is installed here: the dry
// run reads this machine's config only. nil when no org policy is installed.
func admissionTestNotice(f admissionOrgFacts) []string {
	if f.OrgVersion == 0 {
		return nil
	}
	if !f.ObsEnabled {
		return []string{
			fmt.Sprintf("note:             %s admission policy v%d is installed on this machine, but %s; this dry run uses this machine's local config only.", orgLabel(f)+"'s", f.OrgVersion, admitNotServedClause(f)),
		}
	}
	return []string{
		fmt.Sprintf("note:             %s admission policy v%d decides admit() calls on this machine; this dry run uses this machine's local config only, so its decision below may not be the one enforced.", orgLabel(f)+"'s", f.OrgVersion),
	}
}
