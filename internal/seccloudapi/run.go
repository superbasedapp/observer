package seccloudapi

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/seccloud"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secscan"
)

// Driver is the finding driver name of Observer's own cloud checks.
const Driver = "observer-cloud"

// Version is the check table's version, the driver version of a finding.
const Version = "1"

// RulePrefix is the rule id prefix of a check.
const RulePrefix = "cloudapi."

// Reasons a run is not checked in full (also reason codes in
// internal/secfix, each with its fix).
const (
	ReasonNoKey        = "cloud_key_missing"
	ReasonSignIn       = "cloud_sign_in_refused"
	ReasonUnreachable  = "cloud_provider_unreachable"
	ReasonWrongAccount = "cloud_wrong_account"
	ReasonNothingRead  = "cloud_nothing_read"
	// ReasonPartlyChecked is seccloud's: some checks were not checked.
	ReasonPartlyChecked = seccloud.ReasonPartlyChecked
)

// RunInput is one account's run.
type RunInput struct {
	Account    seccloud.Account
	Credential Credential
	Fetcher    Fetcher
	Now        func() time.Time
	// RootHash is the account subject's findings hash.
	RootHash string
}

// Result is a run.
type Result struct {
	Findings []secfinding.Finding
	Coverage secscan.Coverage
	// Checks is how many checks ran in full, Passed how many of those
	// found nothing and Failed how many found something; NotChecked the
	// checks a read failed for, sorted.
	Checks     int
	Passed     int
	Failed     int
	NotChecked []string
}

// Checks lists a provider's check ids, in table order.
func Checks(p seccloud.Provider) []string {
	var out []string
	for _, c := range checks {
		if c.provider == p {
			out = append(out, RulePrefix+c.id)
		}
	}
	return out
}

// Unread is a run that read nothing: no key, or the key could not be read.
// It closes nothing.
func Unread(reason, note string) Result {
	cov := secscan.Coverage{Outcome: secscan.OutcomeNotScanned, Reason: reason}
	if note != "" {
		cov.Notes = []string{note}
	}
	return Result{Coverage: cov}
}

// CheckOf is the part an older finding of this driver belongs to (its
// check), what a run that ran the check in full may close.
func CheckOf(f secfinding.Finding) string {
	if f.Engine.Driver != Driver {
		return ""
	}
	return f.Rule.ID
}

// Run reads a registered account's settings through its provider's API
// with the person's own key and runs every check of the provider. It
// refuses an account that is not registered or not read by this checker. A
// key for another account reads nothing (ReasonWrongAccount).
func Run(ctx context.Context, in RunInput) (Result, error) {
	a := in.Account
	if err := a.Validate(); err != nil {
		return Result{}, err
	}
	if !a.Registered() {
		return Result{}, seccloud.ErrNotRegistered
	}
	if info, _ := seccloud.Info(a.Provider); info.Engine != seccloud.EngineObserver {
		return Result{}, fmt.Errorf("seccloudapi.Run: %s is read by Prowler", a.Provider)
	}
	if in.Credential.Empty() || in.Credential.provider != a.Provider {
		return Unread(ReasonNoKey, ""), nil
	}
	now := in.Now
	if now == nil {
		now = time.Now
	}
	c, err := newClient(in.Fetcher, a, in.Credential, now)
	if err != nil {
		return Result{}, err
	}
	r := &runner{ctx: ctx, c: c, a: a, done: map[string]error{}}
	if err := r.verify(); err != nil {
		return Unread(reasonOf(kindOf(err)), "Nothing was read: "+err.Error()+"."), nil
	}
	var res Result
	var cov secscan.Coverage
	kinds := map[errKind]bool{}
	for _, ck := range checks {
		if ck.provider != a.Provider {
			continue
		}
		rule := RulePrefix + ck.id
		var failed error
		for _, rd := range ck.reads {
			if err := r.need(rd); err != nil {
				failed = err
				break
			}
		}
		if failed != nil {
			kinds[kindOf(failed)] = true
			res.NotChecked = append(res.NotChecked, rule)
			cov.Skipped = append(cov.Skipped, secscan.Skip{Path: rule, Reason: "not_checked"})
			cov.Notes = append(cov.Notes, fmt.Sprintf("Not checked: %s (%s).", ck.id, failed.Error()))
			continue
		}
		res.Checks++
		cov.Scanned = append(cov.Scanned, rule)
		hits := ck.eval(&r.d, now())
		if len(hits) == 0 {
			res.Passed++
		} else {
			res.Failed++
		}
		for _, h := range hits {
			res.Findings = append(res.Findings, finding(in.RootHash, ck, h))
		}
	}
	sort.Strings(res.NotChecked)
	cov.FilesScanned = res.Checks
	switch {
	case res.Checks == 0:
		cov.Outcome = secscan.OutcomeNotScanned
		cov.Reason = worst(kinds)
	case len(res.Findings) > 0:
		cov.Outcome = secscan.OutcomeFindings
	case len(res.NotChecked) > 0:
		cov.Outcome = secscan.OutcomeUnknown
	default:
		cov.Outcome = secscan.OutcomeClean
	}
	if res.Checks > 0 && len(res.NotChecked) > 0 {
		cov.Reason = ReasonPartlyChecked
		if kinds[errSignIn] {
			cov.Reason = ReasonSignIn
		}
	}
	if a.Provider == seccloud.Hetzner {
		cov.Notes = append(cov.Notes, "Hetzner's API does not name the project a token belongs to: the results are about the project of the context's token.")
	}
	res.Coverage = cov
	return res, nil
}

// reasonOf is the run's reason for a read that failed.
func reasonOf(k errKind) string {
	switch k {
	case errSignIn:
		return ReasonSignIn
	case errWrongAccount:
		return ReasonWrongAccount
	case errDenied:
		return ReasonNothingRead
	}
	return ReasonUnreachable
}

// worst is the reason of a run that checked nothing, first that holds:
// a refused sign-in, then a provider that could not be reached or
// answered an error, then reads the key may not make.
func worst(kinds map[errKind]bool) string {
	for _, k := range []errKind{errSignIn, errWrongAccount, errUnreachable, errProvider, errAnswer, errDenied} {
		if kinds[k] {
			return reasonOf(k)
		}
	}
	return ReasonUnreachable
}

// finding is one hit in Observer's own words.
func finding(rootHash string, ck check, h hit) secfinding.Finding {
	rule := RulePrefix + ck.id
	where := h.name
	if where == "" {
		where = h.id
	} else if h.name != h.id {
		where += " (" + h.id + ")"
	}
	if h.region != "" {
		where += " in " + h.region
	}
	msg := fmt.Sprintf(ck.what, where)
	if h.detail != "" {
		msg = strings.TrimSuffix(msg, ".") + ": " + h.detail + "."
	}
	evidence := ck.id + " " + h.id + " " + h.region + " " + h.part
	return secfinding.Finding{
		LocalKey:         secfinding.LocalKey(rootHash, rule, secfinding.TextIdentity(ck.id+"\x00"+h.id+"\x00"+h.region+"\x00"+h.part)),
		Location:         secfinding.Location{RelPath: h.id},
		Rule:             secfinding.Rule{ID: rule, Pack: Driver, PackVersion: Version},
		Category:         policy.FindingMisconfiguration,
		Severity:         ck.severity,
		Confidence:       policy.FindingConfidenceHigh,
		Scope:            policy.FindingScopeManual,
		Project:          secfinding.Project{RootHash: rootHash},
		EvidenceRedacted: strings.TrimSpace(evidence),
		EvidenceHash:     secfinding.EvidenceHash(evidence),
		Message:          msg,
		FixHint:          ck.fix + " A check that no longer finds it closes this finding.",
		Engine:           secfinding.Engine{Driver: Driver, DriverVersion: Version},
		Status:           policy.FindingStatusOpen,
	}
}
