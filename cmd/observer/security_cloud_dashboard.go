//go:build !sbo_omit_security && !sbo_omit_security_cloud

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/seccloud"
	"github.com/marmutapp/superbased-observer/internal/secfix"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_cloud_dashboard.go is the Infrastructure security page's Cloud
// card seam (dashapi.SecurityCloud): the same registration, scan and import
// as `observer security cloud`, started by the person on the page (a
// CapabilityLocal route behind the confirm token; guard rule R-165 keeps
// agents off it). One cloud scan runs at a time.

// cloudScanMu keeps the page to one cloud scan at a time.
var cloudScanMu sync.Mutex

func securityCloudDash(configPath string) *dashapi.SecurityCloud {
	open := func(ctx context.Context) (*cloudPostureEnv, error) {
		e, err := openCloudPostureEnv(ctx, configPath)
		if errors.Is(err, errCloudNotSelected) {
			return nil, fmt.Errorf("%w: %w", dashapi.ErrCloudNotSelected, err)
		}
		return e, err
	}
	return &dashapi.SecurityCloud{
		State: func(ctx context.Context) (dashapi.CloudState, error) {
			fx := loadSecFixEnvAt(configPath)
			e, err := open(ctx)
			if errors.Is(err, dashapi.ErrCloudNotSelected) {
				st := cloudStateOf(true, false, prowler{}, false, nil, nil)
				st.Fixes = cloudFixes(fx, st, nil)
				return st, nil
			}
			if err != nil {
				return dashapi.CloudState{}, err
			}
			defer e.cleanup()
			accts, rows, err := e.accounts(ctx)
			if err != nil {
				return dashapi.CloudState{}, err
			}
			p, found := findProwler(ctx)
			st := cloudStateOf(true, true, p, found, accts, rows)
			st.Fixes = cloudFixes(fx, st, accts)
			return st, nil
		},
		Register: func(ctx context.Context, req dashapi.CloudRegisterRequest) (dashapi.CloudAccount, error) {
			e, err := open(ctx)
			if err != nil {
				return dashapi.CloudAccount{}, err
			}
			defer e.cleanup()
			a := seccloud.Account{Provider: seccloud.Provider(req.Provider), ID: req.Account, Profile: req.Profile, Endpoint: req.Endpoint, Label: req.Label}
			a, err = e.register(ctx, a, req.Accept)
			var ae *cloudAcceptError
			if errors.As(err, &ae) {
				return dashapi.CloudAccount{}, &dashapi.CloudAcceptNeeded{AcceptText: ae.text}
			}
			if err != nil {
				return dashapi.CloudAccount{}, fmt.Errorf("%w: %w", dashapi.ErrCloudBadRequest, err)
			}
			return cloudAccountOf(a, store.SecSubject{RootHash: cloudRootHash(a.SubjectID()), Label: a.Subject().Label}), nil
		},
		Remove: func(ctx context.Context, req dashapi.CloudRemoveRequest) error {
			e, err := open(ctx)
			if err != nil {
				return err
			}
			defer e.cleanup()
			return cloudErr(e.remove(ctx, req.SubjectID))
		},
		Scan: func(ctx context.Context, req dashapi.CloudScanRequest) (dashapi.CloudScanResult, error) {
			if !cloudScanMu.TryLock() {
				return dashapi.CloudScanResult{}, dashapi.ErrCloudBusy
			}
			defer cloudScanMu.Unlock()
			e, err := open(ctx)
			if err != nil {
				return dashapi.CloudScanResult{}, err
			}
			defer e.cleanup()
			rep, err := e.scan(ctx, req.SubjectID, req.Services, 0)
			if err != nil {
				return dashapi.CloudScanResult{}, cloudErr(err)
			}
			out := cloudScanResultOf(rep)
			if a, _, aerr := e.account(ctx, req.SubjectID); aerr == nil {
				out.Fix = cloudResultFix(loadSecFixEnvAt(configPath), out, a)
			}
			return out, nil
		},
		Import: func(ctx context.Context, req dashapi.CloudImportRequest) (dashapi.CloudScanResult, error) {
			if req.Path == "" || !filepath.IsAbs(req.Path) {
				return dashapi.CloudScanResult{}, fmt.Errorf("%w: name the results file by its full path", dashapi.ErrCloudBadRequest)
			}
			e, err := open(ctx)
			if err != nil {
				return dashapi.CloudScanResult{}, err
			}
			defer e.cleanup()
			rep, err := e.importFile(ctx, req.SubjectID, req.Path)
			if err != nil {
				return dashapi.CloudScanResult{}, cloudErr(err)
			}
			out := cloudScanResultOf(rep)
			if a, _, aerr := e.account(ctx, req.SubjectID); aerr == nil {
				out.Fix = cloudResultFix(loadSecFixEnvAt(configPath), out, a)
			}
			return out, nil
		},
		Prowler: prowlerInstallState,
		InstallProwler: func(ctx context.Context, req dashapi.ProwlerInstallRequest) (dashapi.ProwlerInstallState, error) {
			if !securitySelected(componentSnapshotFor(configPath), seccloud.ComponentID) {
				return dashapi.ProwlerInstallState{}, dashapi.ErrCloudNotSelected
			}
			return startProwlerInstall(ctx, configPath, req.Accept)
		},
	}
}

// cloudErr maps the package's refusals to the seam's. The message stays
// the package's own sentence; the seam's error is only matched on.
func cloudErr(err error) error {
	rows := []struct{ from, to error }{
		{seccloud.ErrNotRegistered, dashapi.ErrCloudNotRegistered},
		{seccloud.ErrForeignResults, dashapi.ErrCloudForeign},
		{seccloud.ErrNotOCSF, dashapi.ErrCloudBadRequest},
		{seccloud.ErrService, dashapi.ErrCloudBadRequest},
		{seccloud.ErrForbiddenArg, dashapi.ErrCloudBadRequest},
		{seccloud.ErrNotProwler, dashapi.ErrCloudBadRequest},
	}
	for _, r := range rows {
		if errors.Is(err, r.from) {
			return seamErr{seam: r.to, err: err}
		}
	}
	return err
}

// seamErr reads as the package's error and matches the seam's too.
type seamErr struct{ seam, err error }

func (e seamErr) Error() string   { return e.err.Error() }
func (e seamErr) Unwrap() []error { return []error{e.seam, e.err} }

func cloudStateOf(compiled, selected bool, p prowler, found bool, accts []seccloud.Account, rows []store.SecSubject) dashapi.CloudState {
	st := dashapi.CloudState{Compiled: compiled, Selected: selected, ProwlerFound: found, ProwlerVersion: p.version, ProwlerTested: p.tested, TestedVersion: seccloud.TestedVersion, Beta: seccloud.BetaNote, Accounts: []dashapi.CloudAccount{}}
	st.ProwlerManaged = p.managed
	for _, info := range seccloud.Providers() {
		cp := dashapi.CloudProvider{
			ID: string(info.Provider), Name: info.Name, AccountWord: info.AccountWord, Login: info.Login, Roles: info.Roles, NeedsProfile: info.NeedsProfile,
			ProfileOptional: info.ProfileOptional, ProfileWord: info.ProfileWord, Engine: string(info.Engine), StandIn: info.StandIn,
		}
		if pr, ok := secfix.ProviderFor(cp.ID); ok {
			_, err := exec.LookPath(pr.CLI)
			cp.CLIFound = err == nil
		}
		st.Providers = append(st.Providers, cp)
	}
	for i, a := range accts {
		st.Accounts = append(st.Accounts, cloudAccountOf(a, rows[i]))
	}
	return st
}

func cloudAccountOf(a seccloud.Account, row store.SecSubject) dashapi.CloudAccount {
	ca := dashapi.CloudAccount{SubjectID: a.SubjectID(), RootHash: row.RootHash, Provider: string(a.Provider), Account: a.ID, Profile: a.Profile, Endpoint: a.Endpoint, Label: row.Label}
	if a.Registered() {
		ca.AcceptedAt = a.AcceptedAt.UTC().Format(time.RFC3339)
	}
	if !row.LastRunAt.IsZero() {
		ca.LastRunAt = row.LastRunAt.UTC().Format(time.RFC3339)
	}
	return ca
}

func cloudScanResultOf(rep cloudScanReport) dashapi.CloudScanResult {
	r := rep.Results
	cov := rep.Result.Coverage
	out := dashapi.CloudScanResult{
		SubjectID: rep.SubjectID, RootHash: rep.RootHash, Label: rep.Label,
		Outcome: string(cov.Outcome), Reason: cov.Reason, ReasonText: cloudReasonText(cov.Reason),
		Passed: r.Passed, Failed: r.Failed, Muted: r.Muted, Checks: r.Checks, Errors: r.Errors, NotChecked: r.NotChecked,
		New: rep.New, Closed: rep.Closed, Notes: cov.Notes, ProwlerError: rep.ProwlerError,
	}
	if out.NotChecked == nil {
		out.NotChecked = []string{}
	}
	return out
}

// cloudFixes are the Cloud card's reasons: the component, then Prowler,
// then per provider its command line and its sign-in (the vendor's own,
// typed into a terminal on this machine). A sign-in step is always offered:
// whether a sign-in is still valid is only known when Prowler runs.
func cloudFixes(fx secFixEnv, st dashapi.CloudState, accts []seccloud.Account) []dashapi.Fix {
	if f := fx.componentFix(secfix.Cloud, seccloud.ComponentID, secfix.CloudOff, secfix.CloudOrgBlocked); f != nil {
		return []dashapi.Fix{*f}
	}
	out := []dashapi.Fix{}
	switch {
	case !st.ProwlerFound && prowlerInstallFailed():
		out = append(out, fx.fix(secfix.Cloud, secfix.CloudProwlerInstallFailed, secfix.Params{}))
	case !st.ProwlerFound:
		out = append(out, fx.fix(secfix.Cloud, secfix.CloudProwlerMissing, secfix.Params{}))
	case !st.ProwlerTested:
		out = append(out, fx.fix(secfix.Cloud, secfix.CloudProwlerUntested, secfix.Params{}))
	}
	for _, cp := range st.Providers {
		p := secfix.Params{ProviderID: cp.ID}
		for _, a := range accts {
			if string(a.Provider) == cp.ID && a.Registered() {
				p.Profile, p.LocalEndpoint = a.Profile, a.Endpoint != ""
				break
			}
		}
		if !cp.CLIFound {
			out = append(out, fx.fix(secfix.Cloud, secfix.CloudCLIMissing, p))
		}
		if pr, ok := secfix.ProviderFor(cp.ID); ok && pr.KeyPage != "" {
			out = append(out, fx.fix(secfix.Cloud, secfix.CloudReadKey, p))
		}
		signIn := secfix.CloudSignIn
		if cp.Engine == string(seccloud.EngineObserver) {
			signIn = secfix.CloudSignInKey
		}
		out = append(out, fx.fix(secfix.Cloud, signIn, p))
	}
	return out
}

// cloudResultFix is a scan's reason with its fix, for the account scanned.
func cloudResultFix(fx secFixEnv, r dashapi.CloudScanResult, a seccloud.Account) *dashapi.Fix {
	if r.Reason == "" {
		return nil
	}
	f := fx.fix(secfix.Cloud, r.Reason, secfix.Params{ProviderID: string(a.Provider), Profile: a.Profile, LocalEndpoint: a.Endpoint != ""})
	return &f
}
