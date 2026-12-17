//go:build !sbo_omit_security && !sbo_omit_security_secret_check

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secdetect"
	"github.com/marmutapp/superbased-observer/internal/secfix"
	"github.com/marmutapp/superbased-observer/internal/secliveness"
	"github.com/marmutapp/superbased-observer/internal/seclivenessnet"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_secret_check_dashboard.go is the dashboard seam of a secret
// finding's "Check if this still works" button (dashapi.SecuritySecretCheck,
// lane S9): the same gate, accept record and check the CLI verb uses
// (security_secret_check.go), so the dashboard never links the sender
// (internal/seclivenessnet) or sees the value. One check at a time.

// secretCheckDashRun serializes the dashboard's checks.
var secretCheckDashRun sync.Mutex

// secretCheckDashErr maps a refusal to the seam's error, with the CLI's
// sentence kept as the detail.
func secretCheckDashErr(err error) error {
	var org secretCheckOrgOff
	var need secretCheckAcceptNeeded
	switch {
	case errors.As(err, &need):
		return dashapi.SecretCheckAcceptNeeded{Issuer: need.issuer.ID}
	case errors.Is(err, errSecretCheckNotSelected):
		return fmt.Errorf("%w: %s", dashapi.ErrSecretCheckNotSelected, err.Error())
	case errors.As(err, &org):
		return fmt.Errorf("%w: %s", dashapi.ErrSecretCheckOrgOff, err.Error())
	case errors.Is(err, errSecretCheckNotAccepted):
		return fmt.Errorf("%w: %s", dashapi.ErrSecretCheckNotAccepted, err.Error())
	case errors.Is(err, errSecretCheckBadIssuer):
		return fmt.Errorf("%w: %s", dashapi.ErrSecretCheckBadIssuer, err.Error())
	case errors.Is(err, errSecretCheckUnknown), errors.Is(err, errSecretCheckNotOpen), errors.Is(err, errSecretCheckNoProject):
		return fmt.Errorf("%w: %s", dashapi.ErrSecretCheckBadFinding, err.Error())
	}
	return err
}

// secretCheckRules are the finding rules issuer i checks.
func secretCheckRules(i secliveness.Issuer) []string {
	out := []string{}
	for _, t := range i.Types {
		out = append(out, secdetect.SecretRulePrefix+t)
	}
	return out
}

// securitySecretCheckDash returns the seam for the config at configPath.
func securitySecretCheckDash(configPath string, database *sql.DB) *dashapi.SecuritySecretCheck {
	return &dashapi.SecuritySecretCheck{
		State: func(context.Context) dashapi.SecretCheckState {
			st := dashapi.SecretCheckState{Issuers: []dashapi.SecretCheckIssuer{}, GenericRules: []string{}}
			for _, t := range secliveness.GenericTypes() {
				st.GenericRules = append(st.GenericRules, secdetect.SecretRulePrefix+t)
			}
			for _, i := range secliveness.Issuers() {
				st.Issuers = append(st.Issuers, dashapi.SecretCheckIssuer{
					ID: i.ID, Name: i.Name, RevokeURL: i.RevokeURL, Rules: secretCheckRules(i),
					AcceptText: secliveness.AcceptText(i),
				})
			}
			st.Fix = loadSecFixEnvAt(configPath).componentFix(secfix.SecretCheck, secliveness.ComponentID, secfix.SecretCheckOff, secfix.SecretCheckOrgBlocked)
			e, err := openSecretCheckEnvAt(configPath)
			var org secretCheckOrgOff
			switch {
			case errors.As(err, &org):
				st.Selected, st.Blocked = true, org.Error()
				return st
			case err != nil:
				return st
			}
			st.Selected = true
			for k := range st.Issuers {
				if c := e.consent(st.Issuers[k].ID); c.Accepted() {
					st.Issuers[k].Accepted, st.Issuers[k].AcceptedOn = true, c.Surface
					st.Issuers[k].AcceptedAt = c.AcceptedAt.UTC().Format(time.RFC3339)
				}
			}
			return st
		},
		Accept: func(_ context.Context, req dashapi.SecretCheckAcceptRequest) error {
			e, err := openSecretCheckEnvAt(configPath)
			if err != nil {
				return secretCheckDashErr(err)
			}
			return secretCheckDashErr(e.accept(req.Issuer, "dashboard", time.Now()))
		},
		Run: func(ctx context.Context, req dashapi.SecretCheckRequest) (dashapi.SecretCheckResult, error) {
			e, err := openSecretCheckEnvAt(configPath)
			if err != nil {
				return dashapi.SecretCheckResult{}, secretCheckDashErr(err)
			}
			if !secretCheckDashRun.TryLock() {
				return dashapi.SecretCheckResult{}, dashapi.ErrSecretCheckBusy
			}
			defer secretCheckDashRun.Unlock()
			r, err := e.check(ctx, store.New(database), req.FindingID, "", "dashboard", seclivenessnet.Send, time.Now())
			if err != nil {
				return dashapi.SecretCheckResult{}, secretCheckDashErr(err)
			}
			return dashapi.SecretCheckResult(r), nil
		},
	}
}
