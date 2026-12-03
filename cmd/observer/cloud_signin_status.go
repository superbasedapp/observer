//go:build !sbo_omit_cloud_intelligence

package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/cloudsignin"
)

// cloud_signin_status.go renders the sign-in block of `observer cloud
// status` from the one derived view (internal/cloudsignin, read through
// cloudgateway.SignInView): which kind of sign-in this is, whether it renews
// itself, and when the API token expires (RELAY-LT-1: a browser-connected
// sign-in used to be reported as a --dev-token session). Local facts only,
// no network call.

// cloudStatusTimeLayout is how status prints a token expiry.
const cloudStatusTimeLayout = "2006-01-02 15:04 MST"

// cloudRenewsText says how each kind renews, for a sign-in that does.
var cloudRenewsText = map[cloudsignin.Kind]string{
	cloudsignin.KindWorkOS:         "yes - an expired API token is re-exchanged automatically through the persisted WorkOS sign-in",
	cloudsignin.KindBrowserConnect: "yes - an expired API token is renewed automatically through this machine's device key, while the machine stays connected in the portal and is used at least every %s",
}

// cloudSignInStatusLines renders the sign-in block for view v at now.
func cloudSignInStatusLines(v cloudsignin.View, now time.Time) []string {
	switch v.State {
	case cloudsignin.StateSignedOut:
		return []string{"  sign-in:             not signed in - sign in with `observer connect` (or `observer cloud login`)"}
	case cloudsignin.StateExpired:
		why := v.Ended.Text()
		if why == "" {
			why = "the API token expired and nothing renews it"
		}
		return []string{
			fmt.Sprintf("  sign-in:             EXPIRED - %s (%s)", why, v.Kind.Text()),
			"  renews itself:       no - " + cloudsignin.Recovery(v.Kind),
		}
	}
	lines := []string{"  sign-in:             " + v.Kind.Text()}
	switch v.Renews {
	case cloudsignin.RenewsYes:
		text := cloudRenewsText[v.Kind]
		if v.Kind == cloudsignin.KindBrowserConnect {
			text = fmt.Sprintf(text, cloudIdleText(v))
		}
		lines = append(lines, "  renews itself:       "+text)
	case cloudsignin.RenewsUnknown:
		lines = append(lines, "  renews itself:       unknown - a browser-connected sign-in renews itself on the next cloud call where this superbased cloud offers it; if a call says the sign-in expired, "+cloudsignin.Recovery(v.Kind))
	default:
		lines = append(lines, "  renews itself:       no - when the API token expires, "+cloudsignin.Recovery(v.Kind))
	}
	return append(lines, "  token expires:       "+cloudExpiryText(v, now))
}

// cloudIdleText is the idle limit in days (30 days when not recorded).
func cloudIdleText(v cloudsignin.View) string {
	if v.RenewableUntil.IsZero() || v.ExpiresAt.IsZero() {
		return "30 days"
	}
	days := int(v.RenewableUntil.Sub(v.ExpiresAt).Round(24*time.Hour) / (24 * time.Hour))
	if days == 1 {
		return "day"
	}
	return fmt.Sprintf("%d days", days)
}

// cloudExpiryText says when the stored token expires, or that it already did
// and renews on the next call.
func cloudExpiryText(v cloudsignin.View, now time.Time) string {
	if v.ExpiresAt.IsZero() {
		return "unknown (not recorded at sign-in)"
	}
	at := v.ExpiresAt.Local().Format(cloudStatusTimeLayout)
	if now.Before(v.ExpiresAt) {
		return at
	}
	if v.Renews == cloudsignin.RenewsYes {
		return at + " (expired; renewed on the next cloud call)"
	}
	return at + " (expired)"
}

// cloudSignInEndedHint is the recovery line for an expired sign-in that a
// cloud call reported: the reason and recovery of a sign-in that ended on the
// device-key path (never `observer cloud login` for a browser-connected
// machine), else the WorkOS one.
func cloudSignInEndedHint(err error) string {
	var ended *cloudgateway.SignInEndedError
	if errors.As(err, &ended) {
		return ended.Error()
	}
	return cloudSignInExpiredHint
}

// firstSignInExpired keeps the first expired-sign-in error seen: prev when
// one is already held, else err when it is one, else nil.
func firstSignInExpired(prev, err error) error {
	if prev != nil {
		return prev
	}
	if errors.Is(err, cloudgateway.ErrSignInExpired) {
		return err
	}
	return nil
}

// cloudSyncSignInError is what observer cloud sync exits with when the
// sign-in could not be renewed, so the auto-sync subprocess surfaces it.
func cloudSyncSignInError(err error) error {
	return errors.New(cloudSignInEndedHint(err) + " (the sign-in could not be renewed; nothing syncs until then)")
}
