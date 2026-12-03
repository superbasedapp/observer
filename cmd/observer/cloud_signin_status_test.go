//go:build !sbo_omit_cloud_intelligence

package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudcred"
	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/cloudsignin"
)

// TestCloudSignInStatusLines is the status block per derived state
// (RELAY-LT-1): the kind is named, a browser-connected sign-in is never called
// a --dev-token session, and an ended one says why and how to sign in again.
func TestCloudSignInStatusLines(t *testing.T) {
	now := time.Date(2026, 12, 2, 8, 7, 0, 0, time.UTC)
	cases := []struct {
		name    string
		v       cloudsignin.View
		want    []string
		notWant []string
	}{
		{
			name: "signed out",
			v:    cloudsignin.View{State: cloudsignin.StateSignedOut},
			want: []string{"not signed in", "observer connect"},
		},
		{
			name: "browser-connected, expired an hour ago, renews (the live case)",
			v: cloudsignin.View{
				State: cloudsignin.StateSignedIn, Kind: cloudsignin.KindBrowserConnect, Renews: cloudsignin.RenewsYes,
				ExpiresAt: now.Add(-time.Hour), RenewableUntil: now.Add(-time.Hour).Add(30 * 24 * time.Hour),
			},
			want:    []string{"browser-connected (observer connect)", "renewed automatically through this machine's device key", "every 30 days", "(expired; renewed on the next cloud call)"},
			notWant: []string{"dev-token", "cloud login"},
		},
		{
			name: "WorkOS",
			v:    cloudsignin.View{State: cloudsignin.StateSignedIn, Kind: cloudsignin.KindWorkOS, Renews: cloudsignin.RenewsYes, ExpiresAt: now.Add(time.Minute)},
			want: []string{"WorkOS (observer cloud login)", "persisted WorkOS sign-in", "token expires:"},
		},
		{
			name: "dev token",
			v:    cloudsignin.View{State: cloudsignin.StateSignedIn, Kind: cloudsignin.KindDevToken, Renews: cloudsignin.RenewsNo, ExpiresAt: now.Add(time.Minute)},
			want: []string{"--dev-token (local testing)", "renews itself:       no - when the API token expires, run `observer cloud login`"},
		},
		{
			name: "signed in with an older Observer",
			v:    cloudsignin.View{State: cloudsignin.StateSignedIn, Kind: cloudsignin.KindUnknown, Renews: cloudsignin.RenewsUnknown},
			want: []string{"unknown (signed in with an older Observer)", "renews itself:       unknown", "token expires:       unknown"},
		},
		{
			name: "disconnected in the portal",
			v: cloudsignin.View{
				State: cloudsignin.StateExpired, Kind: cloudsignin.KindBrowserConnect, Renews: cloudsignin.RenewsNo,
				Ended: cloudsignin.EndedMachineDisconnected,
			},
			want:    []string{"EXPIRED - this machine was disconnected from your superbased account", "observer connect"},
			notWant: []string{"cloud login", "token expires"},
		},
		{
			name:    "a --dev-token that ran out",
			v:       cloudsignin.View{State: cloudsignin.StateExpired, Kind: cloudsignin.KindDevToken, Renews: cloudsignin.RenewsNo},
			want:    []string{"EXPIRED - the API token expired and nothing renews it", "observer cloud login"},
			notWant: []string{"observer connect"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := strings.Join(cloudSignInStatusLines(tc.v, now), "\n")
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in:\n%s", w, out)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(out, w) {
					t.Errorf("unexpected %q in:\n%s", w, out)
				}
			}
		})
	}
}

// TestCloudStatusNamesABrowserConnectedSignIn reproduces the live status line
// (RELAY-LT-1: "sign-in (WorkOS): not present (a --dev-token session stores
// none)" for a browser-connected machine) against a server that fails the
// test on any request, then the ended case.
func TestCloudStatusNamesABrowserConnectedSignIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("status must make no network call, got %s %s", r.Method, r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	cfgPath, _, dir := writeCloudTestConfig(t)
	host := strings.ToLower(strings.Split(strings.TrimPrefix(srv.URL, "http://"), ":")[0])
	cred := cloudcred.OpenForHost(dir, host, nil)
	t.Cleanup(func() { _ = cred.Clear() })
	if err := cred.SaveAPIToken("tok-from-connect"); err != nil {
		t.Fatal(err)
	}
	save := func(r cloudsignin.Record) {
		t.Helper()
		r.TokenFP = cloudsignin.TokenFingerprint("tok-from-connect")
		raw, err := cloudsignin.Encode(r)
		if err != nil {
			t.Fatal(err)
		}
		rs, ok := cred.(cloudcred.SignInRecordStore)
		if !ok {
			t.Skip("this credential backend keeps no sign-in record")
		}
		if err := rs.SaveSignInRecord(raw); err != nil {
			t.Fatal(err)
		}
	}
	save(cloudsignin.Record{
		Kind: cloudsignin.KindBrowserConnect, Renewable: true, RenewIdleSeconds: 2592000,
		ExpiresAt: time.Now().Add(-time.Hour).UTC(),
	})
	out, err := runCloudCmd(t, "status", "--config", cfgPath, "--base-url", srv.URL)
	if err != nil {
		t.Fatalf("status: %v\n%s", err, out)
	}
	if !strings.Contains(out, "sign-in:             browser-connected (observer connect)") ||
		!strings.Contains(out, "renewed automatically through this machine's device key") || strings.Contains(out, "dev-token") {
		t.Fatalf("a browser-connected sign-in must be named and say it renews itself:\n%s", out)
	}

	save(cloudsignin.Record{Kind: cloudsignin.KindBrowserConnect, Renewable: true, Ended: cloudsignin.EndedMachineDisconnected})
	out, err = runCloudCmd(t, "status", "--config", cfgPath, "--base-url", srv.URL)
	if err != nil {
		t.Fatalf("status: %v\n%s", err, out)
	}
	if !strings.Contains(out, "EXPIRED - this machine was disconnected from your superbased account") || strings.Contains(out, "cloud login") {
		t.Fatalf("an ended sign-in must say why and never point at observer cloud login:\n%s", out)
	}
}

// TestCloudSignInEndedHint: a sign-in that ended on the device-key path
// carries its own recovery; anything else keeps the WorkOS one.
func TestCloudSignInEndedHint(t *testing.T) {
	ended := &cloudgateway.SignInEndedError{Kind: cloudsignin.KindBrowserConnect, Reason: cloudsignin.EndedIdle}
	if got := cloudSignInEndedHint(fmt.Errorf("pull: %w", ended)); strings.Contains(got, "cloud login") || !strings.Contains(got, "observer connect") {
		t.Fatalf("browser-connected hint = %q", got)
	}
	if got := cloudSignInEndedHint(cloudgateway.ErrSignInExpired); got != cloudSignInExpiredHint {
		t.Fatalf("WorkOS hint = %q", got)
	}
}

// TestFirstSignInExpired: the first expired-sign-in error is kept, other
// errors are ignored, and the sync error carries its recovery.
func TestFirstSignInExpired(t *testing.T) {
	ended := &cloudgateway.SignInEndedError{Kind: cloudsignin.KindBrowserConnect, Reason: cloudsignin.EndedMachineDisconnected}
	other := errors.New("network down")
	if got := firstSignInExpired(nil, other); got != nil {
		t.Fatalf("a non-sign-in error was kept: %v", got)
	}
	first := firstSignInExpired(nil, fmt.Errorf("drain: %w", ended))
	if first == nil {
		t.Fatal("an ended sign-in was not kept")
	}
	if got := firstSignInExpired(first, cloudgateway.ErrSignInExpired); got != first { //nolint:errorlint // identity: the function must return the first error itself, not a wrapper
		t.Fatalf("the first expired error was replaced: %v", got)
	}
	if msg := cloudSyncSignInError(first).Error(); strings.Contains(msg, "cloud login") || !strings.Contains(msg, "observer connect") {
		t.Fatalf("sync error = %q", msg)
	}
}
