//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestHostedLaunchProfile: a launch's chosen profile is read only on a row
// whose template is a setup (SandHold's profiles) and only in a profile
// name's shape; an empty one keeps the configured default.
func TestHostedLaunchProfile(t *testing.T) {
	setup := sandboxremote.Vendor{Name: "SandHold", TemplateIsSetup: true}
	other := sandboxremote.Vendor{Name: "Other"}
	for _, tc := range []struct {
		name   string
		asked  string
		v      sandboxremote.Vendor
		want   string
		refuse string
	}{
		{"none", "", setup, "", ""},
		{"blank", "   ", other, "", ""},
		{"a profile", " tools ", setup, "tools", ""},
		{"not a setup row", "tools", other, "", "profile_not_offered"},
		{"upper case", "Tools", setup, "", "profile_name_invalid"},
		{"a path", "../tools", setup, "", "profile_name_invalid"},
		{"too long", "a234567890123456789012345678901234567890x", setup, "", "profile_name_invalid"},
	} {
		got, refusal := hostedLaunchProfile(tc.asked, tc.v)
		code := ""
		if refusal != nil {
			code = refusal.Code
		}
		if got != tc.want || code != tc.refuse {
			t.Errorf("%s: got %q, refusal %q; want %q, %q", tc.name, got, code, tc.want, tc.refuse)
		}
	}
}

// TestHostedLaunchDelivery: the launch's chosen profile replaces the
// configured template for the tool delivery and is marked as the launch's
// own profile (read before the create), a refusal of the profile comes back
// typed (the dialog reads its code), and an empty choice keeps the
// configured template on its own path (not read as a profile).
func TestHostedLaunchDelivery(t *testing.T) {
	setup := sandboxremote.Vendor{Name: "SandHold", TemplateIsSetup: true}
	other := sandboxremote.Vendor{Name: "Other"}
	tmpl, fromProfile, install, err := hostedLaunchDelivery("claude-code", "tools", "base", vocab.TierInternet, other)
	var r *dashapi.SandboxStepRefusal
	if !errors.As(err, &r) || r.Code != "profile_not_offered" || tmpl != "" || fromProfile || install != nil {
		t.Fatalf("a profile on a row without profiles: got %q, %v, %v; want the typed profile_not_offered refusal", tmpl, install, err)
	}
	for _, tc := range []struct {
		asked, configured, want string
		fromProfile             bool
	}{
		{"", "base", "base", false},
		{" tools ", "base", "tools", true},
		{"tools", "", "tools", true},
	} {
		tmpl, fromProfile, install, err := hostedLaunchDelivery("claude-code", tc.asked, tc.configured, vocab.TierInternet, setup)
		wantInstall, wantErr := hostedToolDelivery("claude-code", tc.want, vocab.TierInternet, setup)
		if fmt.Sprint(err) != fmt.Sprint(wantErr) || !reflect.DeepEqual(install, wantInstall) {
			t.Errorf("asked %q over %q: got %v, %v; want the delivery for %q: %v, %v", tc.asked, tc.configured, install, err, tc.want, wantInstall, wantErr)
		}
		if err == nil && (tmpl != tc.want || fromProfile != tc.fromProfile) {
			t.Errorf("asked %q over %q: template %q (from profile %v), want %q (%v)", tc.asked, tc.configured, tmpl, fromProfile, tc.want, tc.fromProfile)
		}
	}
}

// TestSandboxProfileRefusal: a launch's SandHold profile on a row that is
// not hosted (bubblewrap, any local driver) is refused with the typed
// profile_not_offered refusal, never ignored; a hosted row reads it, and no
// profile passes everywhere.
func TestSandboxProfileRefusal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		asked   string
		d       sandboxDriver
		refused bool
	}{
		{"bubblewrap", "tools", nil, true},
		{"a local driver", "tools", fakeWorktreeDriver{}, true},
		{"a hosted row", "tools", &hostedDriver{}, false},
		{"no profile on bubblewrap", "  ", nil, false},
		{"no profile on a local driver", "", fakeWorktreeDriver{}, false},
	} {
		err := sandboxProfileRefusal(tc.asked, tc.d)
		var r *dashapi.SandboxStepRefusal
		if tc.refused != (err != nil) || (tc.refused && (!errors.As(err, &r) || r.Code != "profile_not_offered")) {
			t.Errorf("%s: got %v, want refused %v with profile_not_offered", tc.name, err, tc.refused)
		}
	}
}
