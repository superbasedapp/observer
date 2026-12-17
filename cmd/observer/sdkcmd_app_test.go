package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/sdkcredsvc"
)

// appMinter is an organization that binds the key to the service asked
// (bind false: an organization older than app binding, which ignores it).
type appMinter struct {
	bind bool
	reqs []orgcontract.SDKCredentialRequest
}

func (a *appMinter) MintSDKCredential(_ context.Context, in orgcontract.SDKCredentialRequest) (orgcontract.SDKCredentialMinted, error) {
	a.reqs = append(a.reqs, in)
	out := orgcontract.SDKCredentialMinted{CredID: "c1", KeyID: "ik_app", Credential: "ik_app.s3cret", GatewayURL: "https://gw.example.com"}
	if a.bind {
		out.Service = in.Service
	}
	return out, nil
}

func (a *appMinter) RevokeSDKCredential(context.Context, orgcontract.SDKCredentialRequest) (orgcontract.SDKCredentialRevoked, error) {
	return orgcontract.SDKCredentialRevoked{}, nil
}

// TestSDKSignInAppFlagIsRepeatable: --app may be given more than once (and
// as a comma list), so naming two apps reaches the one-app rule instead of
// cobra quietly keeping the last value.
func TestSDKSignInAppFlagIsRepeatable(t *testing.T) {
	f := newSDKSignInCmd().Flags().Lookup("app")
	if f == nil || f.Value.Type() != "stringArray" {
		t.Fatalf("--app flag = %+v", f)
	}
}

// TestSDKSignInRequestTable: what `observer sdk sign-in` asks about the
// key's app, one case per source (flag, prompt, neither).
func TestSDKSignInRequestTable(t *testing.T) {
	cases := []struct {
		name       string
		flag       []string
		changed    bool
		promptable bool
		answer     string
		want       sdkcredsvc.SignInRequest
		asked      bool
	}{
		{"flag", []string{"checkout"}, true, true, "ignored", sdkcredsvc.SignInRequest{Apps: []string{"checkout"}, AppGiven: true}, false},
		{"flag twice", []string{"checkout", "billing"}, true, false, "", sdkcredsvc.SignInRequest{Apps: []string{"checkout", "billing"}, AppGiven: true}, false},
		{"empty flag asks for no app", []string{""}, true, true, "", sdkcredsvc.SignInRequest{Apps: []string{""}, AppGiven: true}, false},
		{"terminal answer", nil, false, true, " checkout ", sdkcredsvc.SignInRequest{Apps: []string{"checkout"}, AppGiven: true}, true},
		{"terminal, Enter", nil, false, true, "", sdkcredsvc.SignInRequest{}, true},
		{"no terminal, no flag", nil, false, false, "", sdkcredsvc.SignInRequest{}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			asked := false
			got, err := sdkSignInRequest(c.flag, c.changed, c.promptable, func() (string, error) {
				asked = true
				return c.answer, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if asked != c.asked || got.AppGiven != c.want.AppGiven || strings.Join(got.Apps, "|") != strings.Join(c.want.Apps, "|") {
				t.Fatalf("got %+v asked=%v, want %+v asked=%v", got, asked, c.want, c.asked)
			}
		})
	}
}

// TestSDKAskAppPrompt: the terminal question names the app's service.name
// and what Enter does.
func TestSDKAskAppPrompt(t *testing.T) {
	var prompt bytes.Buffer
	got, err := sdkAskApp(strings.NewReader("checkout\n"), &prompt, "")
	if err != nil || got != "checkout" {
		t.Fatalf("answer %q %v", got, err)
	}
	if !strings.Contains(prompt.String(), "service.name") || !strings.Contains(prompt.String(), "Enter for none") {
		t.Fatalf("prompt = %q", prompt.String())
	}
	prompt.Reset()
	if _, err := sdkAskApp(strings.NewReader("\n"), &prompt, "checkout"); err != nil || !strings.Contains(prompt.String(), "Enter keeps checkout") {
		t.Fatalf("prompt = %q %v", prompt.String(), err)
	}
}

// TestSDKSignInPrintsTheAppAndTheFix: after a sign-in the output names the
// key's app; an unbound key says what will not work and exactly how to fix
// it (finding AE-2); two apps are refused before anything is minted.
func TestSDKSignInPrintsTheAppAndTheFix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no SDK key file on windows")
	}
	cfg := config.Default()
	cfg.Observability.Enabled = true
	org := sdkcredsvc.OrgDashboard{OrgID: "o1", Base: "https://acme.superbased.app"}
	run := func(m *appMinter, svc sdkcredsvc.Service, in sdkcredsvc.SignInRequest) (string, error) {
		res, err := sdkSignIn(context.Background(), svc, m, in, org)
		if err != nil {
			return "", err
		}
		var out bytes.Buffer
		printSDKSignIn(&out, cfg, res)
		return out.String(), nil
	}
	svc := sdkcredsvc.Service{Dir: filepath.Join(t.TempDir(), "sdk")}

	m := &appMinter{bind: true}
	out, err := run(m, svc, sdkcredsvc.SignInRequest{Apps: []string{"Checkout"}, AppGiven: true})
	if err != nil {
		t.Fatal(err)
	}
	if m.reqs[0].Service != "checkout" || !strings.Contains(out, "bound to app: checkout") || strings.Contains(out, "key_not_bound") {
		t.Fatalf("bound sign-in: request %+v\n%s", m.reqs, out)
	}

	out, err = run(&appMinter{bind: true}, svc, sdkcredsvc.SignInRequest{Apps: []string{""}, AppGiven: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"bound to no app", "key_not_bound", "observer sdk sign-in --app <your app's service.name>", "Settings > Apps & SDKs", "https://acme.superbased.app/settings?section=apps-sdks#sdk-unbound-keys"} {
		if !strings.Contains(out, want) {
			t.Errorf("unbound sign-in output lacks %q:\n%s", want, out)
		}
	}

	m = &appMinter{bind: true}
	if _, err := run(m, svc, sdkcredsvc.SignInRequest{Apps: []string{"checkout", "billing"}, AppGiven: true}); !errors.Is(err, sdkcredsvc.ErrOneAppPerKey) || len(m.reqs) != 0 {
		t.Fatalf("two apps: %v, %d mints", err, len(m.reqs))
	}
}
