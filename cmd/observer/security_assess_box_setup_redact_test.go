//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// unreadSecretsSetup is a boxSetup whose profiles read and whose secret list failed: its
// Facts carry the failure's words, which may hold what the node echoed back.
type unreadSecretsSetup struct{ words string }

func (u unreadSecretsSetup) Facts(context.Context) (dashapi.BoxSetup, error) {
	return dashapi.BoxSetup{Run: dashapi.BoxProfile{Exists: true}, ReviewErr: u.words}, nil
}

func (unreadSecretsSetup) OfferProfiles(context.Context, bool) ([]dashapi.BoxProfileResult, error) {
	return nil, nil
}

func (unreadSecretsSetup) OfferReviewProfile(context.Context, string) (dashapi.BoxProfileResult, error) {
	return dashapi.BoxProfileResult{}, nil
}

// noCallClient is a non-nil wire client that must never be called: readSetup reads
// profiles through the row's setup, never through the box client.
type noCallClient struct{ sandboxremote.Client }

// TestReadSetupRemovesTheCredentialFromAFailedSecretList: the words of a failed secret
// list reach the plan, the dashboard and the run record, so the row's credential comes
// out of them first, as it does from a failed profile read. A node's error text can
// echo the request's header or the value that was asked for.
func TestReadSetupRemovesTheCredentialFromAFailedSecretList(t *testing.T) {
	const credential = "test-credential-value-0123456789"
	words := "read the sandbox's secrets: the node answered 500 for bearer " + credential
	d := boxRowDef{
		ID: "zz-fake", Label: "Fake Sandbox Co", Connected: true,
		Open: func(context.Context) (boxConn, error) {
			return boxConn{
				Client: noCallClient{},
				Cred:   sandboxremote.Credential{Provider: "zz-fake", Fields: map[string]string{"token": credential}},
			}, nil
		},
		Setup: boxSetupRow{
			PlaceholderPrefix: "ph-",
			Open:              func(boxConn) (boxSetup, bool) { return unreadSecretsSetup{words: words}, true },
		},
	}
	out := (&boxWire{}).readSetup(context.Background(), d)
	if !out.Offered || !out.Run.Exists || out.ReadErr != "" || out.PlaceholderPrefix != "ph-" {
		t.Fatalf("the profiles were not read beside the failed secret list: %+v", out)
	}
	if strings.Contains(out.ReviewErr, credential) {
		t.Fatalf("the credential is in the words of the failed secret list: %q", out.ReviewErr)
	}
	if !strings.Contains(out.ReviewErr, "[redacted]") || !strings.Contains(out.ReviewErr, "the node answered 500") {
		t.Errorf("the words were not kept with the credential taken out: %q", out.ReviewErr)
	}
}
