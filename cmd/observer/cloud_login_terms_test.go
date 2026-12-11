//go:build !sbo_omit_cloud_intelligence

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudclient"
	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
)

type termsGW struct {
	existing bool
	accepted []string
}

func (g *termsGW) BootstrapExchange(context.Context) error {
	if g.existing {
		return nil
	}
	return &cloudgateway.SignupRequired{
		Message: "no Observer Cloud account yet", Accept: "terms:2026-12-03,privacy:4",
		Documents: []cloudclient.SignupDocument{
			{Doc: "terms", Version: "2026-12-03", Title: "Terms of Service", URL: "https://superbased.app/terms"},
			{Doc: "privacy", Version: "4", Title: "Privacy Policy", URL: "https://superbased.app/privacy"},
		},
	}
}

func (g *termsGW) BootstrapExchangeAccepting(_ context.Context, accept string) error {
	g.accepted = append(g.accepted, accept)
	return nil
}

// L2 (2026-12-06): `observer cloud login` creates an account only with the
// Terms and Privacy Policy accepted: shown, then --accept-terms (or yes at
// a terminal) sends the cloud's list; without it nothing is created; an
// existing account signs in as before.
func TestCloudLoginNeedsTermsForNewAccount(t *testing.T) {
	ctx := context.Background()
	var out bytes.Buffer
	g := &termsGW{}
	err := bootstrapExchangeWithTerms(ctx, &out, strings.NewReader("y\n"), g, false)
	if err == nil || !strings.Contains(err.Error(), "--accept-terms") || len(g.accepted) != 0 {
		t.Fatalf("no flag, not a terminal: %v, accepted %v", err, g.accepted)
	}
	for _, want := range []string{"Terms of Service (version 2026-12-03): https://superbased.app/terms", "Privacy Policy (version 4)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if err := bootstrapExchangeWithTerms(ctx, &out, strings.NewReader(""), g, true); err != nil || len(g.accepted) != 1 || g.accepted[0] != "terms:2026-12-03,privacy:4" {
		t.Fatalf("--accept-terms: %v, accepted %v", err, g.accepted)
	}
	old := &termsGW{existing: true}
	if err := bootstrapExchangeWithTerms(ctx, &out, strings.NewReader(""), old, false); err != nil || len(old.accepted) != 0 {
		t.Fatalf("existing account: %v %v", err, old.accepted)
	}
}
