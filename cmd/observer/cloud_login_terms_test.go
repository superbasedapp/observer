//go:build !sbo_omit_cloud_intelligence

package main

import (
	"bytes"
	"context"
	"io"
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

// L2 (2026-12-06), fork review CLD-3: `observer cloud login` creates an
// account only with the Terms and Privacy Policy accepted. They are shown
// first; at a terminal the person is always asked, [y/N] with no as the
// default, even with --accept-terms; with no terminal only --accept-terms
// accepts. An existing account signs in as before.
func TestCloudLoginNeedsTermsForNewAccount(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		terminal bool
		flag     bool
		answer   string
		accepted bool
		errHas   string
	}{
		{name: "no terminal, no flag", answer: "y\n", errHas: "in a terminal"},
		{name: "no terminal, flag", flag: true, accepted: true},
		{name: "terminal, yes", terminal: true, answer: "y\n", accepted: true},
		{name: "terminal, yes spelled out", terminal: true, answer: "Yes\n", accepted: true},
		{name: "terminal, enter takes the default no", terminal: true, answer: "\n", errHas: "not accepted"},
		{name: "terminal, no", terminal: true, answer: "n\n", errHas: "not accepted"},
		{name: "terminal, flag still asks", terminal: true, flag: true, answer: "\n", errHas: "not accepted"},
		{name: "terminal, flag and yes", terminal: true, flag: true, answer: "y\n", accepted: true},
	}
	orig := cloudLoginIsTerminal
	t.Cleanup(func() { cloudLoginIsTerminal = orig })
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cloudLoginIsTerminal = func(io.Reader) bool { return c.terminal }
			var out bytes.Buffer
			g := &termsGW{}
			err := bootstrapExchangeWithTerms(ctx, &out, strings.NewReader(c.answer), g, c.flag)
			if c.accepted {
				if err != nil || len(g.accepted) != 1 || g.accepted[0] != "terms:2026-12-03,privacy:4" {
					t.Fatalf("err %v, accepted %v, want the cloud's list accepted", err, g.accepted)
				}
			} else if err == nil || !strings.Contains(err.Error(), c.errHas) || len(g.accepted) != 0 {
				t.Fatalf("err %v, accepted %v, want nothing accepted and %q", err, g.accepted, c.errHas)
			}
			for _, want := range []string{"Terms of Service (version 2026-12-03): https://superbased.app/terms", "Privacy Policy (version 4)"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output lacks %q:\n%s", want, out.String())
				}
			}
			asked := strings.Contains(out.String(), "[y/N]")
			if asked != c.terminal {
				t.Errorf("asked = %v, want %v", asked, c.terminal)
			}
		})
	}
	old := &termsGW{existing: true}
	if err := bootstrapExchangeWithTerms(ctx, &bytes.Buffer{}, strings.NewReader(""), old, false); err != nil || len(old.accepted) != 0 {
		t.Fatalf("existing account: %v %v", err, old.accepted)
	}
}
