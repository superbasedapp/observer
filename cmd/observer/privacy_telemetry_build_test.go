package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// privacy_telemetry_build_test.go pins `observer privacy`'s telemetry prose
// in every build (ledger PSA-2): a build with usage telemetry describes it
// and how to turn it off; a build without it (-tags sbo_omit_telemetry) says
// plainly that it has none and sends nothing, and names no `observer
// telemetry` command, since that verb is not in the build.

// privacyCmdOutput is the text report and the Long help of `observer
// privacy` on cfg, whitespace collapsed so a match may cross a line break.
func privacyCmdOutput(t *testing.T, cfg config.Config) (text, long string) {
	t.Helper()
	cmd := newPrivacyCmdWith(privacyDeps{loadConfig: func() (config.Config, error) { return cfg, nil }})
	cmd.SetArgs([]string{})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return strings.Join(strings.Fields(out.String()), " "), strings.Join(strings.Fields(cmd.Long), " ")
}

// telemetryVerbRe finds an `observer telemetry ...` command in a text.
var telemetryVerbRe = regexp.MustCompile(`observer telemetry [a-z][a-z-]*`)

func TestPrivacyTelemetryProseFollowsTheBuild(t *testing.T) {
	stubPrivacyTelemetryOn(t)
	text, long := privacyCmdOutput(t, config.Default())
	var lane privacyLane
	for _, l := range buildPrivacyLanes() {
		if l.ID == "usage-telemetry" {
			lane = l
		}
	}
	if lane.ID == "" {
		t.Fatal("no usage-telemetry lane in the report")
	}

	inBuild := !compiledOut("telemetry")
	tests := []struct {
		name    string
		got     string
		want    []string // with usage telemetry in the build
		wantOut []string // without it
	}{
		{
			"help: what the report reads", long,
			[]string{"beyond your config file and the small telemetry records beside your database"},
			[]string{"beyond your config file - it's a report"},
		},
		{
			"help: the automatic requests", long,
			[]string{"usage telemetry at the content-free baseline tier", "'observer telemetry consent off' turns it off"},
			[]string{"This build has no usage telemetry (the telemetry component is compiled out), so it sends none."},
		},
		{
			"report: the closing paragraph", text,
			[]string{"content-free usage telemetry above", "'observer telemetry consent off' turns it off"},
			[]string{"This build has no usage telemetry and sends none."},
		},
		{
			"report: the usage-telemetry lane", lane.Default + " | " + lane.TurnOff + " | " + lane.Sends,
			[]string{"on | `observer telemetry consent off`, or `OBSERVER_TELEMETRY=off`"},
			[]string{"not in this build | nothing to turn off | nothing: this build has no usage telemetry"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			want, not := tc.want, tc.wantOut
			if !inBuild {
				want, not = tc.wantOut, tc.want
			}
			for _, w := range want {
				if !strings.Contains(tc.got, w) {
					t.Errorf("missing %q in %q", w, tc.got)
				}
			}
			for _, w := range not {
				if strings.Contains(tc.got, w) {
					t.Errorf("names %q in a build where it is untrue: %q", w, tc.got)
				}
			}
		})
	}

	// Every `observer telemetry` command the report or its help names is
	// a verb this build has: none at all in a build without telemetry.
	for _, src := range []string{text, long} {
		for _, verb := range telemetryVerbRe.FindAllString(src, -1) {
			if !inBuild {
				t.Errorf("a build without telemetry names %q", verb)
				continue
			}
			args := strings.Fields(strings.TrimPrefix(verb, "observer "))
			found, rest, err := newRootCmd().Find(args)
			if err != nil || len(rest) != 0 || found.Name() != args[len(args)-1] {
				t.Errorf("%q is not a command of this build (found %v, rest %v, err %v)", verb, found, rest, err)
			}
		}
	}
}
