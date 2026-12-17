package main

import (
	"context"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/componentsvc"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/diag"
)

func checkByName(cs []diag.Check, name string) (diag.Check, bool) {
	for _, c := range cs {
		if c.Name == name {
			return c, true
		}
	}
	return diag.Check{}, false
}

// TestComponentsDoctorChecks walks the section's rows: a legacy install gets
// one OK selection line and no leftover probe; a configured selection
// reports its problems; the leftover probe turns Observer entries an
// inactive component left in other tools' config into a WARN naming the
// teardown command.
func TestComponentsDoctorChecks(t *testing.T) {
	ctx := context.Background()
	t.Run("legacy", func(t *testing.T) {
		called := false
		cs := componentsDoctorChecks(ctx, componentstate.Legacy(), func(context.Context, []string) ([]componentsvc.StepOutcome, error) {
			called = true
			return nil, nil
		})
		sel, ok := checkByName(cs, "components.selection")
		// T-732 / T-739: the line names what is active (every component, or
		// the build's defaults with the count), not "as before".
		if !ok || sel.Status != diag.StatusOK || !(strings.Contains(sel.Message, "every component this build contains is active") ||
			strings.Contains(sel.Message, "this build's defaults are active")) {
			t.Fatalf("selection = %+v", sel)
		}
		if _, ok := checkByName(cs, "components.selection-issues"); ok {
			t.Fatal("a legacy install has no selection issues")
		}
		// A build that compiles a component out has it inactive even with
		// no selection, so only the full build has nothing to probe.
		if called && len(components.Omitted()) == 0 {
			t.Fatal("nothing is inactive, so no leftover probe runs")
		}
		for _, n := range []string{"components.build", "components.policy", "components.signature"} {
			if _, ok := checkByName(cs, n); !ok {
				t.Errorf("%s missing", n)
			}
		}
	})
	t.Run("issues and leftovers", func(t *testing.T) {
		snap := componentstate.Resolve(config.ComponentsConfig{Remove: []string{"integration.hooks", "no.such.component"}}, nil)
		var probed []string
		cs := componentsDoctorChecks(ctx, snap, func(_ context.Context, ids []string) ([]componentsvc.StepOutcome, error) {
			probed = ids
			return []componentsvc.StepOutcome{{
				Component: "integration.hooks", Kind: componentsvc.StepToolWiring, Target: "claude-code",
				Changed: true, Detail: []string{"PreToolUse hook"},
			}}, nil
		})
		iss, ok := checkByName(cs, "components.selection-issues")
		if !ok || iss.Status != diag.StatusWarn || !strings.Contains(strings.Join(iss.Details, " "), "no.such.component") {
			t.Fatalf("issues = %+v", iss)
		}
		if len(probed) == 0 {
			t.Fatal("the leftover probe did not run for an inactive component with teardown")
		}
		left, ok := checkByName(cs, "components.leftovers")
		if !ok || left.Status != diag.StatusWarn || !strings.Contains(left.Message, "observer components teardown integration.hooks") {
			t.Fatalf("leftovers = %+v", left)
		}
	})
	t.Run("clean leftovers", func(t *testing.T) {
		snap := componentstate.Resolve(config.ComponentsConfig{Remove: []string{"integration.hooks"}}, nil)
		cs := componentsDoctorChecks(ctx, snap, func(context.Context, []string) ([]componentsvc.StepOutcome, error) {
			return []componentsvc.StepOutcome{{Component: "integration.hooks", Target: "claude-code"}}, nil
		})
		if left, _ := checkByName(cs, "components.leftovers"); left.Status != diag.StatusOK {
			t.Fatalf("leftovers = %+v", left)
		}
	})
}

// TestComponentsBuildCheckHeadless pins the components.build table: a
// prebuilt match is OK as before; a prebuilt distro without its local
// dashboard (headless plan phase 0) is an informational OK naming the
// headless build, as is a custom build whose manifest omits the dashboard;
// the same holds for a build without the web app (phase 2, option B); any
// other custom set stays a WARN.
func TestComponentsBuildCheckHeadless(t *testing.T) {
	dev := components.InDistro(components.DistroDeveloper)
	without := func(ids []string, drop ...string) []string {
		var out []string
		for _, id := range ids {
			keep := true
			for _, d := range drop {
				if id == d {
					keep = false
				}
			}
			if keep {
				out = append(out, id)
			}
		}
		return out
	}
	headless := without(dev, headlessBuildParts...)
	if len(headless) == len(dev) {
		t.Fatal("the developer distro carries no dashboard to omit")
	}
	odd := without(dev, "ui.dashboard", "capture.proxy")
	cases := []struct {
		name   string
		facts  componentsBuildFacts
		status diag.Status
		want   string
	}{
		{
			"prebuilt",
			componentsBuildFacts{Compiled: dev, Distro: components.DistroDeveloper, Digest: components.Digest(dev)},
			diag.StatusOK, "matches the developer distro",
		},
		{
			"distro without dashboard",
			componentsBuildFacts{Compiled: headless, Distro: components.DistroCustom, Digest: components.Digest(headless), Omitted: []string{"ui.dashboard"}},
			diag.StatusOK, "headless build: this binary is the developer distro without its local dashboard",
		},
		{
			"distro without dashboard only",
			componentsBuildFacts{Compiled: without(dev, "ui.dashboard"), Distro: components.DistroCustom},
			diag.StatusOK, "without its local dashboard",
		},
		{
			"custom manifest omitting the dashboard",
			componentsBuildFacts{
				Compiled: odd, Distro: components.DistroCustom,
				Custom: &components.CustomView{Distro: "custom-abc", Name: "edge box", Base: components.DistroDeveloper, Omit: []string{"ui.dashboard", "capture.proxy"}},
			},
			diag.StatusOK, `custom build "edge box" (base developer) without the local dashboard`,
		},
		{
			"custom manifest that does not resolve",
			componentsBuildFacts{
				Compiled: odd, Distro: components.DistroCustom,
				Custom: &components.CustomView{Error: "bad stamp", Omit: []string{"ui.dashboard"}},
			},
			diag.StatusWarn, "matches no prebuilt distro",
		},
		{
			"other custom set",
			componentsBuildFacts{Compiled: odd, Distro: components.DistroCustom, Omitted: []string{"capture.proxy", "ui.dashboard"}},
			diag.StatusWarn, "matches no prebuilt distro",
		},
		{
			"custom set keeping the dashboard",
			componentsBuildFacts{Compiled: without(dev, "capture.proxy"), Distro: components.DistroCustom},
			diag.StatusWarn, "matches no prebuilt distro",
		},
		// Headless phase 2 (option B): the dashboard's API without its web
		// app is an intended build, not a warning.
		{
			"distro without web app",
			componentsBuildFacts{Compiled: without(dev, "ui.webapp"), Distro: components.DistroCustom, Omitted: []string{"ui.webapp"}},
			diag.StatusOK, "no-web-app build: this binary is the developer distro without its local web app",
		},
		{
			"custom manifest omitting the web app",
			componentsBuildFacts{
				Compiled: without(dev, "ui.webapp"), Distro: components.DistroCustom,
				Custom: &components.CustomView{Distro: "custom-def", Name: "headless developer", Base: components.DistroDeveloper, Omit: []string{"ui.webapp"}},
			},
			diag.StatusOK, `no-web-app build: this binary is the developer distro without its local web app`,
		},
		{
			"custom manifest omitting the web app and more",
			componentsBuildFacts{
				Compiled: without(dev, "ui.webapp", "capture.proxy"), Distro: components.DistroCustom,
				Custom: &components.CustomView{Distro: "custom-ghi", Name: "lean", Base: components.DistroDeveloper, Omit: []string{"capture.proxy", "ui.webapp"}},
			},
			diag.StatusOK, `no-web-app build: this binary is the custom build "lean" (base developer) without the local web app`,
		},
		{
			"web app and more, no manifest",
			componentsBuildFacts{Compiled: without(dev, "ui.webapp", "capture.proxy"), Distro: components.DistroCustom},
			diag.StatusWarn, "matches no prebuilt distro",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := componentsBuildCheck(tc.facts)
			if c.Name != "components.build" || c.Status != tc.status || !strings.Contains(c.Message, tc.want) {
				t.Fatalf("check = %+v, want status %v and %q", c, tc.status, tc.want)
			}
		})
	}
}
