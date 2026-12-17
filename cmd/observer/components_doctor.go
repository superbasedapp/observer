package main

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/componentsvc"
	"github.com/marmutapp/superbased-observer/internal/diag"
)

// components_doctor.go is the Components section of `observer doctor`
// (modular packaging plan 7.3, lane MP-DASH, T-661): compiled versus
// selected versus policy, the build's distro, selection problems
// (required-missing, unknown ids), signature status, and leftover vendor
// entries an inactive component still has in other tools' config. Every
// check is named "components.*", so `observer doctor components` scopes to
// the section. An install with no [components] block gets one OK line and
// nothing else changes.

// leftoverProbe dry-runs the teardown of inactive components and returns
// what it would remove (componentsvc.Service.RunTeardown with dryRun).
type leftoverProbe func(ctx context.Context, ids []string) ([]componentsvc.StepOutcome, error)

// componentsDoctorChecks builds the section from a resolved snapshot. probe
// may be nil (no leftover check).
func componentsDoctorChecks(ctx context.Context, snap componentstate.Snapshot, probe leftoverProbe) []diag.Check {
	v := componentStateView(snap)
	sel := fmt.Sprintf("%d of %d compiled components active", v.ActiveCount, v.CompiledCount)
	var out []diag.Check
	if !v.Configured {
		out = append(out, diag.Check{
			Name: "components.selection", Status: diag.StatusOK,
			Message: sel + " (" + unconfiguredSelectionPhrase(v) + ")",
			Details: []string{"Choose what runs " + components.WhereToChange("`observer components select|add|remove`") + "."},
		})
	} else {
		details := []string{"base: " + v.Base}
		if len(v.Add) > 0 {
			details = append(details, "added: "+strings.Join(v.Add, ", "))
		}
		if len(v.Remove) > 0 {
			details = append(details, "removed: "+strings.Join(v.Remove, ", "))
		}
		out = append(out, diag.Check{
			Name: "components.selection", Status: diag.StatusOK,
			Message: sel + " (base " + v.Base + ")", Details: details,
		})
	}
	if len(v.Issues) > 0 {
		out = append(out, diag.Check{
			Name: "components.selection-issues", Status: diag.StatusWarn,
			Message: fmt.Sprintf("%d problem(s) in the [components] selection", len(v.Issues)),
			Details: v.Issues,
		})
	}
	out = append(out, componentsBuildCheck(componentsBuildFacts{
		Compiled: snap.Compiled, Distro: v.BinaryDistro, Digest: v.ComponentsDigest,
		Omitted: components.Omitted(), Custom: components.BuildReport(components.BinaryNode, false).Custom,
	}))
	out = append(out, componentsPolicyCheck(v))
	out = append(out, diag.Check{
		Name: "components.signature", Status: diag.StatusOK,
		Message: "not a vendor-signed distro build (signed distro builds arrive with the distro release pipeline)",
	})
	if probe == nil {
		return out
	}
	var withTeardown []string
	for _, id := range snap.Inactive() {
		// A component this build lacks wrote nothing from this binary and
		// cannot be turned back on here; its leftovers are not this build's
		// to report (T-732: capture.browser warned on a minimal build).
		if d, ok := snap.Decision(id); ok && d.State == components.StateAbsent {
			continue
		}
		if len(componentsvc.TeardownFor(id)) > 0 {
			withTeardown = append(withTeardown, id)
		}
	}
	if len(withTeardown) == 0 {
		return out
	}
	outs, err := probe(ctx, withTeardown)
	if err != nil {
		return append(out, diag.Check{
			Name: "components.leftovers", Status: diag.StatusWarn,
			Message: "could not check other tools' config for leftovers of inactive components: " + err.Error(),
		})
	}
	var left []string
	owners := map[string]bool{}
	for _, o := range outs {
		if o.Changed {
			for _, d := range o.Detail {
				left = append(left, fmt.Sprintf("%s (%s): %s", o.Target, o.Component, d))
			}
			owners[o.Component] = true
		}
		for _, n := range o.NeedsAttention {
			if o.Kind != componentsvc.StepManual {
				left = append(left, fmt.Sprintf("%s (%s): %s", o.Target, o.Component, n))
				owners[o.Component] = true
			}
		}
	}
	if len(left) == 0 {
		return append(out, diag.Check{
			Name: "components.leftovers", Status: diag.StatusOK,
			Message: "no Observer entries from inactive components remain in other tools' config",
		})
	}
	ids := make([]string, 0, len(owners))
	for id := range owners {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return append(out, diag.Check{
		Name: "components.leftovers", Status: diag.StatusWarn,
		Message: "inactive components still have entries in other tools' config: remove them " + components.WhereToChange("`observer components teardown "+strings.Join(ids, " ")+"`"),
		Details: left,
	})
}

// componentsBuildFacts is what the components.build row reads about this
// binary: its compiled set, the prebuilt distro it matches (or custom), its
// components digest, the ids compiled out, and its custom manifest (nil
// unless the binary carries a custom-build stamp).
type componentsBuildFacts struct {
	Compiled []string
	Distro   components.Distro
	Digest   string
	Omitted  []string
	Custom   *components.CustomView
}

// partialBuild is one intended build shape that matches no prebuilt distro
// by design: a distro, or a custom manifest, without a UI part (headless plan
// phases 0 and 2). The doctor names it instead of warning.
type partialBuild struct {
	// lacks is the component whose absence defines the shape.
	lacks string
	// parts are the components such a build leaves out; putting the ones a
	// distro has back must give that distro's set.
	parts []string
	// kind and without name the shape in the message.
	kind, without string
	// detail is the closing detail line: where its interface is.
	detail string
}

// partialBuilds is walked in order; the first shape that applies is reported.
var partialBuilds = []partialBuild{
	// Headless (phase 0): no dashboard, so no web app and no spreadsheet
	// export either (both are hosted in the dashboard).
	{
		lacks: "ui.dashboard", parts: headlessBuildParts,
		kind: "headless build", without: "its local dashboard",
		detail: "no local dashboard by design: use the CLI, your agent or your organization's online dashboard",
	},
	// No web app (phase 2, option B): the dashboard's JSON API stays.
	{
		lacks: "ui.webapp", parts: noWebAppBuildParts,
		kind: "no-web-app build", without: "its local web app",
		detail: "no local web app by design: the dashboard's API, the CLI, your agent and the VS Code extension's views work; use your organization's online dashboard for a screen",
	},
}

// headlessBuildParts are the components a build without the local dashboard
// leaves out: ui.dashboard, and ui.webapp and ui.export-xlsx, which the
// dashboard hosts (a headless manifest omits all three).
var headlessBuildParts = []string{"ui.dashboard", "ui.webapp", "ui.export-xlsx"}

// noWebAppBuildParts is what a build without the web app leaves out.
var noWebAppBuildParts = []string{"ui.webapp"}

// partialBuildBase names the prebuilt distro whose compiled set equals
// compiled once the parts of shape p it lacks are put back; ok is false when
// compiled still carries p.lacks or no distro matches that way.
func partialBuildBase(compiled []string, p partialBuild) (components.Distro, bool) {
	have := map[string]bool{}
	for _, id := range compiled {
		have[id] = true
	}
	if have[p.lacks] {
		return "", false
	}
	for _, d := range components.Distros() {
		want := components.InDistro(d)
		restored := append([]string(nil), compiled...)
		for _, part := range p.parts {
			if !have[part] && slices.Contains(want, part) {
				restored = append(restored, part)
			}
		}
		if slices.Contains(want, p.lacks) && components.Digest(restored) == components.Digest(want) {
			return d, true
		}
	}
	return "", false
}

// partialCustom reports whether f is a resolved custom build whose manifest
// omits p.lacks.
func partialCustom(f componentsBuildFacts, p partialBuild) bool {
	return f.Custom != nil && f.Custom.Error == "" && slices.Contains(f.Custom.Omit, p.lacks)
}

// componentsBuildRule is one row of the components.build table: when
// applies, the row is check.
type componentsBuildRule struct {
	applies func(f componentsBuildFacts) bool
	check   func(f componentsBuildFacts) diag.Check
}

// componentsBuildRules is walked top-down; the last row always applies.
// An intended partial build (headless plan phases 0 and 2) is informational,
// not a warning: no prebuilt distro omits the dashboard or the web app, so
// such a binary matches none by design. The doctor has no info level, so it
// is an OK row whose message says what the build is. For each shape in
// partialBuilds there are two rows: a distro without the part, then a
// custom manifest that omits it.
var componentsBuildRules = buildComponentsBuildRules()

func buildComponentsBuildRules() []componentsBuildRule {
	rules := []componentsBuildRule{{
		applies: func(f componentsBuildFacts) bool { return f.Distro != components.DistroCustom },
		check: func(f componentsBuildFacts) diag.Check {
			return diag.Check{
				Name: "components.build", Status: diag.StatusOK,
				Message: fmt.Sprintf("this binary matches the %s distro (digest %s)", f.Distro, shortDigest(f.Digest)),
			}
		},
	}}
	for _, p := range partialBuilds {
		rules = append(rules,
			componentsBuildRule{
				applies: func(f componentsBuildFacts) bool { _, ok := partialBuildBase(f.Compiled, p); return ok },
				check: func(f componentsBuildFacts) diag.Check {
					base, _ := partialBuildBase(f.Compiled, p)
					return diag.Check{
						Name: "components.build", Status: diag.StatusOK,
						Message: fmt.Sprintf("%s: this binary is the %s distro without %s (digest %s)", p.kind, base, p.without, shortDigest(f.Digest)),
						Details: partialBuildDetails(f, p),
					}
				},
			},
			componentsBuildRule{
				applies: func(f componentsBuildFacts) bool { return partialCustom(f, p) },
				check: func(f componentsBuildFacts) diag.Check {
					return diag.Check{
						Name: "components.build", Status: diag.StatusOK,
						Message: fmt.Sprintf("%s: this binary is the custom build %s (base %s) without the %s (digest %s)", p.kind, customBuildLabel(f.Custom), f.Custom.Base, strings.TrimPrefix(p.without, "its "), shortDigest(f.Digest)),
						Details: partialBuildDetails(f, p),
					}
				},
			})
	}
	return append(rules, componentsBuildRule{
		applies: func(componentsBuildFacts) bool { return true },
		check: func(f componentsBuildFacts) diag.Check {
			c := diag.Check{
				Name: "components.build", Status: diag.StatusWarn,
				Message: fmt.Sprintf("this binary's compiled set matches no prebuilt distro (digest %s)", shortDigest(f.Digest)),
			}
			if len(f.Omitted) > 0 {
				c.Details = []string{"compiled out: " + strings.Join(f.Omitted, ", ")}
			}
			return c
		},
	})
}

// componentsBuildCheck is the components.build row (componentsBuildRules).
func componentsBuildCheck(f componentsBuildFacts) diag.Check {
	for _, r := range componentsBuildRules {
		if r.applies(f) {
			return r.check(f)
		}
	}
	return diag.Check{}
}

// partialBuildDetails names what a partial build compiles out and where its
// interface is.
func partialBuildDetails(f componentsBuildFacts, p partialBuild) []string {
	var d []string
	if len(f.Omitted) > 0 {
		d = append(d, "compiled out: "+strings.Join(f.Omitted, ", "))
	}
	return append(d, p.detail)
}

// customBuildLabel is a custom build's manifest name, or its id.
func customBuildLabel(c *components.CustomView) string {
	if strings.TrimSpace(c.Name) != "" {
		return fmt.Sprintf("%q", c.Name)
	}
	return c.Distro
}

// componentsPolicyCheck is the components.policy row: which component
// policy is in force (lane MP-GOV, plan 6.2) and, on an org-managed node, a
// warning when the local block tries to narrow it (ledger MODPKG-7, ruling
// D-434: ignored, never applied).
func componentsPolicyCheck(v componentstate.View) diag.Check {
	c := diag.Check{Name: "components.policy", Status: diag.StatusOK}
	switch {
	case v.OrgManaged:
		c.Message = fmt.Sprintf("managed by %s: %s", v.OrgName, managedSourcePhrase(v.GovernanceSource))
		c.Details = []string{"A local change may not narrow this machine; request a change from your organization."}
		if len(v.Ignored) > 0 {
			c.Status = diag.StatusWarn
			c.Message = fmt.Sprintf("managed by %s: the local [components] block tries to narrow this machine and is ignored", v.OrgName)
			c.Details = append([]string{"ignored: " + strings.Join(v.Ignored, "; ")}, c.Details...)
		}
	case v.GovernanceSource == "dormant":
		c.Message = "the organization's component policy is dormant (the enrolment grant expired, the identity changed or the node was offboarded): the local selection decides"
	default:
		c.Message = "no organization component policy applies: the local selection decides"
	}
	return c
}

// managedSources says, per nodecomponents source, what decides a managed
// node's components (T-739, D-548). The raw source used to be printed as
// "(policy source unauthorized)", which read as a fault on a properly
// managed node whose grant simply does not carry components.govern.
var managedSources = map[string]string{
	"policy":          "the organization's component policy decides which components run",
	"last_known_good": "the last component policy that verified decides which components run (the current one has expired or did not verify)",
	"initial_grant":   "the enrolment grant's initial component set decides which components run (no component policy received yet)",
	"legacy_pinned":   "this machine keeps the components it was running at enrolment (no component policy received yet)",
	"unauthorized":    "the enrolment does not let the organization choose components (no components.govern authority), so this machine keeps this build's set",
}

// managedSourcePhrase is the components.policy wording for a source.
func managedSourcePhrase(source string) string {
	if p, ok := managedSources[source]; ok {
		return p
	}
	return "the organization decides which components run"
}

// componentsDoctorChecksFor wires the section for a config path: the
// snapshot `observer components status` shows and the service's dry-run
// teardown as the leftover probe.
func componentsDoctorChecksFor(ctx context.Context, configPath string) []diag.Check {
	snap := componentSnapshotFor(configPath)
	var probe leftoverProbe
	if snap.Configured {
		if svc, err := newComponentsService(configPath, nil); err == nil {
			probe = func(ctx context.Context, ids []string) ([]componentsvc.StepOutcome, error) {
				return svc.RunTeardown(ctx, ids, true)
			}
		}
	}
	return componentsDoctorChecks(ctx, snap, probe)
}
