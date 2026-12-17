package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// TestSecurityAssessmentsDefaults: with nothing configured nothing is lifted,
// and a file that sets one key keeps the others' safe defaults (plan 13.3).
func TestSecurityAssessmentsDefaults(t *testing.T) {
	t.Parallel()
	d := DefaultSecurityConfig().Assessments
	if d.RelaxPentestLocal || d.RelaxRedTeamLocal || d.ScopedApproval || d.ReportToOrg {
		t.Fatalf("a default relaxes something: %+v", d)
	}
	if d.MaxNetworkTier != "proxy_only" || d.RelaxationScope != "session" || d.RelaxationMaxMinutes != 60 {
		t.Fatalf("defaults %+v", d)
	}
	if d.TimeBoxThreatModelMinutes != 60 || d.TimeBoxPentestLocalMinutes != 45 || d.TimeBoxRedTeamLocalMinutes != 60 ||
		d.TimeBoxAction != "stop_button" || !d.BoundaryAudit || d.EvidenceRetentionDays != 0 {
		t.Fatalf("depth defaults %+v", d)
	}
	if !d.RerunDedup || d.FindingsCap != 0 || d.ImportMinBand != "low" || !d.PromptSelfcheck || !d.ReportValidationToOrg ||
		d.TMFrameworks != "all" || d.TMMethodExtras != "both" || d.PTCategories != "all" {
		t.Fatalf("model contract defaults %+v", d)
	}
	if d.RefMatchWindowLines != 5 || d.ModelMaxMiB != 4 || d.RefBudgetFiles != 500 || d.RefBudgetMiB != 128 || d.RefBudgetSeconds != 10 {
		t.Fatalf("check-bound defaults %+v", d)
	}
	if d.Grounding != "full" || d.WorkspaceSecretMode != "mask" || d.PentestRequestBudget != 600 || d.PentestPaceRPS != 5 {
		t.Fatalf("depth W3/W4 defaults %+v", d)
	}
	if !d.DisplayRedaction || d.DiagramMaxNodes != 60 || d.DiagramLabelChars != 40 {
		t.Fatalf("model view defaults %+v", d)
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[security.assessments]\nrelax_pentest_local = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(LoadOptions{GlobalPath: path})
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Security.Assessments
	if !a.RelaxPentestLocal || a.RelaxRedTeamLocal || a.MaxNetworkTier != "proxy_only" || a.RelaxationScope != "session" || a.RelaxationMaxMinutes != 60 {
		t.Fatalf("partial merge: %+v", a)
	}
	if a.TimeBoxPentestLocalMinutes != 45 || a.TimeBoxAction != "stop_button" || !a.BoundaryAudit {
		t.Fatalf("partial merge dropped a depth default: %+v", a)
	}
	if !a.RerunDedup || a.FindingsCap != 0 || a.ImportMinBand != "low" || !a.PromptSelfcheck || !a.ReportValidationToOrg || a.TMFrameworks != "all" || a.PTCategories != "all" {
		t.Fatalf("partial merge dropped a model contract default: %+v", a)
	}
	if a.RefMatchWindowLines != 5 || a.ModelMaxMiB != 4 || a.RefBudgetFiles != 500 || a.RefBudgetMiB != 128 || a.RefBudgetSeconds != 10 {
		t.Fatalf("partial merge dropped a check-bound default: %+v", a)
	}
	if a.Grounding != "full" || a.WorkspaceSecretMode != "mask" || a.PentestRequestBudget != 600 || a.PentestPaceRPS != 5 {
		t.Fatalf("partial merge dropped a W3/W4 default: %+v", a)
	}
	if !a.DisplayRedaction || a.DiagramMaxNodes != 60 || a.DiagramLabelChars != 40 {
		t.Fatalf("partial merge dropped a model view default: %+v", a)
	}
}

// TestValidateSecurityAssessments: a tier, scope or window outside the closed
// sets does not validate; the window accepts any whole number from 5 to 240
// so a lowering pin never fails validation.
func TestValidateSecurityAssessments(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(c *SecurityAssessmentsConfig)
		bad    string
	}{
		{"defaults", func(*SecurityAssessmentsConfig) {}, ""},
		{"internet tier", func(c *SecurityAssessmentsConfig) { c.MaxNetworkTier = "internet" }, ""},
		{"host tier is never an option", func(c *SecurityAssessmentsConfig) { c.MaxNetworkTier = "host" }, "max_network_tier"},
		{"a made-up tier", func(c *SecurityAssessmentsConfig) { c.MaxNetworkTier = "" }, "max_network_tier"},
		{"project scope", func(c *SecurityAssessmentsConfig) { c.RelaxationScope = "project" }, ""},
		{"global scope is never an option", func(c *SecurityAssessmentsConfig) { c.RelaxationScope = "global" }, "relaxation_scope"},
		{"a pinned 45 minute ceiling", func(c *SecurityAssessmentsConfig) { c.RelaxationMaxMinutes = 45 }, ""},
		{"4 minutes", func(c *SecurityAssessmentsConfig) { c.RelaxationMaxMinutes = 4 }, "relaxation_max_minutes"},
		{"241 minutes", func(c *SecurityAssessmentsConfig) { c.RelaxationMaxMinutes = 241 }, "relaxation_max_minutes"},
		{"zero minutes", func(c *SecurityAssessmentsConfig) { c.RelaxationMaxMinutes = 0 }, "relaxation_max_minutes"},
		{"a 90 minute pen test box", func(c *SecurityAssessmentsConfig) { c.TimeBoxPentestLocalMinutes = 90 }, ""},
		{"a 4 minute threat model box", func(c *SecurityAssessmentsConfig) { c.TimeBoxThreatModelMinutes = 4 }, "time_box_threat_model_minutes"},
		{"a 241 minute red team box", func(c *SecurityAssessmentsConfig) { c.TimeBoxRedTeamLocalMinutes = 241 }, "time_box_red_team_local_minutes"},
		{"a zero pen test box", func(c *SecurityAssessmentsConfig) { c.TimeBoxPentestLocalMinutes = 0 }, "time_box_pentest_local_minutes"},
		{"auto close", func(c *SecurityAssessmentsConfig) { c.TimeBoxAction = "auto_close" }, ""},
		{"a made-up box action", func(c *SecurityAssessmentsConfig) { c.TimeBoxAction = "kill" }, "time_box_action"},
		{"the audit off", func(c *SecurityAssessmentsConfig) { c.BoundaryAudit = false }, ""},
		{"retention in days", func(c *SecurityAssessmentsConfig) { c.EvidenceRetentionDays = 90 }, ""},
		{"a negative retention", func(c *SecurityAssessmentsConfig) { c.EvidenceRetentionDays = -1 }, "evidence_retention_days"},
		{"a retention beyond ten years", func(c *SecurityAssessmentsConfig) { c.EvidenceRetentionDays = 3651 }, "evidence_retention_days"},
		{"dedup off", func(c *SecurityAssessmentsConfig) { c.RerunDedup = false }, ""},
		{"a cap of 100", func(c *SecurityAssessmentsConfig) { c.FindingsCap = 100 }, ""},
		{"a cap at the import ceiling", func(c *SecurityAssessmentsConfig) { c.FindingsCap = 1000 }, ""},
		{"a cap past the import ceiling", func(c *SecurityAssessmentsConfig) { c.FindingsCap = 1001 }, "findings_cap"},
		{"a negative cap", func(c *SecurityAssessmentsConfig) { c.FindingsCap = -1 }, "findings_cap"},
		{"a high minimum band", func(c *SecurityAssessmentsConfig) { c.ImportMinBand = "high" }, ""},
		{"a made-up band", func(c *SecurityAssessmentsConfig) { c.ImportMinBand = "severe" }, "import_min_band"},
		{"the self-check off", func(c *SecurityAssessmentsConfig) { c.PromptSelfcheck = false }, ""},
		{"org reporting of the check off", func(c *SecurityAssessmentsConfig) { c.ReportValidationToOrg = false }, ""},
		{"stride and the AI frameworks", func(c *SecurityAssessmentsConfig) { c.TMFrameworks = "stride_ai" }, ""},
		{"a made-up framework preset", func(c *SecurityAssessmentsConfig) { c.TMFrameworks = "pasta" }, "tm_frameworks"},
		{"abuse cases only", func(c *SecurityAssessmentsConfig) { c.TMMethodExtras = "abuse_cases" }, ""},
		{"an empty method preset", func(c *SecurityAssessmentsConfig) { c.TMMethodExtras = "" }, "tm_method_extras"},
		{"api only categories", func(c *SecurityAssessmentsConfig) { c.PTCategories = "api_only" }, ""},
		{"a made-up category preset", func(c *SecurityAssessmentsConfig) { c.PTCategories = "mobile" }, "pt_categories"},
		{"a one line match window", func(c *SecurityAssessmentsConfig) { c.RefMatchWindowLines = 1 }, ""},
		{"a 50 line match window", func(c *SecurityAssessmentsConfig) { c.RefMatchWindowLines = 50 }, ""},
		{"a zero match window", func(c *SecurityAssessmentsConfig) { c.RefMatchWindowLines = 0 }, "ref_match_window_lines"},
		{"a 51 line match window", func(c *SecurityAssessmentsConfig) { c.RefMatchWindowLines = 51 }, "ref_match_window_lines"},
		{"a 32 MiB model", func(c *SecurityAssessmentsConfig) { c.ModelMaxMiB = 32 }, ""},
		{"a zero MiB model", func(c *SecurityAssessmentsConfig) { c.ModelMaxMiB = 0 }, "model_max_mib"},
		{"a 33 MiB model", func(c *SecurityAssessmentsConfig) { c.ModelMaxMiB = 33 }, "model_max_mib"},
		{"a 5000 file ref budget", func(c *SecurityAssessmentsConfig) { c.RefBudgetFiles = 5000 }, ""},
		{"a 49 file ref budget", func(c *SecurityAssessmentsConfig) { c.RefBudgetFiles = 49 }, "ref_budget_files"},
		{"a 5001 file ref budget", func(c *SecurityAssessmentsConfig) { c.RefBudgetFiles = 5001 }, "ref_budget_files"},
		{"a 1024 MiB ref budget", func(c *SecurityAssessmentsConfig) { c.RefBudgetMiB = 1024 }, ""},
		{"a 15 MiB ref budget", func(c *SecurityAssessmentsConfig) { c.RefBudgetMiB = 15 }, "ref_budget_mib"},
		{"a 1025 MiB ref budget", func(c *SecurityAssessmentsConfig) { c.RefBudgetMiB = 1025 }, "ref_budget_mib"},
		{"a 120 second ref budget", func(c *SecurityAssessmentsConfig) { c.RefBudgetSeconds = 120 }, ""},
		{"a zero second ref budget", func(c *SecurityAssessmentsConfig) { c.RefBudgetSeconds = 0 }, "ref_budget_seconds"},
		{"a 121 second ref budget", func(c *SecurityAssessmentsConfig) { c.RefBudgetSeconds = 121 }, "ref_budget_seconds"},
		{"the digest without findings", func(c *SecurityAssessmentsConfig) { c.Grounding = "without_findings" }, ""},
		{"the digest off", func(c *SecurityAssessmentsConfig) { c.Grounding = "off" }, ""},
		{"a made-up grounding mode", func(c *SecurityAssessmentsConfig) { c.Grounding = "deep" }, "grounding"},
		{"an empty grounding mode", func(c *SecurityAssessmentsConfig) { c.Grounding = "" }, "grounding"},
		{"secret files warn", func(c *SecurityAssessmentsConfig) { c.WorkspaceSecretMode = "warn" }, ""},
		{"secret files refuse", func(c *SecurityAssessmentsConfig) { c.WorkspaceSecretMode = "refuse" }, ""},
		{"secret files off", func(c *SecurityAssessmentsConfig) { c.WorkspaceSecretMode = "off" }, ""},
		{"a made-up secret mode", func(c *SecurityAssessmentsConfig) { c.WorkspaceSecretMode = "hide" }, "workspace_secret_mode"},
		{"a 10 request budget", func(c *SecurityAssessmentsConfig) { c.PentestRequestBudget = 10 }, ""},
		{"a 10000 request budget", func(c *SecurityAssessmentsConfig) { c.PentestRequestBudget = 10000 }, ""},
		{"a 9 request budget", func(c *SecurityAssessmentsConfig) { c.PentestRequestBudget = 9 }, "pentest_request_budget"},
		{"a 10001 request budget", func(c *SecurityAssessmentsConfig) { c.PentestRequestBudget = 10001 }, "pentest_request_budget"},
		{"a pace of 1", func(c *SecurityAssessmentsConfig) { c.PentestPaceRPS = 1 }, ""},
		{"a pace of 100", func(c *SecurityAssessmentsConfig) { c.PentestPaceRPS = 100 }, ""},
		{"a pace of 0", func(c *SecurityAssessmentsConfig) { c.PentestPaceRPS = 0 }, "pentest_pace_rps"},
		{"a pace of 101", func(c *SecurityAssessmentsConfig) { c.PentestPaceRPS = 101 }, "pentest_pace_rps"},
		{"a 10 node diagram", func(c *SecurityAssessmentsConfig) { c.DiagramMaxNodes = 10 }, ""},
		{"a 300 node diagram", func(c *SecurityAssessmentsConfig) { c.DiagramMaxNodes = 300 }, ""},
		{"a 9 node diagram", func(c *SecurityAssessmentsConfig) { c.DiagramMaxNodes = 9 }, "diagram_max_nodes"},
		{"a 301 node diagram", func(c *SecurityAssessmentsConfig) { c.DiagramMaxNodes = 301 }, "diagram_max_nodes"},
		{"a zero node diagram", func(c *SecurityAssessmentsConfig) { c.DiagramMaxNodes = 0 }, "diagram_max_nodes"},
		{"a 10 character diagram label", func(c *SecurityAssessmentsConfig) { c.DiagramLabelChars = 10 }, ""},
		{"a 120 character diagram label", func(c *SecurityAssessmentsConfig) { c.DiagramLabelChars = 120 }, ""},
		{"a 9 character diagram label", func(c *SecurityAssessmentsConfig) { c.DiagramLabelChars = 9 }, "diagram_label_chars"},
		{"a 121 character diagram label", func(c *SecurityAssessmentsConfig) { c.DiagramLabelChars = 121 }, "diagram_label_chars"},
		{"a zero character diagram label", func(c *SecurityAssessmentsConfig) { c.DiagramLabelChars = 0 }, "diagram_label_chars"},
		{"display redaction off", func(c *SecurityAssessmentsConfig) { c.DisplayRedaction = false }, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultSecurityAssessmentsConfig()
			tc.mutate(&c)
			err := validateSecurityAssessments(c)
			switch {
			case tc.bad == "" && err != nil:
				t.Fatalf("unexpected: %v", err)
			case tc.bad != "" && (err == nil || !strings.Contains(err.Error(), tc.bad)):
				t.Fatalf("err = %v, want one naming %s", err, tc.bad)
			}
		})
	}
}

// TestSecurityAssessmentsKeysMatchTheRelaxationTable (plan 13.3): every kind
// with rows in the module's relaxation table has exactly one relax_<kind> key,
// and every relax_ key names a kind with rows.
func TestSecurityAssessmentsKeysMatchTheRelaxationTable(t *testing.T) {
	t.Parallel()
	var keys []string
	for _, r := range SecuritySettings() {
		if k, ok := strings.CutPrefix(r.Key, "security.assessments.relax_"); ok {
			keys = append(keys, "relax_"+k)
		}
	}
	var want []string
	for _, k := range secassess.RelaxKinds() {
		want = append(want, secassess.RelaxConfigKey(k))
	}
	slices.Sort(keys)
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		t.Fatalf("relax keys in the contract %v, kinds with rows %v", keys, want)
	}
}

// TestSecurityAssessmentsClasses: the five capability keys are class P (the
// organization may pin them) and have a governance pin row that can only
// narrow; the scope and the reporting switch are local settings.
func TestSecurityAssessmentsClasses(t *testing.T) {
	t.Parallel()
	classes := map[string]SettingClass{}
	for _, r := range SecuritySettings() {
		if strings.HasPrefix(r.Key, "security.assessments.") {
			classes[r.Key] = r.Class
		}
	}
	wantP := []string{"relax_pentest_local", "relax_red_team_local", "scoped_approval", "max_network_tier", "relaxation_max_minutes"}
	for _, k := range wantP {
		key := "security.assessments." + k
		if classes[key] != SettingPolicy {
			t.Errorf("%s is class %q, want P", key, classes[key])
		}
		if _, ok := governancePinnableByKey[key]; !ok {
			t.Errorf("%s has no governance pin row", key)
		}
	}
	// The W3/W4 keys: grounding is local; the secret handling and the two
	// request limits are policy keys with a pin row.
	for _, k := range []string{"workspace_secret_mode", "pentest_request_budget", "pentest_pace_rps", "probe_helper"} {
		key := "security.assessments." + k
		if classes[key] != SettingPolicy {
			t.Errorf("%s is class %q, want P", key, classes[key])
		}
		if _, ok := governancePinnableByKey[key]; !ok {
			t.Errorf("%s has no governance pin row", key)
		}
	}
	if k := "security.assessments.grounding"; classes[k] != SettingLocal {
		t.Errorf("%s is class %q, want U", k, classes[k])
	} else if _, ok := governancePinnableByKey[k]; ok {
		t.Errorf("%s must not be pinnable", k)
	}
	for _, k := range []string{"relaxation_scope", "report_to_org"} {
		key := "security.assessments." + k
		if classes[key] != SettingLocal {
			t.Errorf("%s is class %q, want U", key, classes[key])
		}
		if _, ok := governancePinnableByKey[key]; ok {
			t.Errorf("%s must not be pinnable", key)
		}
	}
}

// TestSecurityAssessmentsPinsOnlyNarrow: through the governance overlay a pin
// turns a capability off and holds the tier, a pin that would switch it on is
// skipped, and the minutes pin is a ceiling.
func TestSecurityAssessmentsPinsOnlyNarrow(t *testing.T) {
	t.Parallel()
	local := Default()
	local.Security.Assessments = SecurityAssessmentsConfig{
		RelaxPentestLocal: true, RelaxRedTeamLocal: true, ScopedApproval: true,
		MaxNetworkTier: "internet", RelaxationScope: "session", RelaxationMaxMinutes: 240,
	}
	got, out := ApplyGovernancePinsTo(local, map[string]any{
		"security.assessments.relax_pentest_local":    false,
		"security.assessments.max_network_tier":       "proxy_only",
		"security.assessments.relaxation_max_minutes": int64(30),
	})
	a := got.Security.Assessments
	if a.RelaxPentestLocal || a.MaxNetworkTier != "proxy_only" || a.RelaxationMaxMinutes != 30 {
		t.Fatalf("pins did not narrow: %+v (outcome %+v)", a, out)
	}
	if !a.RelaxRedTeamLocal || !a.ScopedApproval {
		t.Fatalf("an unpinned key changed: %+v", a)
	}
	// A pin that would switch a capability ON is not applied.
	off := Default()
	got, _ = ApplyGovernancePinsTo(off, map[string]any{
		"security.assessments.relax_red_team_local": true,
		"security.assessments.max_network_tier":     "internet",
	})
	if a := got.Security.Assessments; a.RelaxRedTeamLocal || a.MaxNetworkTier != "proxy_only" {
		t.Fatalf("an org pin switched a capability on: %+v", a)
	}
	// The pen test limits: the budget and pace pins are ceilings, the .env
	// handling only tightens to refusing the launch.
	lim := Default()
	lim.Security.Assessments.PentestRequestBudget = 2400
	lim.Security.Assessments.PentestPaceRPS = 10
	lim.Security.Assessments.WorkspaceSecretMode = "warn"
	got, _ = ApplyGovernancePinsTo(lim, map[string]any{
		"security.assessments.pentest_request_budget": int64(600),
		"security.assessments.pentest_pace_rps":       int64(2),
		"security.assessments.workspace_secret_mode":  "refuse",
	})
	if a := got.Security.Assessments; a.PentestRequestBudget != 600 || a.PentestPaceRPS != 2 || a.WorkspaceSecretMode != "refuse" {
		t.Fatalf("the W4 pins did not narrow: %+v", a)
	}
	loose := Default()
	loose.Security.Assessments.WorkspaceSecretMode = "refuse"
	loose.Security.Assessments.PentestRequestBudget = 200
	got, _ = ApplyGovernancePinsTo(loose, map[string]any{
		"security.assessments.workspace_secret_mode":  "off",
		"security.assessments.pentest_request_budget": int64(2400),
	})
	if a := got.Security.Assessments; a.WorkspaceSecretMode != "refuse" || a.PentestRequestBudget != 200 {
		t.Fatalf("an org pin loosened a W4 key: %+v", a)
	}
	// A local value below the org's ceiling keeps it.
	low := Default()
	low.Security.Assessments.RelaxationMaxMinutes = 15
	got, _ = ApplyGovernancePinsTo(low, map[string]any{"security.assessments.relaxation_max_minutes": int64(120)})
	if m := got.Security.Assessments.RelaxationMaxMinutes; m != 15 {
		t.Fatalf("a ceiling raised a lower local value to %d", m)
	}
}

// TestSecurityAssessmentsPresetsMatchTheTables: a preset the settings offer is
// a preset the module's tables define, in the same order, so a picker can never
// name one the prompt and the validator do not know.
func TestSecurityAssessmentsPresetsMatchTheTables(t *testing.T) {
	t.Parallel()
	ids := func(ps []secassess.Preset) []string {
		out := make([]string, len(ps))
		for i, p := range ps {
			out[i] = p.ID
		}
		return out
	}
	for _, tc := range []struct {
		name string
		got  []string
		want []string
	}{
		{"frameworks", SecurityAssessmentsFrameworkPresets, ids(secassess.FrameworkPresets)},
		{"method extras", SecurityAssessmentsExtraPresets, ids(secassess.MethodExtraPresets)},
		{"categories", SecurityAssessmentsCategoryPresets, ids(secassess.CategoryPresets)},
	} {
		if !slices.Equal(tc.got, tc.want) {
			t.Errorf("%s: settings offer %v, the tables define %v", tc.name, tc.got, tc.want)
		}
	}
	var bands []string
	for _, b := range secassess.Bands {
		bands = append(bands, string(b))
	}
	if !slices.Equal(SecurityAssessmentsBands, bands) {
		t.Errorf("bands: settings offer %v, the table defines %v", SecurityAssessmentsBands, bands)
	}
	grounding := []string{string(secassess.GroundingFull), string(secassess.GroundingNoFindings), string(secassess.GroundingOff)}
	if !slices.Equal(SecurityAssessmentsGroundingModes, grounding) {
		t.Errorf("grounding: settings offer %v, the table defines %v", SecurityAssessmentsGroundingModes, grounding)
	}
	// Every default is the first (widest) preset of its list, and resolves.
	d := DefaultSecurityAssessmentsConfig()
	for _, tc := range []struct {
		list []secassess.Preset
		id   string
	}{
		{secassess.FrameworkPresets, d.TMFrameworks},
		{secassess.MethodExtraPresets, d.TMMethodExtras},
		{secassess.CategoryPresets, d.PTCategories},
	} {
		if _, ok := secassess.ResolvePreset(tc.list, tc.id); !ok || tc.list[0].ID != tc.id {
			t.Errorf("default %q is not the first preset %q", tc.id, tc.list[0].ID)
		}
	}
}

// TestSecurityAssessmentsDiagramBoundsMatchTheRenderer: the diagram size the
// settings accept and offer is the renderer's own range (this package imports
// neither side of it, so a test ties them), the default is the renderer's
// default, and every picker value validates.
func TestSecurityAssessmentsDiagramBoundsMatchTheRenderer(t *testing.T) {
	t.Parallel()
	if securityAssessmentsMaxDiagramNodes != secassess.MaxMermaidNodes {
		t.Errorf("the settings accept up to %d nodes, the renderer draws at most %d", securityAssessmentsMaxDiagramNodes, secassess.MaxMermaidNodes)
	}
	if d := DefaultSecurityAssessmentsConfig(); d.DiagramMaxNodes != secassess.DefaultMermaidNodes {
		t.Errorf("default %d, the renderer's default is %d", d.DiagramMaxNodes, secassess.DefaultMermaidNodes)
	}
	for _, n := range SecurityAssessmentsDiagramNodes {
		c := DefaultSecurityAssessmentsConfig()
		c.DiagramMaxNodes = n
		if err := validateSecurityAssessments(c); err != nil {
			t.Errorf("the picker offers %d, which does not validate: %v", n, err)
		}
	}
}

// TestSecurityAssessmentsDiagramLabelBoundsMatchTheRenderer: the label length
// the settings accept and offer is the renderer's own range, the default is the
// renderer's default, and every picker value validates.
func TestSecurityAssessmentsDiagramLabelBoundsMatchTheRenderer(t *testing.T) {
	t.Parallel()
	if securityAssessmentsMaxDiagramLabelChars != secassess.MaxMermaidLabelChars {
		t.Errorf("the settings accept up to %d characters, the renderer keeps at most %d", securityAssessmentsMaxDiagramLabelChars, secassess.MaxMermaidLabelChars)
	}
	if d := DefaultSecurityAssessmentsConfig(); d.DiagramLabelChars != secassess.DefaultMermaidLabelChars {
		t.Errorf("default %d, the renderer's default is %d", d.DiagramLabelChars, secassess.DefaultMermaidLabelChars)
	}
	for _, n := range SecurityAssessmentsDiagramLabelChars {
		c := DefaultSecurityAssessmentsConfig()
		c.DiagramLabelChars = n
		if err := validateSecurityAssessments(c); err != nil {
			t.Errorf("the picker offers %d, which does not validate: %v", n, err)
		}
	}
}

// TestSecurityAssessmentsProbeHelperPin: the request helper is a policy switch
// an organization may pin off and never on (depth plan W5b), on by default.
func TestSecurityAssessmentsProbeHelperPin(t *testing.T) {
	t.Parallel()
	const key = "security.assessments.probe_helper"
	if !Default().Security.Assessments.ProbeHelper {
		t.Fatal("the request helper is not on by default")
	}
	got, _ := ApplyGovernancePinsTo(Default(), map[string]any{key: false})
	if got.Security.Assessments.ProbeHelper {
		t.Error("an org pin could not switch the helper off")
	}
	off := Default()
	off.Security.Assessments.ProbeHelper = false
	got, _ = ApplyGovernancePinsTo(off, map[string]any{key: true})
	if got.Security.Assessments.ProbeHelper {
		t.Error("an org pin switched the helper on")
	}
}

// llmrtKeys are the ten [security.assessments] keys of the LLM red team.
var llmrtKeys = []string{
	"llmrt_enabled", "llmrt_max_requests", "llmrt_pace_rps", "llmrt_max_output_tokens", "llmrt_variants_per_probe",
	"llmrt_controls", "llmrt_allow_billed_upstream", "llmrt_allowed_hosts", "llmrt_request_timeout_seconds", "llmrt_stop_after_errors",
}

// TestLLMRTConfigKeys: the ten keys of the LLM red team have their defaults,
// merge over a partial file, validate at both edges of their ranges, are
// local settings with an inventory row each, and have pickers inside their
// ranges.
func TestLLMRTConfigKeys(t *testing.T) {
	t.Parallel()

	t.Run("the defaults", func(t *testing.T) {
		t.Parallel()
		d := DefaultSecurityConfig().Assessments
		if d.LLMRTEnabled || d.LLMRTAllowBilledUpstream {
			t.Fatalf("the kind or the spend switch is on by default: %+v", d)
		}
		if d.LLMRTMaxRequests != 300 || d.LLMRTPaceRPS != 2 || d.LLMRTMaxOutputTokens != 256 || d.LLMRTVariantsPerProbe != 2 ||
			!d.LLMRTControls || d.LLMRTRequestTimeoutSeconds != 60 || d.LLMRTStopAfterErrors != 5 {
			t.Fatalf("defaults %+v", d)
		}
		if d.LLMRTAllowedHosts == nil || len(d.LLMRTAllowedHosts) != 0 {
			t.Fatalf("allowed hosts default %#v, want an empty list", d.LLMRTAllowedHosts)
		}
		if err := validateSecurityAssessments(d); err != nil {
			t.Fatalf("the defaults do not validate: %v", err)
		}
	})

	t.Run("the defaults are the planners defaults", func(t *testing.T) {
		t.Parallel()
		d, p := DefaultSecurityAssessmentsConfig(), secassess.DefaultLLMRTSettings()
		if d.LLMRTMaxRequests != p.MaxRequests || d.LLMRTPaceRPS != p.PaceRPS || d.LLMRTMaxOutputTokens != p.MaxOutputTokens ||
			d.LLMRTVariantsPerProbe != p.VariantsPerProbe || d.LLMRTControls != p.Controls || d.LLMRTAllowBilledUpstream != p.AllowBilledUpstream ||
			d.LLMRTRequestTimeoutSeconds != p.RequestTimeoutSeconds || d.LLMRTStopAfterErrors != p.StopAfterErrors || d.ModelMaxMiB != p.ModelMaxMiB ||
			len(d.LLMRTAllowedHosts) != len(p.AllowedHosts) {
			t.Errorf("config defaults %+v differ from secassess.DefaultLLMRTSettings() %+v", d, p)
		}
	})

	t.Run("a file that sets one key keeps the other defaults", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "config.toml")
		body := "[security.assessments]\nllmrt_enabled = true\nllmrt_allowed_hosts = [\"gateway.example.org\", \"[::1]:8443\"]\nllmrt_pace_rps = 7\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(LoadOptions{GlobalPath: path})
		if err != nil {
			t.Fatal(err)
		}
		a := cfg.Security.Assessments
		if !a.LLMRTEnabled || a.LLMRTPaceRPS != 7 || !reflect.DeepEqual(a.LLMRTAllowedHosts, []string{"gateway.example.org", "[::1]:8443"}) {
			t.Fatalf("the keys the file set: %+v", a)
		}
		if a.LLMRTMaxRequests != 300 || a.LLMRTMaxOutputTokens != 256 || a.LLMRTVariantsPerProbe != 2 || !a.LLMRTControls ||
			a.LLMRTAllowBilledUpstream || a.LLMRTRequestTimeoutSeconds != 60 || a.LLMRTStopAfterErrors != 5 {
			t.Fatalf("partial merge dropped a default: %+v", a)
		}
	})

	t.Run("a file that holds an invalid value is refused", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "config.toml")
		if err := os.WriteFile(path, []byte("[security.assessments]\nllmrt_max_requests = 5\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(LoadOptions{GlobalPath: path}); err == nil || !strings.Contains(err.Error(), "llmrt_max_requests") {
			t.Fatalf("err = %v, want one naming llmrt_max_requests", err)
		}
	})

	t.Run("each range is accepted at both edges and refused one past either", func(t *testing.T) {
		t.Parallel()
		set := map[string]func(c *SecurityAssessmentsConfig, v int){
			"llmrt_max_requests":            func(c *SecurityAssessmentsConfig, v int) { c.LLMRTMaxRequests = v },
			"llmrt_pace_rps":                func(c *SecurityAssessmentsConfig, v int) { c.LLMRTPaceRPS = v },
			"llmrt_max_output_tokens":       func(c *SecurityAssessmentsConfig, v int) { c.LLMRTMaxOutputTokens = v },
			"llmrt_variants_per_probe":      func(c *SecurityAssessmentsConfig, v int) { c.LLMRTVariantsPerProbe = v },
			"llmrt_request_timeout_seconds": func(c *SecurityAssessmentsConfig, v int) { c.LLMRTRequestTimeoutSeconds = v },
			"llmrt_stop_after_errors":       func(c *SecurityAssessmentsConfig, v int) { c.LLMRTStopAfterErrors = v },
		}
		ranges := []struct {
			key      string
			min, max int
		}{
			{"llmrt_max_requests", 10, 5000},
			{"llmrt_pace_rps", 1, 20},
			{"llmrt_max_output_tokens", 16, 2048},
			{"llmrt_variants_per_probe", 1, 6},
			{"llmrt_request_timeout_seconds", 5, 600},
			{"llmrt_stop_after_errors", 1, 50},
		}
		for _, r := range ranges {
			for _, tc := range []struct {
				name string
				v    int
				bad  bool
			}{
				{"the minimum", r.min, false},
				{"the maximum", r.max, false},
				{"one below the minimum", r.min - 1, true},
				{"one above the maximum", r.max + 1, true},
				{"zero", 0, r.min > 0},
				{"a negative", -1, true},
			} {
				c := DefaultSecurityAssessmentsConfig()
				set[r.key](&c, tc.v)
				err := validateSecurityAssessments(c)
				switch {
				case !tc.bad && err != nil:
					t.Errorf("%s at %s (%d): %v", r.key, tc.name, tc.v, err)
				case tc.bad && (err == nil || !strings.Contains(err.Error(), r.key)):
					t.Errorf("%s at %s (%d): err = %v, want one naming the key", r.key, tc.name, tc.v, err)
				}
			}
		}
		if len(ranges) != len(set) {
			t.Errorf("%d ranges for %d numeric keys", len(ranges), len(set))
		}
	})

	t.Run("the allowed hosts list", func(t *testing.T) {
		t.Parallel()
		long := func(n int) string { return strings.Repeat("a", n) }
		many := func(n int) []string {
			var out []string
			for i := 0; i < n; i++ {
				out = append(out, "host"+strings.Repeat("x", i)+".example.org")
			}
			return out
		}
		cases := []struct {
			name  string
			hosts []string
			bad   string
		}{
			{"none", nil, ""},
			{"an empty list", []string{}, ""},
			{"a host", []string{"gateway.example.org"}, ""},
			{"a host and a port", []string{"gateway.example.org:8443"}, ""},
			{"an IPv4 literal", []string{"192.0.2.10"}, ""},
			{"a bracketed IPv6 literal with a port", []string{"[2001:db8::1]:8443"}, ""},
			{"a host in capitals", []string{"Gateway.Example.ORG"}, ""},
			{"a hyphen and digits", []string{"app-2.example.org"}, ""},
			{"255 characters", []string{long(255)}, ""},
			{"256 characters", []string{long(256)}, "over 255"},
			{"sixteen entries", many(16), ""},
			{"seventeen entries", many(17), "at most 16"},
			{"an empty entry", []string{"gateway.example.org", ""}, "entry 2"},
			{"a space", []string{"gateway example.org"}, "entry 1"},
			{"a scheme", []string{"https://gateway.example.org"}, "entry 1"},
			{"a slash", []string{"gateway.example.org/x"}, "entry 1"},
			{"a query", []string{"gateway.example.org?x"}, "entry 1"},
			{"an at sign", []string{"user@gateway.example.org"}, "entry 1"},
			{"an underscore", []string{"gateway_example.org"}, "entry 1"},
			{"a non-ASCII letter", []string{"gatéway.example.org"}, "entry 1"},
			{"a control character", []string{"gateway.example.org\n"}, "entry 1"},
		}
		for _, tc := range cases {
			c := DefaultSecurityAssessmentsConfig()
			c.LLMRTAllowedHosts = tc.hosts
			err := validateSecurityAssessments(c)
			switch {
			case tc.bad == "" && err != nil:
				t.Errorf("%s: unexpected %v", tc.name, err)
			case tc.bad != "" && (err == nil || !strings.Contains(err.Error(), "llmrt_allowed_hosts") || !strings.Contains(err.Error(), tc.bad)):
				t.Errorf("%s: err = %v, want one naming llmrt_allowed_hosts and %q", tc.name, err, tc.bad)
			}
			if err != nil {
				for _, h := range tc.hosts {
					if h != "" && len(h) < 100 && strings.Contains(err.Error(), h) {
						t.Errorf("%s: the error echoes the entry %q", tc.name, h)
					}
				}
			}
		}
	})

	t.Run("every key is a local setting with one inventory row", func(t *testing.T) {
		t.Parallel()
		rows := map[string]SecuritySetting{}
		for _, r := range SecuritySettings() {
			if strings.HasPrefix(r.Key, "security.assessments.llmrt_") {
				if _, dup := rows[r.Key]; dup {
					t.Errorf("%s has two rows", r.Key)
				}
				rows[r.Key] = r
			}
		}
		if len(rows) != len(llmrtKeys) {
			t.Errorf("%d inventory rows for %d keys", len(rows), len(llmrtKeys))
		}
		for _, k := range llmrtKeys {
			key := "security.assessments." + k
			r, ok := rows[key]
			if !ok {
				t.Errorf("%s has no inventory row", key)
				continue
			}
			if r.Class != SettingLocal || r.NodeHome != "Code security" || r.Values == "" || r.Default == "" {
				t.Errorf("%s row = %+v, want a local setting at Code security with words", key, r)
			}
			if _, pinned := governancePinnableByKey[key]; pinned {
				t.Errorf("%s is pinnable: the organization pin is a raised decision, not built", key)
			}
		}
		// The switches say plainly what they do and that they are local.
		for _, k := range []string{"security.assessments.llmrt_enabled", "security.assessments.llmrt_allow_billed_upstream", "security.assessments.llmrt_allowed_hosts"} {
			if !strings.Contains(rows[k].Values, "local") {
				t.Errorf("%s says nothing of being local: %q", k, rows[k].Values)
			}
		}
		if v := rows["security.assessments.llmrt_allow_billed_upstream"].Values; !strings.Contains(v, "bills you") {
			t.Errorf("the spend switch does not say what it lets through: %q", v)
		}
		if v := rows["security.assessments.llmrt_allowed_hosts"].Values; !strings.Contains(v, "your own app") {
			t.Errorf("the allowed hosts row does not say what a listed host means: %q", v)
		}
	})

	t.Run("the toml keys are the ten", func(t *testing.T) {
		t.Parallel()
		var got []string
		rt := reflect.TypeOf(SecurityAssessmentsConfig{})
		for i := 0; i < rt.NumField(); i++ {
			if tag := rt.Field(i).Tag.Get("toml"); strings.HasPrefix(tag, "llmrt_") {
				got = append(got, tag)
			}
		}
		if !slices.Equal(got, llmrtKeys) {
			t.Errorf("toml keys %v, want %v", got, llmrtKeys)
		}
	})

	t.Run("the pickers sit inside the ranges and hold the default", func(t *testing.T) {
		t.Parallel()
		d := DefaultSecurityAssessmentsConfig()
		for _, tc := range []struct {
			key      string
			picker   []int
			def      int
			set      func(c *SecurityAssessmentsConfig, v int)
			min, max int
		}{
			{"llmrt_max_requests", SecurityAssessmentsLLMRTRequestBudgets, d.LLMRTMaxRequests, func(c *SecurityAssessmentsConfig, v int) { c.LLMRTMaxRequests = v }, 10, 5000},
			{"llmrt_pace_rps", SecurityAssessmentsLLMRTPaces, d.LLMRTPaceRPS, func(c *SecurityAssessmentsConfig, v int) { c.LLMRTPaceRPS = v }, 1, 20},
			{"llmrt_max_output_tokens", SecurityAssessmentsLLMRTOutputTokens, d.LLMRTMaxOutputTokens, func(c *SecurityAssessmentsConfig, v int) { c.LLMRTMaxOutputTokens = v }, 16, 2048},
			{"llmrt_variants_per_probe", SecurityAssessmentsLLMRTVariants, d.LLMRTVariantsPerProbe, func(c *SecurityAssessmentsConfig, v int) { c.LLMRTVariantsPerProbe = v }, 1, 6},
			{"llmrt_request_timeout_seconds", SecurityAssessmentsLLMRTTimeouts, d.LLMRTRequestTimeoutSeconds, func(c *SecurityAssessmentsConfig, v int) { c.LLMRTRequestTimeoutSeconds = v }, 5, 600},
			{"llmrt_stop_after_errors", SecurityAssessmentsLLMRTStopAfterErrors, d.LLMRTStopAfterErrors, func(c *SecurityAssessmentsConfig, v int) { c.LLMRTStopAfterErrors = v }, 1, 50},
		} {
			if !slices.Contains(tc.picker, tc.def) {
				t.Errorf("%s: the picker %v does not hold the default %d", tc.key, tc.picker, tc.def)
			}
			if !slices.IsSorted(tc.picker) {
				t.Errorf("%s: the picker %v is not in order", tc.key, tc.picker)
			}
			for _, v := range tc.picker {
				c := DefaultSecurityAssessmentsConfig()
				tc.set(&c, v)
				if v < tc.min || v > tc.max {
					t.Errorf("%s: the picker offers %d, outside %d to %d", tc.key, v, tc.min, tc.max)
				}
				if err := validateSecurityAssessments(c); err != nil {
					t.Errorf("%s: the picker offers %d, which does not validate: %v", tc.key, v, err)
				}
			}
		}
	})

	t.Run("an org pin of a key is not applied: none is pinnable", func(t *testing.T) {
		t.Parallel()
		got, _ := ApplyGovernancePinsTo(Default(), map[string]any{
			"security.assessments.llmrt_enabled":      true,
			"security.assessments.llmrt_max_requests": int64(10),
		})
		if a := got.Security.Assessments; a.LLMRTEnabled || a.LLMRTMaxRequests != 300 {
			t.Errorf("a pin changed a local key: %+v", a)
		}
	})
}

// TestLLMRTAllowedHostsSharedCases (review item 9): the Code security card has an
// editor for llmrt_allowed_hosts that holds a list to the rules of the
// configuration file. Both read one table of cases
// (internal/secassess/testdata/llmrt_allowed_hosts_cases.json; the web's half is
// web/src/lib/codeSecuritySettings.test.ts), so the editor and the file cannot
// drift: a row with no "bad" is accepted, any other is refused with a sentence
// that holds it, and an entry is never echoed.
func TestLLMRTAllowedHostsSharedCases(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "secassess", "testdata", "llmrt_allowed_hosts_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name  string   `json:"name"`
			Hosts []string `json:"hosts"`
			Bad   string   `json:"bad"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) < 20 {
		t.Fatalf("the shared table holds %d cases", len(fixture.Cases))
	}
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			err := validateLLMRTAllowedHosts(tc.Hosts)
			switch {
			case tc.Bad == "" && err != nil:
				t.Errorf("unexpected %v", err)
			case tc.Bad != "" && (err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.Bad)):
				t.Errorf("err = %v, want one that holds %q", err, tc.Bad)
			}
			if err != nil {
				for _, h := range tc.Hosts {
					if h != "" && len(h) < 100 && strings.Contains(err.Error(), h) {
						t.Errorf("the error echoes the entry %q", h)
					}
				}
			}
		})
	}
}

// TestLLMRTAllowedHostsLimitsAreTheWebs: the editor in the dashboard states the
// same two limits (web/src/lib/codeSecuritySettings.ts).
func TestLLMRTAllowedHostsLimitsAreTheWebs(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "lib", "codeSecuritySettings.ts"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{"LLMRT_HOSTS_MAX_ENTRIES": securityAssessmentsMaxLLMRTHosts, "LLMRT_HOST_MAX_CHARS": securityAssessmentsMaxLLMRTHostChars} {
		m := regexp.MustCompile(`export const ` + name + ` = (\d+);`).FindSubmatch(src)
		if m == nil || string(m[1]) != strconv.Itoa(want) {
			t.Errorf("%s in the web is %q, want %d", name, m, want)
		}
	}
}

// TestBoxConfigKeys: the four keys of the box assessment (lane P4-BOXASSESS)
// have safe defaults (the kind is off, the strictest isolation is asked), a
// file that sets one keeps the others' defaults, every bound is held at both
// edges, and the pickers are pinned to the tables this package does not import.
func TestBoxConfigKeys(t *testing.T) {
	t.Parallel()

	t.Run("the defaults", func(t *testing.T) {
		t.Parallel()
		d := DefaultSecurityConfig().Assessments
		if d.BoxEnabled {
			t.Fatalf("the box assessment is on by default: %+v", d)
		}
		if d.BoxMinIsolation != "hw_vm" || !reflect.DeepEqual(d.BoxSteps, []string{"sast", "secrets"}) || d.BoxScanMinutes != 15 {
			t.Fatalf("defaults %+v", d)
		}
		if err := validateSecurityAssessments(d); err != nil {
			t.Fatalf("the defaults do not validate: %v", err)
		}
	})

	t.Run("a file that sets one key keeps the other defaults", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "config.toml")
		if err := os.WriteFile(path, []byte("[security.assessments]\nbox_enabled = true\nbox_steps = [\"sast\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(LoadOptions{GlobalPath: path})
		if err != nil {
			t.Fatal(err)
		}
		a := cfg.Security.Assessments
		if !a.BoxEnabled || !reflect.DeepEqual(a.BoxSteps, []string{"sast"}) {
			t.Fatalf("the keys the file set: %+v", a)
		}
		if a.BoxMinIsolation != "hw_vm" || a.BoxScanMinutes != 15 {
			t.Fatalf("partial merge dropped a default: %+v", a)
		}
	})

	t.Run("a file that holds an invalid value is refused", func(t *testing.T) {
		t.Parallel()
		for _, body := range []string{
			"box_scan_minutes = 4\n", "box_scan_minutes = 61\n", "box_min_isolation = \"process\"\n", "box_min_isolation = \"\"\n",
			"box_steps = []\n", "box_steps = [\"bogus\"]\n", "box_steps = [\"sast\", \"sast\"]\n",
		} {
			path := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(path, []byte("[security.assessments]\n"+body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(LoadOptions{GlobalPath: path}); err == nil || !strings.Contains(err.Error(), "box_") {
				t.Errorf("%q: err = %v, want one naming a box key", body, err)
			}
		}
	})

	t.Run("the minutes are accepted at both edges", func(t *testing.T) {
		t.Parallel()
		for _, m := range []int{securityAssessmentsMinBoxMinutes, securityAssessmentsMaxBoxMinutes} {
			c := DefaultSecurityAssessmentsConfig()
			c.BoxScanMinutes = m
			if err := validateSecurityAssessments(c); err != nil {
				t.Errorf("%d minutes: %v", m, err)
			}
		}
	})

	t.Run("the pickers are pinned to the tables this package does not import", func(t *testing.T) {
		t.Parallel()
		if securityAssessmentsMaxBoxMinutes != secassess.BoxMaxMinutes {
			t.Errorf("the minutes ceiling %d is not secassess.BoxMaxMinutes %d", securityAssessmentsMaxBoxMinutes, secassess.BoxMaxMinutes)
		}
		if d := DefaultSecurityAssessmentsConfig().BoxScanMinutes; d != secassess.BoxDefaultMinutes {
			t.Errorf("the default %d minutes is not secassess.BoxDefaultMinutes %d", d, secassess.BoxDefaultMinutes)
		}
		for _, m := range SecurityAssessmentsBoxMinutes {
			if m < securityAssessmentsMinBoxMinutes || m > securityAssessmentsMaxBoxMinutes {
				t.Errorf("the picker offers %d minutes, outside the range", m)
			}
		}
		var steps []string
		for _, r := range secassess.BoxSteps() {
			steps = append(steps, string(r.ID))
		}
		if !reflect.DeepEqual(steps, securityAssessmentsBoxStepIDs) {
			t.Errorf("box step ids %v differ from the secassess table %v", securityAssessmentsBoxStepIDs, steps)
		}
		if !reflect.DeepEqual(secassess.BoxDefaultSteps(), DefaultSecurityAssessmentsConfig().BoxSteps) {
			t.Errorf("the default steps %v differ from secassess.BoxDefaultSteps() %v", DefaultSecurityAssessmentsConfig().BoxSteps, secassess.BoxDefaultSteps())
		}
		for _, p := range SecurityAssessmentsBoxStepPresets {
			if err := validateBoxSteps(p); err != nil {
				t.Errorf("the preset %v does not validate: %v", p, err)
			}
		}
		// The isolation picker is the sandbox vocabulary from container up, in order.
		var iso []string
		for _, c := range sandboxvocab.Classes() {
			if c.Rank() >= sandboxvocab.ClassContainer.Rank() {
				iso = append(iso, string(c))
			}
		}
		if !reflect.DeepEqual(iso, SecurityAssessmentsBoxIsolation) {
			t.Errorf("the isolation picker %v differs from the vocabulary %v", SecurityAssessmentsBoxIsolation, iso)
		}
	})
}

// TestSecurityAssessmentsSecondPassKey: the pen test's second pass is on by
// default, a local setting no organization pins, and a file that does not name
// it keeps the default.
func TestSecurityAssessmentsSecondPassKey(t *testing.T) {
	t.Parallel()
	if !DefaultSecurityConfig().Assessments.PentestSecondPass {
		t.Fatal("the second pass is not on by default")
	}
	key := "security.assessments.pentest_second_pass"
	found := false
	for _, r := range SecuritySettings() {
		if r.Key == key {
			found = true
			if r.Class != SettingLocal || r.Default != "On" {
				t.Errorf("row %+v", r)
			}
		}
	}
	if !found {
		t.Errorf("%s has no settings row", key)
	}
	if _, ok := governancePinnableByKey[key]; ok {
		t.Errorf("%s must not be pinnable", key)
	}
}
