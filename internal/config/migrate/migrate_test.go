package migrate

import (
	"fmt"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// mustValidTOML fails if s is not decodable TOML — every Apply output
// must remain a well-formed config file.
func mustValidTOML(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if _, err := toml.Decode(s, &m); err != nil {
		t.Fatalf("result is not valid TOML: %v\n---\n%s", err, s)
	}
	return m
}

func TestApply_BlockForm_MigratesAndCleansUp(t *testing.T) {
	in := `# my observer config
[observer]
log_level = "info"

[compression.code_graph]
enabled = true
auto_index = true
auto_install = false
path = "/home/me/.observer/graph.db"

[compression.shell]
enabled = true
`
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated || res.Skipped {
		t.Fatalf("want Migrated, got Migrated=%v Skipped=%v (%s)", res.Migrated, res.Skipped, res.SkipReason)
	}
	out := res.Text
	m := mustValidTOML(t, out)

	// legacy block gone
	if strings.Contains(out, "code_graph") {
		t.Errorf("legacy code_graph still present:\n%s", out)
	}
	// renamed values landed with the user's values preserved
	ci, _ := m["codeintel"].(map[string]any)
	if ci == nil || ci["enabled"] != true {
		t.Errorf("codeintel.enabled not true: %#v", m["codeintel"])
	}
	idx, _ := ci["index"].(map[string]any)
	if idx == nil || idx["on_start"] != true {
		t.Errorf("codeintel.index.on_start not true: %#v", ci["index"])
	}
	// removed keys really gone
	if strings.Contains(out, "auto_install") || strings.Contains(out, "graph.db") {
		t.Errorf("removed keys leaked:\n%s", out)
	}
	// stamp present and correct
	obs, _ := m["observer"].(map[string]any)
	if got := obs["config_version"]; got != int64(LatestVersion()) {
		t.Errorf("config_version = %v, want %d", got, LatestVersion())
	}
	// untouched content preserved verbatim
	if !strings.Contains(out, "# my observer config") ||
		!strings.Contains(out, `log_level = "info"`) ||
		!strings.Contains(out, "[compression.shell]") {
		t.Errorf("untouched content not preserved:\n%s", out)
	}
}

func TestApply_DottedInlineForm(t *testing.T) {
	in := "compression.code_graph.enabled = true\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated {
		t.Fatalf("want Migrated")
	}
	m := mustValidTOML(t, res.Text)
	ci, _ := m["codeintel"].(map[string]any)
	if ci == nil || ci["enabled"] != true {
		t.Errorf("codeintel.enabled not migrated from dotted form:\n%s", res.Text)
	}
	if strings.Contains(res.Text, "code_graph") {
		t.Errorf("legacy dotted key remains:\n%s", res.Text)
	}
}

func TestApply_Precedence_CompressionWins(t *testing.T) {
	in := `[compression.code_graph]
enabled = true

[intelligence.code_graph]
enabled = false
`
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	m := mustValidTOML(t, res.Text)
	ci, _ := m["codeintel"].(map[string]any)
	if ci["enabled"] != true {
		t.Errorf("compression should win (true), got %#v\n%s", ci["enabled"], res.Text)
	}
	// exactly one codeintel.enabled assignment
	if n := strings.Count(res.Text, "enabled ="); n != 1 {
		t.Errorf("want a single codeintel.enabled, found %d\n%s", n, res.Text)
	}
}

func TestApply_TargetAlreadySet_KeepsTarget(t *testing.T) {
	in := `[codeintel]
enabled = false

[compression.code_graph]
enabled = true
`
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	m := mustValidTOML(t, res.Text)
	ci, _ := m["codeintel"].(map[string]any)
	if ci["enabled"] != false {
		t.Errorf("codeintel must stay authoritative (false), got %#v\n%s", ci["enabled"], res.Text)
	}
	if strings.Contains(res.Text, "code_graph") {
		t.Errorf("legacy should be dropped:\n%s", res.Text)
	}
}

func TestApply_Pristine_NoChange(t *testing.T) {
	in := `[observer]
log_level = "info"

[codeintel]
enabled = true
`
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Migrated || res.Skipped {
		t.Fatalf("pristine file must be untouched: Migrated=%v Skipped=%v", res.Migrated, res.Skipped)
	}
	if res.Text != in {
		t.Errorf("text changed on pristine file:\n%s", res.Text)
	}
	if strings.Contains(res.Text, "config_version") {
		t.Errorf("must not stamp a pristine file")
	}
}

func TestApply_Idempotent(t *testing.T) {
	in := `[compression.code_graph]
enabled = true
`
	first, err := Apply(in)
	if err != nil || !first.Migrated {
		t.Fatalf("first Apply: err=%v migrated=%v", err, first.Migrated)
	}
	second, err := Apply(first.Text)
	if err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if second.Migrated {
		t.Errorf("second Apply should be a no-op")
	}
	if second.Text != first.Text {
		t.Errorf("idempotency broken:\n---1---\n%s\n---2---\n%s", first.Text, second.Text)
	}
}

func TestApply_FailSafe_UnsafeValueSkips(t *testing.T) {
	// `path` is a removal target; an array value is not single-line
	// scalar, so the whole run must Skip and leave the file untouched.
	in := `[compression.code_graph]
enabled = true
path = ["a", "b"]
`
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Skipped || res.Migrated {
		t.Fatalf("want Skipped, got Skipped=%v Migrated=%v", res.Skipped, res.Migrated)
	}
	if res.Text != in {
		t.Errorf("Skipped run must not change text:\n%s", res.Text)
	}
	if res.SkipReason == "" {
		t.Errorf("SkipReason should explain the skip")
	}
}

func TestApply_EmptyTableCleanup_KeepsNonTargetKeys(t *testing.T) {
	in := `[compression.code_graph]
enabled = true
custom_user_key = 42
`
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	mustValidTOML(t, res.Text)
	// enabled migrated away, but the user's own key + its table stay.
	if !strings.Contains(res.Text, "custom_user_key = 42") {
		t.Errorf("non-target key was dropped:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "[compression.code_graph]") {
		t.Errorf("table with remaining keys must stay:\n%s", res.Text)
	}
}

func TestApply_ValuePreservedVerbatimWithInlineComment(t *testing.T) {
	in := "[compression.code_graph]\nenabled = true  # keep me\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !strings.Contains(res.Text, "enabled = true  # keep me") {
		t.Errorf("value + inline comment not carried verbatim:\n%s", res.Text)
	}
}

// TestApply_MatchesNestedIndentStyle reproduces a BurntSushi-encoded
// config (2-space nested indentation, no hand comments — the shape
// `observer config set` / the dashboard produce) and asserts the
// migrated additions match that style instead of landing flush-left.
func TestApply_MatchesNestedIndentStyle(t *testing.T) {
	in := "" +
		"[observer]\n" +
		"  db_path = \"/home/me/.observer/observer.db\"\n" +
		"  log_level = \"info\"\n" +
		"  [observer.watch]\n" +
		"    poll_interval_seconds = 2\n" +
		"\n" +
		"[compression]\n" +
		"  [compression.code_graph]\n" +
		"    enabled = true\n" +
		"    auto_index = true\n" +
		"    auto_install = true\n" +
		"    path = \"\"\n" +
		"  [compression.shell]\n" +
		"    enabled = true\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated {
		t.Fatalf("want Migrated")
	}
	mustValidTOML(t, res.Text)
	out := res.Text

	stampLine := fmt.Sprintf("  config_version = %d", LatestVersion())
	wantLines := []string{
		stampLine,               // stamp indented to match [observer]'s keys
		"[codeintel]",           // new top-level table flush-left
		"  enabled = true",      // its key at one level
		"  [codeintel.index]",   // sub-table indented one level
		"    on_start = true",   // its key at two levels
		"  [compression.shell]", // untouched sibling kept verbatim
	}
	for _, w := range wantLines {
		if !strings.Contains(out, w+"\n") && !strings.HasSuffix(out, w) {
			t.Errorf("expected line %q in output:\n%s", w, out)
		}
	}
	// The stamp must NOT be flush-left in a nested file.
	if strings.Contains(out, fmt.Sprintf("\nconfig_version = %d", LatestVersion())) {
		t.Errorf("stamp landed flush-left, should match nested indent:\n%s", out)
	}
	// legacy block cleaned up
	if strings.Contains(out, "code_graph") {
		t.Errorf("legacy block not removed:\n%s", out)
	}
}

func TestLatestVersion(t *testing.T) {
	if LatestVersion() != 7 {
		t.Errorf("LatestVersion = %d, want 7", LatestVersion())
	}
}

// TestApply_Step4_StripsReemittedLegacyBlocks pins step 4: a file already
// stamped at v3 that still carries both legacy blocks (the shape a full
// config.WriteToml re-marshal produced while the structs still existed) has
// them stripped - every key, both hollow tables - while [codeintel] stays
// exactly as the operator had it and the stamp advances to the latest. Step 1 never
// runs here (the file is past v1), so no value is carried over.
func TestApply_Step4_StripsReemittedLegacyBlocks(t *testing.T) {
	in := "" +
		"[observer]\n" +
		"  config_version = 3\n" +
		"\n" +
		"[compression]\n" +
		"  [compression.code_graph]\n" +
		"    enabled = true\n" +
		"    auto_install = true\n" +
		"    auto_index = true\n" +
		"    path = \"\"\n" +
		"  [compression.shell]\n" +
		"    enabled = true\n" +
		"\n" +
		"[intelligence]\n" +
		"  api_key_env = \"\"\n" +
		"  [intelligence.code_graph]\n" +
		"    enabled = true\n" +
		"\n" +
		"[codeintel]\n" +
		"  enabled = false\n" +
		"  [codeintel.index]\n" +
		"    on_start = false\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated || res.Skipped {
		t.Fatalf("want Migrated, got Migrated=%v Skipped=%v (%s)", res.Migrated, res.Skipped, res.SkipReason)
	}
	m := mustValidTOML(t, res.Text)
	if strings.Contains(res.Text, "code_graph") || strings.Contains(res.Text, "auto_install") {
		t.Errorf("legacy blocks survived step 4:\n%s", res.Text)
	}
	ci, _ := m["codeintel"].(map[string]any)
	idx, _ := ci["index"].(map[string]any)
	if ci["enabled"] != false || idx["on_start"] != false {
		t.Errorf("[codeintel] must stay authoritative (false/false): %#v", ci)
	}
	for _, keep := range []string{"[compression.shell]", `api_key_env = ""`} {
		if !strings.Contains(res.Text, keep) {
			t.Errorf("untouched content %q lost:\n%s", keep, res.Text)
		}
	}
	obs, _ := m["observer"].(map[string]any)
	if got := obs["config_version"]; got != int64(LatestVersion()) {
		t.Errorf("config_version = %v, want %d", got, LatestVersion())
	}
	removes := 0
	for _, c := range res.Changes {
		if c.Kind == "remove" {
			removes++
		}
	}
	if removes != 5 {
		t.Errorf("want 5 removals reported, got %d: %+v", removes, res.Changes)
	}
}

// TestApply_Step1ThenStep4_NoDoubleCount pins that an unmigrated (v0) file
// runs step 1 (value carried onto [codeintel]) and step 4 does not report
// the same legacy key a second time.
func TestApply_Step1ThenStep4_NoDoubleCount(t *testing.T) {
	in := "[compression.code_graph]\nenabled = false\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	m := mustValidTOML(t, res.Text)
	ci, _ := m["codeintel"].(map[string]any)
	if ci == nil || ci["enabled"] != false {
		t.Errorf("step 1 must carry enabled=false onto codeintel:\n%s", res.Text)
	}
	seen := 0
	for _, c := range res.Changes {
		if c.From == "compression.code_graph.enabled" {
			seen++
		}
	}
	if seen != 1 {
		t.Errorf("legacy key reported %d times, want 1: %+v", seen, res.Changes)
	}
}

// TestApply_RemovesDiskBudget pins step 3 (corpus-archival P4): the removed
// codeintel.index.disk_budget_mb key is DROPPED from the file — durably, so the
// deprecation warning stops recurring — while its siblings in the same block
// survive untouched. A migration that took the whole block with it would
// silently reset the operator's indexer settings.
func TestApply_RemovesDiskBudget(t *testing.T) {
	in := `[codeintel]
enabled = true

[codeintel.index]
on_start = false
disk_budget_mb = 500
workers = 4
`
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated {
		t.Fatalf("Migrated = false; the removed key should have been dropped\n%s", res.Text)
	}
	if strings.Contains(res.Text, "disk_budget_mb") {
		t.Errorf("disk_budget_mb survived the migration:\n%s", res.Text)
	}
	for _, keep := range []string{"on_start = false", "workers = 4", "enabled = true"} {
		if !strings.Contains(res.Text, keep) {
			t.Errorf("migration lost %q — only the removed key may be dropped:\n%s", keep, res.Text)
		}
	}
	var removed bool
	for _, c := range res.Changes {
		if c.From == "codeintel.index.disk_budget_mb" && c.Kind == "remove" && c.To == "" {
			removed = true
		}
	}
	if !removed {
		t.Errorf("no removal change reported for disk_budget_mb: %+v", res.Changes)
	}
}

// TestApply_OrgShareObsNesting pins the step-2 migration: the flat
// [org_client.share] obs_* keys move into the nested [org_client.share.obs]
// sub-table, values preserved, the sibling full_content untouched, and the
// result re-parses to the expected nested values (plane-separation audit M1).
func TestApply_OrgShareObsNesting(t *testing.T) {
	in := `[observer]
config_version = 1

[org_client.share]
full_content = true
obs_summary = true
obs_traces = true
obs_content = false
obs_eval_summary = true
`
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated || res.Skipped {
		t.Fatalf("want Migrated, got Migrated=%v Skipped=%v (%s)", res.Migrated, res.Skipped, res.SkipReason)
	}
	out := res.Text
	m := mustValidTOML(t, out)

	// Flat obs_* keys gone.
	if strings.Contains(out, "obs_summary") || strings.Contains(out, "obs_eval_summary") ||
		strings.Contains(out, "obs_traces") || strings.Contains(out, "obs_content") {
		t.Errorf("legacy flat obs_* keys still present:\n%s", out)
	}
	oc, _ := m["org_client"].(map[string]any)
	share, _ := oc["share"].(map[string]any)
	if share == nil || share["full_content"] != true {
		t.Errorf("full_content not preserved in [org_client.share]: %#v", share)
	}
	obs, _ := share["obs"].(map[string]any)
	if obs == nil {
		t.Fatalf("[org_client.share.obs] missing: %#v", share)
	}
	if obs["summary"] != true || obs["traces"] != true || obs["content"] != false || obs["eval_summary"] != true {
		t.Errorf("nested obs values wrong: %#v", obs)
	}
	stampObs, _ := m["observer"].(map[string]any)
	if got := stampObs["config_version"]; got != int64(LatestVersion()) {
		t.Errorf("config_version = %v, want %d", got, LatestVersion())
	}
}

// TestApply_OrgShareObsNesting_NestedWins pins that when the nested target
// is already set, the flat source is dropped and the nested value stays.
func TestApply_OrgShareObsNesting_NestedWins(t *testing.T) {
	in := `[org_client.share]
obs_summary = false

[org_client.share.obs]
summary = true
`
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated || res.Skipped {
		t.Fatalf("want Migrated, got Migrated=%v Skipped=%v", res.Migrated, res.Skipped)
	}
	m := mustValidTOML(t, res.Text)
	if strings.Contains(res.Text, "obs_summary") {
		t.Errorf("flat obs_summary should be dropped:\n%s", res.Text)
	}
	oc, _ := m["org_client"].(map[string]any)
	share, _ := oc["share"].(map[string]any)
	obs, _ := share["obs"].(map[string]any)
	if obs == nil || obs["summary"] != true {
		t.Errorf("nested obs.summary=true must win: %#v", obs)
	}
}

// TestApply_Step5_StripsReemittedFlatObsKeys pins step 5: a file already
// stamped at v4 that still carries the four flat [org_client.share] obs_*
// keys (the shape a full config.WriteToml re-marshal produced while the
// struct fields existed) has them removed, and the nested
// [org_client.share.obs] values stay exactly as they were - including where
// the stale flat value disagrees with the nested one. Step 2 never runs here.
func TestApply_Step5_StripsReemittedFlatObsKeys(t *testing.T) {
	in := "" +
		"[observer]\n" +
		"  config_version = 4\n" +
		"\n" +
		"[org_client]\n" +
		"  enabled = true\n" +
		"  [org_client.share]\n" +
		"    full_content = true\n" +
		"    obs_summary = true\n" +
		"    obs_traces = false\n" +
		"    obs_content = true\n" +
		"    obs_eval_summary = false\n" +
		"    [org_client.share.obs]\n" +
		"      summary = false\n" +
		"      traces = true\n" +
		"      content = false\n" +
		"      eval_summary = true\n" +
		"      admission = false\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated || res.Skipped {
		t.Fatalf("want Migrated, got Migrated=%v Skipped=%v (%s)", res.Migrated, res.Skipped, res.SkipReason)
	}
	for _, flat := range []string{"obs_summary", "obs_traces", "obs_content", "obs_eval_summary"} {
		if strings.Contains(res.Text, flat) {
			t.Errorf("flat %s survived step 5:\n%s", flat, res.Text)
		}
	}
	m := mustValidTOML(t, res.Text)
	oc, _ := m["org_client"].(map[string]any)
	share, _ := oc["share"].(map[string]any)
	if share == nil || share["full_content"] != true || oc["enabled"] != true {
		t.Errorf("sibling org_client keys must be untouched: %#v", oc)
	}
	obs, _ := share["obs"].(map[string]any)
	want := map[string]any{"summary": false, "traces": true, "content": false, "eval_summary": true, "admission": false}
	for k, v := range want {
		if obs[k] != v {
			t.Errorf("nested obs.%s = %v, want %v (nested must stay authoritative)", k, obs[k], v)
		}
	}
	stamp, _ := m["observer"].(map[string]any)
	if got := stamp["config_version"]; got != int64(LatestVersion()) {
		t.Errorf("config_version = %v, want %d", got, LatestVersion())
	}
	for _, c := range res.Changes {
		if c.Kind == "rename" && c.Note != droppedTargetSet {
			t.Errorf("every flat key had a nested target, so each must be dropped, got %+v", c)
		}
	}
}

// TestApply_Step5_CarriesHandAddedFlatKey pins why step 5 keeps the rename
// shape: a flat key hand-added to an already-stamped file with NO nested
// counterpart is the value the loader honored until the fields were
// removed, so it lands on the nested key instead of being silently dropped.
func TestApply_Step5_CarriesHandAddedFlatKey(t *testing.T) {
	in := "[observer]\nconfig_version = 4\n\n[org_client.share]\nobs_summary = true\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	m := mustValidTOML(t, res.Text)
	oc, _ := m["org_client"].(map[string]any)
	share, _ := oc["share"].(map[string]any)
	obs, _ := share["obs"].(map[string]any)
	if obs == nil || obs["summary"] != true {
		t.Errorf("hand-added obs_summary=true must land on obs.summary:\n%s", res.Text)
	}
	if strings.Contains(res.Text, "obs_summary") {
		t.Errorf("flat obs_summary survived:\n%s", res.Text)
	}
}

// TestApply_Step2ThenStep5_NoDoubleCount pins that a never-migrated (v0)
// file runs step 2 (values carried onto [org_client.share.obs]) and step 5
// does not report the same flat key a second time.
func TestApply_Step2ThenStep5_NoDoubleCount(t *testing.T) {
	in := "[org_client.share]\nobs_traces = true\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	seen := 0
	for _, c := range res.Changes {
		if c.From == "org_client.share.obs_traces" {
			seen++
			if c.Note != "renamed to org_client.share.obs.traces" {
				t.Errorf("step 2 must own a v0 file's flat key, got note %q", c.Note)
			}
		}
	}
	if seen != 1 {
		t.Errorf("flat key reported %d times, want 1: %+v", seen, res.Changes)
	}
}

// TestApply_Step6_StripsAggregateShare pins step 6 (the anonymous monthly
// totals retired in v1.49.1, decisions log L-476): a file stamped at v5
// that still carries the [aggregate_share] section a full re-marshal wrote
// (Default() seeded its endpoint, so the section reached files that never
// opted in) loses every key and the hollow table, keeps everything else,
// and is stamped at the latest version.
func TestApply_Step6_StripsAggregateShare(t *testing.T) {
	in := "" +
		"[observer]\n" +
		"  config_version = 5\n" +
		"\n" +
		"[aggregate_share]\n" +
		"  enabled = true\n" +
		"  endpoint = \"https://aggregate.superbased.app/v1/submit\"\n" +
		"  allow_custom_endpoint = false\n" +
		"\n" +
		"[remote]\n" +
		"  enabled = false\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated || res.Skipped {
		t.Fatalf("want Migrated, got Migrated=%v Skipped=%v (%s)", res.Migrated, res.Skipped, res.SkipReason)
	}
	m := mustValidTOML(t, res.Text)
	if strings.Contains(res.Text, "aggregate_share") || strings.Contains(res.Text, "aggregate.superbased.app") {
		t.Errorf("[aggregate_share] survived step 6:\n%s", res.Text)
	}
	if _, ok := m["aggregate_share"]; ok {
		t.Errorf("[aggregate_share] still decodes:\n%s", res.Text)
	}
	rem, _ := m["remote"].(map[string]any)
	if rem["enabled"] != false {
		t.Errorf("untouched [remote] lost: %#v", m)
	}
	obs, _ := m["observer"].(map[string]any)
	if got := obs["config_version"]; got != int64(LatestVersion()) {
		t.Errorf("config_version = %v, want %d", got, LatestVersion())
	}
	removed := 0
	for _, c := range res.Changes {
		if strings.HasPrefix(c.From, "aggregate_share.") {
			if c.Kind != "remove" {
				t.Errorf("%s: kind %q, want remove", c.From, c.Kind)
			}
			removed++
		}
	}
	if removed != 3 {
		t.Errorf("removed %d aggregate_share keys, want 3: %+v", removed, res.Changes)
	}
}

// TestApply_Step6_DottedFormAndUnknownKey: the dotted form is stripped too,
// and a key the rail never had (hand-added) is left alone, so the table it
// sits in stays; the loader ignores it either way.
func TestApply_Step6_DottedFormAndUnknownKey(t *testing.T) {
	dotted := "aggregate_share.enabled = true\naggregate_share.endpoint = \"https://x.example/v1\"\n"
	res, err := Apply(dotted)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated || strings.Contains(res.Text, "aggregate_share") {
		t.Errorf("dotted keys not stripped (Migrated=%v):\n%s", res.Migrated, res.Text)
	}
	mustValidTOML(t, res.Text)

	unknown := "[aggregate_share]\nenabled = false\nnote = \"mine\"\n"
	res, err = Apply(unknown)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if strings.Contains(res.Text, "enabled") {
		t.Errorf("enabled survived:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "[aggregate_share]") || !strings.Contains(res.Text, `note = "mine"`) {
		t.Errorf("a key step 6 does not own must stay, with its table:\n%s", res.Text)
	}
	mustValidTOML(t, res.Text)
}

// TestApply_Step6_CurrentFileUntouched: a v6 file is never rewritten, even
// if someone typed the section back in; the loader ignores it.
func TestApply_Step6_CurrentFileUntouched(t *testing.T) {
	in := "[observer]\nconfig_version = 6\n\n[aggregate_share]\nenabled = true\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Migrated || res.Text != in {
		t.Errorf("a current file must be left as is:\n%s", res.Text)
	}
}

// componentsOf decodes res.Text and returns its [components] table.
func componentsOf(t *testing.T, text string) map[string]any {
	t.Helper()
	m := mustValidTOML(t, text)
	c, _ := m["components"].(map[string]any)
	return c
}

// strs turns a decoded TOML array into strings.
func strs(v any) []string {
	var out []string
	if a, ok := v.([]any); ok {
		for _, e := range a {
			s, _ := e.(string)
			out = append(out, s)
		}
	}
	return out
}

// TestApply_Step7_StripsRetiredComponentID pins v1.49.2 D2-8: the retired
// egress.aggregate-share id leaves [components] add and remove, every other
// id stays in order, and the file is stamped at the latest version, in the
// single-line form `observer components` writes and in hand-written
// multiline forms.
func TestApply_Step7_StripsRetiredComponentID(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		wantAdd    []string
		wantRemove []string
		wantLine   string // a line the output must hold verbatim ("" = none)
	}{
		{
			name: "single line add, BurntSushi indent",
			in: "[observer]\n  config_version = 6\n\n[components]\n" +
				"  add = [\"terminals.sandbox.oci\", \"egress.aggregate-share\", \"security.githooks\"]\n",
			wantAdd:  []string{"terminals.sandbox.oci", "security.githooks"},
			wantLine: `  add = ["terminals.sandbox.oci", "security.githooks"]`,
		},
		{
			name: "single line remove with comment, literal strings",
			in: "[components]\ndistro = \"developer\"\n" +
				"remove = ['egress.aggregate-share', 'security.code']  # mine\n",
			wantRemove: []string{"security.code"},
			wantLine:   `remove = ['security.code']  # mine`,
		},
		{
			name: "sole add entry beside a distro drops the key",
			in:   "[components]\ndistro = \"developer\"\nadd = [\"egress.aggregate-share\"]\n",
		},
		{
			name: "both lists",
			in: "[components]\nadd = [\"egress.aggregate-share\", \"integration.service\"]\n" +
				"remove = [\"egress.aggregate-share\", \"security.code\"]\n",
			wantAdd:    []string{"integration.service"},
			wantRemove: []string{"security.code"},
		},
		{
			name: "multiline, one element per line",
			in: "[components]\nadd = [\n  \"integration.service\",\n  \"egress.aggregate-share\",  # the totals\n" +
				"  \"security.githooks\",\n]\n",
			wantAdd:  []string{"integration.service", "security.githooks"},
			wantLine: `  "security.githooks",`,
		},
		{
			name: "multiline, retired id shares the closing line",
			in: "[components]\nadd = [\n  \"integration.service\",\n  \"egress.aggregate-share\"]  # tail\n" +
				"distro = \"minimal\"\n",
			wantAdd:  []string{"integration.service"},
			wantLine: `add = ["integration.service"]  # tail`,
		},
		{
			name:    "dotted keys at the root",
			in:      "components.add = [\"integration.service\", \"egress.aggregate-share\"]\n",
			wantAdd: []string{"integration.service"},
		},
		// v1.49.2 M1: a separator before the next element must not be left
		// as the array's first token.
		{
			name:     "leading commas, retired id first",
			in:       "[components]\nadd = [\n    \"egress.aggregate-share\"\n  , \"integration.service\"\n]\n",
			wantAdd:  []string{"integration.service"},
			wantLine: `add = ["integration.service"]`,
		},
		{
			name:     "leading commas, retired id last",
			in:       "[components]\nadd = [\n    \"integration.service\"\n  , \"egress.aggregate-share\"\n]\n",
			wantAdd:  []string{"integration.service"},
			wantLine: `add = ["integration.service"]`,
		},
		{
			name:     "a comma on a line of its own after the retired id",
			in:       "[components]\nadd = [\n  \"egress.aggregate-share\"\n  ,\n  \"integration.service\"\n]\n",
			wantAdd:  []string{"integration.service"},
			wantLine: `add = ["integration.service"]`,
		},
		{
			name:     "a comma on a line of its own before the retired id",
			in:       "[components]\nadd = [\n  \"integration.service\"\n  ,\n  \"egress.aggregate-share\"\n]\n",
			wantAdd:  []string{"integration.service"},
			wantLine: `  ,`,
		},
		{
			name:     "a comment between the retired id and its comma",
			in:       "[components]\nadd = [\n  \"egress.aggregate-share\"  # the totals\n  , \"integration.service\"\n]\n",
			wantAdd:  []string{"integration.service"},
			wantLine: `add = ["integration.service"]`,
		},
		{
			name:     "a rewritten key line keeps its own spelling up to the bracket",
			in:       "[components]\nadd=[\"integration.service\", \"egress.aggregate-share\"]\n",
			wantAdd:  []string{"integration.service"},
			wantLine: `add=["integration.service"]`,
		},
		// v1.49.2 S1: a CRLF file's multiline list is plain strings too.
		{
			name:     "CRLF multiline",
			in:       "[components]\r\nadd = [\r\n  \"integration.service\",\r\n  \"egress.aggregate-share\",\r\n]\r\n",
			wantAdd:  []string{"integration.service"},
			wantLine: "  \"integration.service\",\r",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := Apply(c.in)
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if !res.Migrated || res.Skipped {
				t.Fatalf("want Migrated, got Migrated=%v Skipped=%v (%s)\n%s", res.Migrated, res.Skipped, res.SkipReason, res.Text)
			}
			if strings.Contains(res.Text, "egress.aggregate-share") {
				t.Errorf("retired id survived:\n%s", res.Text)
			}
			comp := componentsOf(t, res.Text)
			if got := strs(comp["add"]); strings.Join(got, ",") != strings.Join(c.wantAdd, ",") {
				t.Errorf("add = %v, want %v\n%s", got, c.wantAdd, res.Text)
			}
			if got := strs(comp["remove"]); strings.Join(got, ",") != strings.Join(c.wantRemove, ",") {
				t.Errorf("remove = %v, want %v\n%s", got, c.wantRemove, res.Text)
			}
			if c.wantLine != "" && !strings.Contains(res.Text, c.wantLine+"\n") {
				t.Errorf("want line %q in:\n%s", c.wantLine, res.Text)
			}
			m := mustValidTOML(t, res.Text)
			obs, _ := m["observer"].(map[string]any)
			if got := obs["config_version"]; got != int64(LatestVersion()) {
				t.Errorf("config_version = %v, want %d", got, LatestVersion())
			}
			items := 0
			for _, ch := range res.Changes {
				if ch.Kind == "remove-item" {
					if ch.Item != "egress.aggregate-share" || !strings.HasPrefix(ch.From, "components.") || ch.Note == "" {
						t.Errorf("bad change %+v", ch)
					}
					items++
				}
			}
			want := 1
			if c.wantRemove != nil && c.wantAdd != nil {
				want = 2 // the id left both lists
			}
			if items != want {
				t.Errorf("remove-item changes = %d, want %d: %+v", items, want, res.Changes)
			}
			again, err := Apply(res.Text)
			if err != nil || again.Migrated || again.Text != res.Text {
				t.Errorf("second Apply must be a no-op (err=%v migrated=%v)", err, again.Migrated)
			}
		})
	}
}

// TestApply_Step7_KeepsSoleSelection pins the guard: where the retired id
// is all the [components] block selects, it stays. Dropping it would leave
// the block empty, the unconfigured posture, which on an org-managed node
// stops selecting the opt-in modules a configured block selects; the id
// matches nothing either way. Such a file is not rewritten at all.
func TestApply_Step7_KeepsSoleSelection(t *testing.T) {
	for _, in := range []string{
		"[observer]\nconfig_version = 6\n\n[components]\nadd = [\"egress.aggregate-share\"]\n",
		"[components]\ndistro = \"\"\nadd = [\"egress.aggregate-share\"]\nremove = [\"egress.aggregate-share\"]\n",
		"[components]\nremove = ['egress.aggregate-share']\nadd = []\n",
	} {
		res, err := Apply(in)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if res.Migrated || res.Skipped || res.Text != in {
			t.Errorf("a block whose only selection is the retired id must stay as is (Migrated=%v Skipped=%v):\n%s", res.Migrated, res.Skipped, res.Text)
		}
	}
	// With a step-6 edit in the same run, the file is migrated but the
	// sole selection still stays.
	in := "[aggregate_share]\nenabled = false\n\n[components]\nadd = [\"egress.aggregate-share\"]\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated || !strings.Contains(res.Text, `add = ["egress.aggregate-share"]`) {
		t.Errorf("step 6 must run and the sole selection stay:\n%s", res.Text)
	}
	if res.ToVersion != 6 {
		t.Errorf("a run that keeps step 7's id must stamp 6, got %d", res.ToVersion)
	}
	for _, ch := range res.Changes {
		if ch.Kind == "remove-item" {
			t.Errorf("no item may be reported removed: %+v", ch)
		}
	}
}

// TestApply_Step7_HeldStampsBelowTheStep pins v1.49.2 R3-N1: a run that
// edits the file for an earlier step while the guard keeps step 7's id
// stamps the file 6, not 7. A file stamped 7 would never run step 7
// again, so once the user adds a component beside the id, doctor's "the
// config upgrade removes it" would not come true. Stamped 6, the held
// file is left alone, and the first run after the block selects more
// drops the id and stamps 7.
func TestApply_Step7_HeldStampsBelowTheStep(t *testing.T) {
	in := "[observer]\nconfig_version = 5\n\n[aggregate_share]\nenabled = false\n\n[components]\nadd = [\"egress.aggregate-share\"]\n"
	res, err := Apply(in)
	if err != nil || !res.Migrated || res.Skipped {
		t.Fatalf("want Migrated, got %+v, %v", res, err)
	}
	m := mustValidTOML(t, res.Text)
	if m["aggregate_share"] != nil || res.FromVersion != 5 || res.ToVersion != 6 {
		t.Errorf("want step 6 run and 5 -> 6, got %d -> %d:\n%s", res.FromVersion, res.ToVersion, res.Text)
	}
	if v := m["observer"].(map[string]any)["config_version"]; v != int64(6) {
		t.Errorf("config_version = %v, want 6", v)
	}
	if got := strs(componentsOf(t, res.Text)["add"]); strings.Join(got, ",") != "egress.aggregate-share" {
		t.Errorf("the sole selection must stay, add = %v", got)
	}
	stamped := false
	for _, ch := range res.Changes {
		stamped = stamped || (ch.Kind == "stamp" && ch.Note == "config_version = 6")
		if ch.Kind == "remove-item" {
			t.Errorf("no item may be reported removed: %+v", ch)
		}
	}
	if !stamped {
		t.Errorf("want a stamp change naming 6: %+v", res.Changes)
	}

	again, err := Apply(res.Text)
	if err != nil || again.Migrated || again.Text != res.Text {
		t.Errorf("while the id is the only selection a second run changes nothing: %+v, %v", again, err)
	}

	more := strings.Replace(res.Text, `add = ["egress.aggregate-share"]`, `add = ["egress.aggregate-share", "codeintel"]`, 1)
	later, err := Apply(more)
	if err != nil || !later.Migrated || later.FromVersion != 6 || later.ToVersion != LatestVersion() {
		t.Fatalf("once the block selects more, want 6 -> %d, got %+v, %v", LatestVersion(), later, err)
	}
	if got := strs(componentsOf(t, later.Text)["add"]); strings.Join(got, ",") != "codeintel" {
		t.Errorf("add = %v, want [codeintel]", got)
	}
}

// TestApply_Step7_DistroReadLikeTheLoader pins v1.49.2 R3-N2: the guard
// counts a distro as a selection exactly when ComponentsConfig.Configured
// would, on the decoded value, untrimmed. An empty string in any form,
// the multiline ones included, keeps a sole id; any other string, spaces
// included, is a selection, so the id goes. A value it cannot read
// counts as empty and keeps the id.
func TestApply_Step7_DistroReadLikeTheLoader(t *testing.T) {
	cases := []struct {
		distro string
		kept   bool
	}{
		{`""`, true},
		{`''`, true},
		{`"" # none`, true},
		{`""""""`, true},
		{"''''''", true},
		{`"developer"`, false},
		{`'developer'`, false},
		{`" "`, false},
		{`"\t"`, false},
		{`"""developer"""`, false},
		{"'''developer'''", false},
		{`"""developer""" # c`, false},
	}
	for _, tc := range cases {
		in := "[components]\ndistro = " + tc.distro + "\nadd = [\"egress.aggregate-share\"]\n"
		mustValidTOML(t, in)
		res, err := Apply(in)
		if err != nil || res.Skipped {
			t.Fatalf("%s: %+v, %v", tc.distro, res, err)
		}
		if gotKept := strings.Contains(res.Text, "egress.aggregate-share"); gotKept != tc.kept {
			t.Errorf("distro = %s: kept = %v, want %v:\n%s", tc.distro, gotKept, tc.kept, res.Text)
		}
	}
}

// TestScalarEmpty is the row table of the guard's string reader.
func TestScalarEmpty(t *testing.T) {
	cases := []struct {
		rhs       string
		empty, ok bool
	}{
		{`""`, true, true},
		{`''`, true, true},
		{`""""""`, true, true},
		{"''''''", true, true},
		{`"x"`, false, true},
		{`'x'`, false, true},
		{`"\""`, false, true},
		{`"""x"""`, false, true},
		{`"""""""`, false, true},
		{`"""`, false, false},
		{`""""`, false, false},
		{`"""x`, false, false},
		{`"x`, false, false},
		{`"x" "y"`, false, false},
		{`5`, false, false},
		{`true`, false, false},
		{``, false, false},
	}
	for _, tc := range cases {
		if empty, ok := scalarEmpty(tc.rhs); empty != tc.empty || ok != tc.ok {
			t.Errorf("scalarEmpty(%s) = %v, %v; want %v, %v", tc.rhs, empty, ok, tc.empty, tc.ok)
		}
	}
}

// TestApply_Step7_RootDottedComponents pins the dotted forms written at
// the root, before any table header (review round 3, R3-N3): step 7
// finds the list and drops the id; it is kept only where it is the
// block's only selection.
func TestApply_Step7_RootDottedComponents(t *testing.T) {
	cases := []struct {
		name, in string
		want     string // the add list that remains, "" when the id is kept
	}{
		{"plain", "components.distro = \"developer\"\ncomponents.add = [\"egress.aggregate-share\", \"codeintel\"]\n", "codeintel"},
		{"quoted table name", "\"components\".add = [\"egress.aggregate-share\", \"codeintel\"]\n", "codeintel"},
		{"spaced dots", "components . add = [\"egress.aggregate-share\", \"codeintel\"]\n", "codeintel"},
		{"multiline", "components.add = [\n  \"egress.aggregate-share\",\n  \"codeintel\",\n]\n", "codeintel"},
		{"stamped 6", "components.add = [\"codeintel\", \"egress.aggregate-share\"]\n\n[observer]\nconfig_version = 6\n", "codeintel"},
		{"sole selection", "components.add = [\"egress.aggregate-share\"]\n", ""},
	}
	for _, tc := range cases {
		res, err := Apply(tc.in)
		if err != nil || res.Skipped {
			t.Fatalf("%s: %+v, %v", tc.name, res, err)
		}
		got := strs(componentsOf(t, res.Text)["add"])
		if tc.want == "" {
			if res.Migrated || res.Text != tc.in {
				t.Errorf("%s: a sole selection must leave the file as it is:\n%s", tc.name, res.Text)
			}
			continue
		}
		if !res.Migrated || strings.Join(got, ",") != tc.want || strings.Count(res.Text, "[observer]") != 1 {
			t.Errorf("%s: want add = [%s] and one [observer], got %v:\n%s", tc.name, tc.want, got, res.Text)
		}
	}
}

// TestApply_Step7_UnreadableList: a list that names the retired id in a
// shape the editor cannot read skips the whole run; one that does not
// mention it is left alone and the rest of the run goes ahead.
func TestApply_Step7_UnreadableList(t *testing.T) {
	in := "[components]\ndistro = \"developer\"\nadd = [\"\"\"egress.aggregate-share\"\"\"]\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Skipped || res.Text != in || !strings.Contains(res.SkipReason, "components.add") {
		t.Errorf("want Skipped naming components.add, got Skipped=%v reason=%q", res.Skipped, res.SkipReason)
	}

	other := "[aggregate_share]\nenabled = true\n\n[components]\nadd = [1, 2]\n"
	res, err = Apply(other)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Skipped || !res.Migrated || strings.Contains(res.Text, "aggregate_share") || !strings.Contains(res.Text, "add = [1, 2]") {
		t.Errorf("an unrelated list must not block the run (Skipped=%v):\n%s", res.Skipped, res.Text)
	}
}

// TestApply_Step7_CurrentFileUntouched: a v7 file is never rewritten.
func TestApply_Step7_CurrentFileUntouched(t *testing.T) {
	in := "[observer]\nconfig_version = 7\n\n[components]\nadd = [\"a.b\", \"egress.aggregate-share\"]\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Migrated || res.Text != in {
		t.Errorf("a current file must be left as is:\n%s", res.Text)
	}
}

// TestParseStringArray covers the tokenizer's accept and refuse rows.
func TestParseStringArray(t *testing.T) {
	cases := []struct {
		text string
		ok   bool
		n    int
	}{
		{`a = []`, true, 0},
		{`a = ["x"]`, true, 1},
		{`a = ["x",]`, true, 1},
		{`a = [ "x" , 'y' ]  # c`, true, 2},
		{"a = [\n  # lead\n  \"x\", # one\n  'y'\n]", true, 2},
		{`a = ["x\"q", "y"]`, true, 2},
		{`a = [,"x"]`, false, 0},
		{`a = ["x" "y"]`, false, 0},
		{`a = ["x",,"y"]`, false, 0},
		{`a = [1]`, false, 0},
		{`a = [["x"]]`, false, 0},
		{`a = "x"`, false, 0},
		{`a = ["x"] trailing`, false, 0},
		{"a = [\"x\"", false, 0},
		{`a = ["""x"""]`, false, 0},
	}
	for _, c := range cases {
		lines, _ := SplitLines(c.text)
		arr, ok := parseStringArray(lines, 0)
		if ok != c.ok || (ok && len(arr.elems) != c.n) {
			t.Errorf("%q: ok=%v n=%d, want ok=%v n=%d", c.text, ok, len(arr.elems), c.ok, c.n)
		}
	}
}

// TestNotesDoNotRepeatTheVerb pins the report's words: a printer writes
// "<key> removed (<note>)" and "<old> → <new> (<note>)", so a note that
// starts with "removed" or nests parentheses reads "removed (removed
// (...))" (the v1.49.2 N9 start message showed it).
func TestNotesDoNotRepeatTheVerb(t *testing.T) {
	check := func(where, note string) {
		if strings.HasPrefix(note, "removed") || strings.ContainsAny(note, "()") {
			t.Errorf("%s: note %q repeats the verb or nests parentheses", where, note)
		}
	}
	for _, st := range steps {
		for _, rn := range st.renames {
			if rn.to == nil {
				check(dottedPath(rn.from), rn.note)
			}
		}
		for _, it := range st.items {
			check(dottedPath(it.path), it.note)
		}
	}
	check("droppedTargetSet", droppedTargetSet)
}

// TestApply_CRLFMultilineListDoesNotSkipTheRun: a CRLF file with a
// multiline [components] list used to skip the whole run, steps 1-6
// included, with a false "not a plain array of strings" reason (v1.49.2
// S1). It migrates, and every line it keeps keeps its CRLF ending.
func TestApply_CRLFMultilineListDoesNotSkipTheRun(t *testing.T) {
	in := "[aggregate_share]\r\nenabled = false\r\n\r\n[components]\r\nadd = [\r\n" +
		"  \"integration.service\",\r\n  \"egress.aggregate-share\",\r\n]\r\n"
	res, err := Apply(in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Migrated || res.Skipped {
		t.Fatalf("want Migrated, got Migrated=%v Skipped=%v (%s)", res.Migrated, res.Skipped, res.SkipReason)
	}
	if strings.Contains(res.Text, "aggregate") {
		t.Errorf("step 6 and step 7 must both run:\n%q", res.Text)
	}
	if got := strs(componentsOf(t, res.Text)["add"]); strings.Join(got, ",") != "integration.service" {
		t.Errorf("add = %v", got)
	}
	for _, l := range strings.SplitAfter(res.Text, "\n") {
		if strings.HasSuffix(l, "\n") && !strings.HasSuffix(l, "\r\n") {
			t.Errorf("line %q lost its CRLF ending in:\n%q", l, res.Text)
		}
	}
}
