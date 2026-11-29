package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// loadAdmissionTOML loads body as the global config file.
func loadAdmissionTOML(t *testing.T, body string) ObservabilityAdmissionConfig {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(LoadOptions{GlobalPath: p, GovernanceSidecar: NoGovernanceSidecar})
	if err != nil {
		t.Fatal(err)
	}
	return c.Observability.Admission
}

// TestNodeTOMLParsesWaveOneFields pins L-209 ruling 5: the node TOML parses
// the AI gateway wave-1 admission fields the node editor carries
// (normalize, scan_tool_results, applies_to, and a criterion's own fail_mode
// and timeout_ms), and a file without them keeps today's zero values.
func TestNodeTOMLParsesWaveOneFields(t *testing.T) {
	ac := loadAdmissionTOML(t, `
[observability]
enabled = true

[observability.admission]
enabled = true
mode = "enforce"
heuristics = "v2"
normalize = true
scan_tool_results = true

[observability.admission.applies_to]
services = ["support-bot"]
keys = ["chat"]
models = ["gpt-*"]
tags = ["prod"]

[[observability.admission.criterion]]
id = "AD-300"
type = "pii"
categories = ["card", "email"]
action = "deny"
decision = "deny"
severity = "high"
fail_mode = "closed"
timeout_ms = 500
`)
	if !ac.Normalize || !ac.ScanToolResults || ac.Heuristics != "v2" {
		t.Fatalf("policy fields lost: %+v", ac)
	}
	want := AdmissionSelectorConfig{Services: []string{"support-bot"}, Keys: []string{"chat"}, Models: []string{"gpt-*"}, Tags: []string{"prod"}}
	if !reflect.DeepEqual(ac.AppliesTo, want) || ac.AppliesTo.IsZero() {
		t.Fatalf("applies_to = %+v, want %+v", ac.AppliesTo, want)
	}
	if len(ac.Criterion) != 1 {
		t.Fatalf("criteria = %+v", ac.Criterion)
	}
	if c := ac.Criterion[0]; c.FailMode != "closed" || c.TimeoutMillis != 500 || c.Action != "deny" || len(c.Categories) != 2 {
		t.Fatalf("criterion = %+v", c)
	}

	plain := loadAdmissionTOML(t, "[observability.admission]\nenabled = true\n")
	if plain.Normalize || plain.ScanToolResults || !plain.AppliesTo.IsZero() || !reflect.DeepEqual(plain.Output, AdmissionOutputConfig{}) {
		t.Fatalf("a file without the wave-1 keys gained values: %+v", plain)
	}
}

// TestNodeTOMLParsesOutputPolicy pins the node's own admission.output
// policy ([observability.admission.output], lane W2-GUARD-WIRE): every key
// of contract section 2 the node carries parses into AdmissionOutputConfig.
func TestNodeTOMLParsesOutputPolicy(t *testing.T) {
	ac := loadAdmissionTOML(t, `
[observability.admission]
enabled = true

[observability.admission.output]
mode = "enforce"
strict = true
hold = "hold_chars"
hold_chars = 32
check_timeout_ms = 1500
order = ["tools", "pii"]
chain = true

[observability.admission.output.applies_to]
services = ["support-bot"]

[[observability.admission.output.criterion]]
id = "pii"
type = "pii"
categories = ["email"]
action = "redact"
decision = "deny"
severity = "high"
fail_mode = "open"
timeout_ms = 250

[[observability.admission.output.criterion]]
id = "tools"
type = "dangerous_actions"
target = "tool_calls"
tools = ["shell"]
decision = "deny"
`)
	o := ac.Output
	if o.Mode != "enforce" || !o.Strict || o.Hold != "hold_chars" || o.HoldChars != 32 || o.CheckTimeoutMillis != 1500 || !o.Chain {
		t.Fatalf("output policy = %+v", o)
	}
	if !reflect.DeepEqual(o.Order, []string{"tools", "pii"}) || !reflect.DeepEqual(o.AppliesTo.Services, []string{"support-bot"}) {
		t.Fatalf("order/applies_to = %+v / %+v", o.Order, o.AppliesTo)
	}
	if len(o.Criterion) != 2 {
		t.Fatalf("criteria = %+v", o.Criterion)
	}
	if c := o.Criterion[0]; c.Action != "redact" || c.FailMode != "open" || c.TimeoutMillis != 250 || !reflect.DeepEqual(c.Categories, []string{"email"}) {
		t.Fatalf("criterion 0 = %+v", c)
	}
	if c := o.Criterion[1]; c.Type != "dangerous_actions" || c.Target != "tool_calls" || !reflect.DeepEqual(c.Tools, []string{"shell"}) {
		t.Fatalf("criterion 1 = %+v", c)
	}
}
