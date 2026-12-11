package dashboard

import (
	"net/http"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestTerminalSandboxHostedLimitsSet pins the hosted spend limits' "set"
// flags on the sandbox save: a kept-alive row (SandHold) applies a limit
// only when config.toml sets it, so the GET reports which are set, and a
// PUT that marks a limit set writes it even at the built-in value (60 / 240),
// which the save would otherwise skip as unchanged.
func TestTerminalSandboxHostedLimitsSet(t *testing.T) {
	s, h := newManageServer(t)
	loaded := func() config.HostedLimitKeys {
		t.Helper()
		cfg, err := config.Load(config.LoadOptions{GlobalPath: s.opts.ConfigPath})
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Terminal.Sandbox.Hosted.LimitsSet
	}
	replySet := func(out map[string]any) map[string]any {
		sb, _ := out["sandbox"].(map[string]any)
		hosted, _ := sb["hosted"].(map[string]any)
		set, _ := hosted["limits_set"].(map[string]any)
		return set
	}
	base := `"backend":"bwrap","home_mode":"tmpfs","prep_timeout_seconds":300`
	hosted := func(extra string) string {
		return `{` + base + `,"hosted":{"min_session_minutes":30,"key_custody":"home_relay","memory_images":"avoid","checkpoint_minutes":5,"max_run_minutes":60,"daily_box_minutes":240,"e2b":{},"modal":{},"vercel":{}` + extra + `}}`
	}

	// The built-in values without the flag: nothing changed, nothing set.
	code, out := putSandboxConfig(t, h, hosted(""))
	if code != http.StatusOK {
		t.Fatalf("PUT = %d: %v", code, out)
	}
	if got := loaded(); got.MaxRunMinutes || got.DailyBoxMinutes {
		t.Fatalf("an unmarked built-in value was written: %+v", got)
	}
	if set := replySet(out); set["max_run_minutes"] != false || set["daily_box_minutes"] != false {
		t.Fatalf("reply limits_set = %v, want both false", set)
	}

	// Marked set: written at exactly the built-in value.
	code, out = putSandboxConfig(t, h, hosted(`,"limits_set":{"max_run_minutes":true,"daily_box_minutes":false}`))
	if code != http.StatusOK {
		t.Fatalf("PUT = %d: %v", code, out)
	}
	if got := loaded(); !got.MaxRunMinutes || got.DailyBoxMinutes {
		t.Fatalf("after marking max_run_minutes set: %+v, want only it set", got)
	}
	if set := replySet(out); set["max_run_minutes"] != true || set["daily_box_minutes"] != false {
		t.Fatalf("reply limits_set = %v", set)
	}

	// A changed value is set without the flag, and a set key stays set.
	code, out = putSandboxConfig(t, h, `{`+base+`,"hosted":{"min_session_minutes":30,"key_custody":"home_relay","memory_images":"avoid","checkpoint_minutes":5,"max_run_minutes":60,"daily_box_minutes":480,"e2b":{},"modal":{},"vercel":{}}}`)
	if code != http.StatusOK {
		t.Fatalf("PUT = %d: %v", code, out)
	}
	if got := loaded(); !got.MaxRunMinutes || !got.DailyBoxMinutes {
		t.Fatalf("after changing daily_box_minutes: %+v, want both set", got)
	}
	if set := replySet(out); set["max_run_minutes"] != true || set["daily_box_minutes"] != true {
		t.Fatalf("reply limits_set = %v", set)
	}
	if kept := replyKept(out); kept["max_run_minutes"] != float64(60) || kept["daily_box_minutes"] != float64(480) {
		t.Fatalf("reply kept_alive_limits = %v, want 60 and 480", kept)
	}
}

// replyKept is a sandbox reply's hosted.kept_alive_limits.
func replyKept(out map[string]any) map[string]any {
	sb, _ := out["sandbox"].(map[string]any)
	hosted, _ := sb["hosted"].(map[string]any)
	kept, _ := hosted["kept_alive_limits"].(map[string]any)
	return kept
}

// TestTerminalSandboxHostedKeptAliveLimits pins the number the panel shows
// for SandHold: what a kept-alive row applies, never the built-in 60 / 240.
// An organization pin of 1000 with nothing local is 1000 (the merge leaves
// the default in the value); a save that newly writes a value under the pin
// reports that value, as the next load would; a value above the pin stays
// at the pin; a pinned key sent back unchanged keeps the pin's number.
func TestTerminalSandboxHostedKeptAliveLimits(t *testing.T) {
	pinned := config.HostedLimitKeys{MaxRunMinutes: true, MaxRunMinutesPin: 1000}
	hosted := func(run, daily int, k config.HostedLimitKeys) config.TerminalSandboxHostedConfig {
		c := config.Default().Terminal.Sandbox.Hosted
		c.MaxRunMinutes, c.DailyBoxMinutes, c.LimitsSet = run, daily, k
		return c
	}
	marked := &hostedLimitsSetPayload{MaxRunMinutes: true}
	cases := []struct {
		name      string
		loaded    config.HostedLimitKeys
		sent      *hostedLimitsSetPayload
		run       int // the value after the save (the load had 240)
		wantRun   int
		wantDaily int
	}{
		{"nothing set: no limit", config.HostedLimitKeys{}, nil, 240, 0, 0},
		{"marked at the built-in value", config.HostedLimitKeys{}, marked, 240, 240, 0},
		{"pin of 1000, nothing local", pinned, nil, 240, 1000, 0},
		{"pin sent back marked, unchanged", pinned, marked, 240, 1000, 0},
		{"pinned key lowered to 500", pinned, marked, 500, 500, 0},
		{"pinned key raised to 2000", pinned, marked, 2000, 1000, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := hosted(240, 240, tc.loaded)
			after := hosted(tc.run, 240, tc.loaded)
			after.LimitsSet = hostedLimitsAfterSave(tc.sent, tc.loaded, before, after)
			got := hostedKeptAliveToPayload(after)
			if got.MaxRunMinutes != tc.wantRun || got.DailyBoxMinutes != tc.wantDaily {
				t.Fatalf("kept-alive = %+v, want run %d daily %d", got, tc.wantRun, tc.wantDaily)
			}
		})
	}
}
