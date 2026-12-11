package dashboard

import (
	"net/http"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestTerminalSandboxConfigAppsBlockRoundTrip pins [terminal.sandbox.apps]
// on the Settings save (the App sandbox limits group): the GET reports the
// block as the file holds it (the defaults here), an explicit PUT persists
// it, a PUT that omits it keeps the saved block, and a value the config
// refuses is a 400 that writes nothing.
func TestTerminalSandboxConfigAppsBlockRoundTrip(t *testing.T) {
	s, h := newManageServer(t)
	load := func() config.TerminalSandboxAppsConfig {
		t.Helper()
		cfg, err := config.Load(config.LoadOptions{GlobalPath: s.opts.ConfigPath})
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Terminal.Sandbox.Apps
	}
	base := `"backend":"bwrap","home_mode":"tmpfs","prep_timeout_seconds":300`
	code, out := putSandboxConfig(t, h, `{`+base+`}`)
	if code != http.StatusOK {
		t.Fatalf("PUT = %d: %v", code, out)
	}
	sb, _ := out["sandbox"].(map[string]any)
	apps, _ := sb["apps"].(map[string]any)
	def := config.Default().Terminal.Sandbox.Apps
	for key, want := range map[string]any{
		"backend":              "",
		"timeout_seconds":      float64(def.TimeoutSeconds),
		"max_lifetime_seconds": float64(def.MaxLifetimeSeconds),
		"boxes_at_once":        float64(def.BoxesAtOnce),
		"runs_per_minute":      float64(def.RunsPerMinute),
		"box_minutes_per_day":  float64(def.BoxMinutesPerDay),
	} {
		if apps[key] != want {
			t.Errorf("apps.%s in the response = %v, want %v", key, apps[key], want)
		}
	}

	explicit := `"apps":{"backend":" sandhold ","timeout_seconds":600,"max_lifetime_seconds":7200,"boxes_at_once":3,"runs_per_minute":10,"box_minutes_per_day":120}`
	code, out = putSandboxConfig(t, h, `{`+base+`,`+explicit+`}`)
	if code != http.StatusOK {
		t.Fatalf("explicit PUT = %d: %v", code, out)
	}
	want := config.TerminalSandboxAppsConfig{Backend: "sandhold", TimeoutSeconds: 600, MaxLifetimeSeconds: 7200, BoxesAtOnce: 3, RunsPerMinute: 10, BoxMinutesPerDay: 120}
	if got := load(); got != want {
		t.Fatalf("explicit PUT persisted %+v, want %+v", got, want)
	}

	// A client that predates the block keeps it, and so does a null.
	for _, body := range []string{`{` + base + `}`, `{` + base + `,"apps":null}`} {
		code, out = putSandboxConfig(t, h, body)
		if code != http.StatusOK {
			t.Fatalf("PUT %s = %d: %v", body, code, out)
		}
		if got := load(); got != want {
			t.Fatalf("PUT %s reset the block: %+v", body, got)
		}
	}

	for _, bad := range []string{
		`{` + base + `,"apps":{"timeout_seconds":10}}`,
		`{` + base + `,"apps":{"timeout_seconds":3600,"max_lifetime_seconds":600}}`,
		`{` + base + `,"apps":{"max_lifetime_seconds":2592001}}`,
		`{` + base + `,"apps":{"boxes_at_once":65}}`,
		`{` + base + `,"apps":{"runs_per_minute":-1}}`,
		`{` + base + `,"apps":{"box_minutes_per_day":92161}}`,
		`{` + base + `,"apps":{"backend":"a b"}}`,
	} {
		if code, out := putSandboxConfig(t, h, bad); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d: %v", bad, code, out)
		}
	}
	if got := load(); got != want {
		t.Fatalf("a refused PUT changed the block: %+v", got)
	}
}
