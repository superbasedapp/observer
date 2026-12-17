//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestFillTelemetryLinkViewKeepsTheCodeInStep pins the local copy of the
// link code: saved when the server issues one, shown while the server's
// fingerprint matches it, dropped once another machine replaced it or the
// machine left.
func TestFillTelemetryLinkViewKeepsTheCodeInStep(t *testing.T) {
	cfg := config.Default()
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "obs.db")
	cfg.Telemetry.Endpoint = "https://telemetry.example.test"
	base := telemetryLinkView{Supported: true, WebURL: telemetryLinkWebURL(cfg, "")}
	code := "sbl-00000-11111-22222-33333"

	issued := cloudgateway.TelemetryLinkState{
		Linked: true, Self: "inst-aaaaaaaaaaaa", Code: code, CodeHint: telemetryLinkCodeHint(code), ViewPath: "/machines",
		Machines: []cloudgateway.TelemetryLinkMachine{{InstallID: "inst-aaaaaaaaaaaa"}, {InstallID: "inst-bbbbbbbbbbbb"}},
	}
	v := fillTelemetryLinkView(cfg, base, issued)
	if v.Code != code || readTelemetryLinkCode(cfg) != code {
		t.Fatalf("issued code not kept: view %q file %q", v.Code, readTelemetryLinkCode(cfg))
	}
	if v.WebURL != "https://telemetry.example.test/machines" || v.WebURLWithCode != v.WebURL+"#code="+code {
		t.Errorf("web urls %q %q", v.WebURL, v.WebURLWithCode)
	}
	if !v.Machines[0].This || v.Machines[1].This {
		t.Errorf("this-machine flag: %+v", v.Machines)
	}

	// A later read: the server sends only the fingerprint.
	issued.Code = ""
	if v := fillTelemetryLinkView(cfg, base, issued); v.Code != code {
		t.Errorf("matching fingerprint: code %q", v.Code)
	}
	// Replaced on another machine: the stale copy is dropped.
	issued.CodeHint = "00000000"
	if v := fillTelemetryLinkView(cfg, base, issued); v.Code != "" || readTelemetryLinkCode(cfg) != "" {
		t.Errorf("stale code kept: view %q file %q", v.Code, readTelemetryLinkCode(cfg))
	}
	// Not linked: nothing kept.
	_ = writeTelemetryLinkCode(cfg, code)
	if v := fillTelemetryLinkView(cfg, base, cloudgateway.TelemetryLinkState{}); v.Linked || readTelemetryLinkCode(cfg) != "" {
		t.Errorf("unlinked: %+v file %q", v, readTelemetryLinkCode(cfg))
	}
}

// TestTelemetryLinkOnServerWithoutLane: a telemetry server with no lane at
// all (every path 404, as cloud.superbased.app before the lane ships) reads
// as "does not offer linking yet", not as an error.
func TestTelemetryLinkOnServerWithoutLane(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cfgPath := switchHome(t, "tier = \"baseline\"\nenabled = true\n")
	if _, err := config.EditFile(cfgPath, func(c *config.Config) error { return config.SetConfigKey(c, "telemetry.endpoint", srv.URL) }); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		t.Fatal(err)
	}
	recordTelemetryNoticeForTest(t, cfg)
	v, err := telemetryLinkStatus(context.Background(), cfg)
	if !errors.Is(err, errTelemetryLinkUnavailable) || !strings.Contains(v.Reason, "does not offer linking") {
		t.Fatalf("err %v, reason %q", err, v.Reason)
	}
}

// TestTelemetryLinkRemovedLine: a removal that brought a new code says so;
// one that kept the old code says how to replace it.
func TestTelemetryLinkRemovedLine(t *testing.T) {
	const a, b = "sbl-AAAAA-AAAAA-AAAAA-AAAAA", "sbl-BBBBB-BBBBB-BBBBB-BBBBB"
	for _, tc := range []struct {
		before, after, want string
	}{
		{a, b, "The link code was replaced"},
		{"", b, "The link code was replaced"},
		{a, a, "run `observer telemetry link new`"},
		{a, "", "run `observer telemetry link new`"},
	} {
		if got := telemetryLinkRemovedLine("inst-1", tc.before, tc.after); !strings.Contains(got, tc.want) {
			t.Errorf("before %q after %q: %q, want %q", tc.before, tc.after, got, tc.want)
		}
	}
}
