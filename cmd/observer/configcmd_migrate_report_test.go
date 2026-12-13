package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config/migrate"
)

// TestReportAutoMigrate_NamesEachChange pins v1.49.2 N9: the daemon's
// automatic migration at start names every change, so a removed section
// such as [aggregate_share] and a retired component id dropped from
// [components] are said, not just counted; and it uses the same words
// as `observer config migrate`.
func TestReportAutoMigrate_NamesEachChange(t *testing.T) {
	in := "[observer]\nconfig_version = 5\n\n[aggregate_share]\nenabled = true\n\n" +
		"[components]\nadd = [\"integration.service\", \"egress.aggregate-share\"]\n"
	res, err := migrate.Apply(in)
	if err != nil || !res.Migrated {
		t.Fatalf("Apply: err=%v migrated=%v", err, res.Migrated)
	}
	var out bytes.Buffer
	reportAutoMigrate(&out, "/home/me/.observer/config.toml", res, nil)
	got := out.String()
	for _, want := range []string{
		"migrated config /home/me/.observer/config.toml (config_version 5 → 7); backup at /home/me/.observer/config.toml.bak\n",
		"  • aggregate_share.enabled removed (anonymous monthly totals retired in v1.49.1)\n",
		"  • egress.aggregate-share removed from components.add (component retired in v1.49.1)\n",
		"  • config_version = 7\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "change(s)") {
		t.Errorf("the bare count is gone; each change is named:\n%s", got)
	}

	var report bytes.Buffer
	printMigrateReport(&report, "/home/me/.observer/config.toml", res, false)
	for _, line := range strings.Split(strings.TrimSpace(got), "\n")[1:] {
		if !strings.Contains(report.String(), line+"\n") {
			t.Errorf("config migrate does not print the start line %q:\n%s", line, report.String())
		}
	}
}

// TestReportAutoMigrate_QuietAndWarnings: a current file prints nothing; a
// failure and a skip are warnings that name the file.
func TestReportAutoMigrate_QuietAndWarnings(t *testing.T) {
	var out bytes.Buffer
	reportAutoMigrate(&out, "/c.toml", migrate.Result{}, nil)
	if out.Len() != 0 {
		t.Errorf("a current file must print nothing, got %q", out.String())
	}
	reportAutoMigrate(&out, "/c.toml", migrate.Result{}, errors.New("boom"))
	reportAutoMigrate(&out, "/c.toml", migrate.Result{Skipped: true, SkipReason: "unsafe value at x"}, nil)
	for _, want := range []string{
		"WARN config auto-migrate failed for /c.toml: boom (continuing)\n",
		"WARN config auto-migrate skipped /c.toml: unsafe value at x\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %q", want, out.String())
		}
	}
}
