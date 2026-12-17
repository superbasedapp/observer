package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/diag"
	"github.com/marmutapp/superbased-observer/internal/sdkcredsvc"
)

// withHeadlessDaemon stands in a running daemon without a dashboard (pid >
// 0) or none (pid 0) for the database the test's config names.
func withHeadlessDaemon(t *testing.T, pid int) {
	t.Helper()
	saved := headlessDaemonFor
	headlessDaemonFor = func(string) (int, bool) { return pid, pid > 0 }
	t.Cleanup(func() { headlessDaemonFor = saved })
}

// TestSDKDiscoveryWithoutADashboardSaysNoDashboard pins headless phase 0:
// with a running daemon that serves no dashboard, the discovery body
// `observer sdk status` prints names no admission address (it would be dead)
// and says "no dashboard"; with a dashboard (or none running yet) it names
// the dashboard's route as before.
func TestSDKDiscoveryWithoutADashboardSaysNoDashboard(t *testing.T) {
	if !dashboardInBuild {
		t.Skip("a build without ui.dashboard always says no dashboard (TestNoLocalDashboardReasonInABuildWithout)")
	}
	cfg := config.Default()
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "observer.db")
	cfg.Observability.Enabled = true

	withHeadlessDaemon(t, 0)
	if why := noLocalDashboardReason(cfg); why != "" {
		t.Fatalf("no daemon running: reason %q, want none (a dashboard would serve once it starts)", why)
	}
	d := sdkcredsvc.BuildDiscovery(cfg, sdkcredsvc.Status{}, sdkDiscoveryDashboardBase(cfg))
	if d.Local.AdmissionURL != "http://127.0.0.1:8081/api/obs/admission/check" || d.Local.AdmissionUnavailable != "" {
		t.Fatalf("with a dashboard: local = %+v", d.Local)
	}

	withHeadlessDaemon(t, 4242)
	why := noLocalDashboardReason(cfg)
	if !strings.Contains(why, "pid 4242") || !strings.Contains(why, "no dashboard") {
		t.Fatalf("headless daemon: reason %q", why)
	}
	d = sdkcredsvc.BuildDiscovery(cfg, sdkcredsvc.Status{}, sdkDiscoveryDashboardBase(cfg))
	if d.Local.AdmissionURL != "" || d.Local.AdmissionUnavailable != sdkcredsvc.NoDashboardAdmission {
		t.Fatalf("headless daemon: local = %+v, want no admission address and %q", d.Local, sdkcredsvc.NoDashboardAdmission)
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(string(raw), "/api/obs/admission/check") {
		t.Fatalf("the discovery body still names the dead admission address: %s", raw)
	}
	var out strings.Builder
	printSDKStatus(&out, d)
	if !strings.Contains(out.String(), "admission:   no dashboard") || !strings.Contains(out.String(), "no local dashboard serves this machine") {
		t.Fatalf("sdk status output:\n%s", out.String())
	}
}

// TestNoLocalDashboardReasonInABuildWithout: a build without ui.dashboard
// names the build, whatever runs.
func TestNoLocalDashboardReasonInABuildWithout(t *testing.T) {
	if dashboardInBuild {
		t.Skip("this build has ui.dashboard")
	}
	withHeadlessDaemon(t, 0)
	cfg := config.Default()
	cfg.Observer.DBPath = filepath.Join(t.TempDir(), "observer.db")
	if why := noLocalDashboardReason(cfg); !strings.Contains(why, "not in this build") {
		t.Fatalf("reason %q", why)
	}
	if base := sdkDiscoveryDashboardBase(cfg); base != "" {
		t.Fatalf("base %q, want none", base)
	}
}

// TestHeadlessDaemonForNeedsAnotherLiveDaemon: the real seam answers no
// headless daemon with no lock, or with only this process's own lock.
func TestHeadlessDaemonForNeedsAnotherLiveDaemon(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "observer.db")
	if _, ok := headlessDaemonFor(dbPath); ok {
		t.Fatal("no lock: reported a headless daemon")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := diag.WriteLock(dir, diag.LockInfo{PID: os.Getpid(), StartedAt: time.Now().UTC(), DBPath: dbPath}); err != nil {
		t.Fatal(err)
	}
	if _, ok := headlessDaemonFor(dbPath); ok {
		t.Fatal("this process's own lock counted as a headless daemon")
	}
}
