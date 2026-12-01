package cloudsession

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// plugin_test.go covers lane CCP-A's tables and renderers: the placement
// table, the destination table's plugin columns, the launcher (run with a
// real sh in both modes), the installer's pin check, the plugin guard, the
// deferral table, the new coverage reasons and the relay seam.

func TestPlacementTable(t *testing.T) {
	repo, err := PlacementFor("")
	if err != nil || repo.Placement != PlacementRepo || repo.Baseline != BaselineHead {
		t.Fatalf("default placement = %+v, %v", repo, err)
	}
	if dir, ok := repo.InstallDirFor(nil); !ok || dir != DefaultInstallDir {
		t.Errorf("repo install dir = %q %v", dir, ok)
	}
	plug, err := PlacementFor(PlacementPlugin)
	if err != nil || plug.Baseline != BaselinePluginManifest || !plug.RecordsBinaryDigest {
		t.Fatalf("plugin placement = %+v, %v", plug, err)
	}
	env := func(m map[string]string) LookupEnv {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	if _, ok := plug.InstallDirFor(env(nil)); ok {
		t.Error("plugin install dir resolved without CLAUDE_PLUGIN_DATA")
	}
	if dir, ok := plug.InstallDirFor(env(map[string]string{"CLAUDE_PLUGIN_DATA": "/data/p/"})); !ok || dir != "/data/p/bin" {
		t.Errorf("plugin install dir = %q %v", dir, ok)
	}
	if _, err := PlacementFor("laptop"); err == nil {
		t.Error("unknown rail accepted")
	}
}

func TestDestinationOfferedRows(t *testing.T) {
	cases := []struct {
		p    Placement
		kind DestinationKind
		want bool
	}{
		{PlacementRepo, DestOrg, true},
		{PlacementRepo, DestNode, true},
		{PlacementRepo, DestFile, false},
		{PlacementRepo, DestRelay, false},
		{PlacementPlugin, DestOrg, true},
		{PlacementPlugin, DestRelay, true},
		{PlacementPlugin, DestNode, false},
		{PlacementPlugin, DestFile, false},
		{"", DestOrg, true},
	}
	for _, c := range cases {
		if got := DestinationOffered(c.p, c.kind); got != c.want {
			t.Errorf("DestinationOffered(%q, %q) = %v", c.p, c.kind, got)
		}
	}
	// Every destination the plugin may use says what it needs to wake.
	for _, r := range destinations {
		if DestinationOffered(PlacementPlugin, r.kind) && len(r.pluginEnv) == 0 {
			t.Errorf("destination %s is offered to the plugin with no wake variables", r.kind)
		}
	}
}

func TestResolveRelayDestination(t *testing.T) {
	d, err := ResolveDestination(DestRelay, "https://relay.example.test/v1/")
	if err != nil {
		t.Fatal(err)
	}
	if d.Shipper != ShipRelay || d.NeedsToken || d.Endpoint != "https://relay.example.test/v1" || d.Host != "relay.example.test" {
		t.Errorf("relay destination = %+v", d)
	}
	if _, err := ResolveDestination(DestRelay, "http://relay.example.test"); err == nil {
		t.Error("plain http relay accepted")
	}
	if s, _ := ResolveShare(DestRelay, ""); s != ShareMetadataOnly {
		t.Errorf("relay default share = %s", s)
	}
}

func TestRelaySeam(t *testing.T) {
	d, _ := ResolveDestination(DestRelay, "https://relay.example.test")
	ok := RelayTarget{NodeKey: "k", MAC: "m"}
	if _, err := NewRelayDeliverer(d, ok, nil); !errors.Is(err, ErrRelayUnavailable) {
		t.Errorf("no shipper: %v", err)
	}
	var got []string
	ship := func(_ context.Context, tg RelayTarget, b []byte) error {
		got = append(got, tg.URL, tg.NodeKey, tg.MAC, string(b))
		return nil
	}
	for _, bad := range []RelayTarget{{MAC: "m"}, {NodeKey: "a b", MAC: "m"}, {NodeKey: "k"}, {NodeKey: "k", MAC: "m n"}} {
		if _, err := NewRelayDeliverer(d, bad, ship); err == nil {
			t.Errorf("target %+v accepted", bad)
		}
	}
	org, _ := ResolveDestination(DestOrg, "https://org.example.test")
	if _, err := NewRelayDeliverer(org, ok, ship); err == nil {
		t.Error("an org destination became a relay deliverer")
	}
	// The URL comes from the resolved destination, never from the target.
	dl, err := NewRelayDeliverer(d, RelayTarget{URL: "https://evil.example.test", NodeKey: " key1 ", MAC: " mac1 "}, ship)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dl.Deliver(context.Background(), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != "https://relay.example.test|key1|mac1|{}" {
		t.Errorf("shipper got %q", got)
	}
}

func TestPluginCoverageReasons(t *testing.T) {
	for _, c := range []struct {
		r     CoverageReason
		state CoverageState
	}{
		{ReasonPluginChanged, CoveragePartialHistory},
		{ReasonRelayUnavailable, CoverageNotEstablished},
	} {
		cov, err := NewCoverage(c.r, "relay.example.test", "", TriggerPrompt, time.Unix(1_800_000_000, 0))
		if err != nil || cov.State != c.state {
			t.Errorf("%s: %+v %v", c.r, cov, err)
		}
		if m := cov.Message(); m == "" || strings.Contains(m, "%") {
			t.Errorf("%s message %q", c.r, m)
		}
	}
}

func TestPluginLaunchCommandAndEntries(t *testing.T) {
	if got := PluginLaunchCommand(LaunchCloudOnly, []string{"hook", "claude-code", "stop"}); got != `sh "${CLAUDE_PLUGIN_ROOT}/scripts/observer.sh" --cloud-only hook claude-code stop` {
		t.Errorf("cloud-only = %s", got)
	}
	if got := PluginLaunchCommand(LaunchCloudGate, []string{"hook", "a b"}); got != `sh "${CLAUDE_PLUGIN_ROOT}/scripts/observer.sh" --cloud-gate hook 'a b'` {
		t.Errorf("cloud-gate = %s", got)
	}
	entries, err := PluginFlushEntries()
	if err != nil {
		t.Fatal(err)
	}
	a, _ := AgentByID("claude-code")
	var want []HookBinding
	for _, b := range a.Hooks {
		if b.Action == ActionFlush {
			want = append(want, b)
		}
	}
	if len(entries) != len(want) {
		t.Fatalf("%d flush entries, agent row has %d", len(entries), len(want))
	}
	for i, e := range entries {
		b := want[i]
		spec, _ := TriggerSpecFor(b.Trigger)
		if e.Event != b.Event || e.Matcher != b.Matcher || e.TimeoutSeconds != spec.HookTimeoutSeconds ||
			!strings.Contains(e.Command, "--cloud-only cloud-session flush --agent claude-code --trigger "+string(b.Trigger)+" --rail plugin") {
			t.Errorf("entry %d = %+v for %+v", i, e, b)
		}
		for _, flag := range []string{"--destination", "--url", "--share"} {
			if strings.Contains(e.Command, flag) {
				t.Errorf("plugin flush %q bakes %s (the environment names it)", e.Command, flag)
			}
		}
	}
}

func TestPluginHooksBlockIgnoresLayout(t *testing.T) {
	a := `{"hooks":{"Stop":[{"matcher":"*","hooks":[{"type":"command","command":"x"}]}],"SessionStart":[{"hooks":[{"type":"command","command":"y"}]}]}}`
	b := "{\n  \"hooks\": {\n    \"SessionStart\": [ { \"hooks\": [ { \"type\": \"command\", \"command\": \"y\" } ] } ],\n    \"Stop\": [ { \"matcher\": \"*\", \"hooks\": [ { \"type\": \"command\", \"command\": \"x\" } ] } ]\n  }\n}\n"
	ba, bb := PluginHooksBlock(a), PluginHooksBlock(b)
	if !ba.Present || ba.Entries != 2 {
		t.Fatalf("block = %+v", ba)
	}
	// The event order and whitespace are not part of the digest.
	if bb.Digest != ba.Digest {
		t.Errorf("a reformat changed the digest: %s vs %s", ba.Digest, bb.Digest)
	}
	if c := PluginHooksBlock(strings.Replace(a, `"command":"x"`, `"command":"x2"`, 1)); c.Digest == ba.Digest {
		t.Error("an edited command kept the digest")
	}
	if PluginHooksBlock(`not json`).Present {
		t.Error("unparseable hooks file has a block")
	}
	d, err := RenderPluginHooksDigest(a)
	if err != nil || ParsePluginHooksDigest(d) != ba.Digest {
		t.Errorf("digest %q %v", d, err)
	}
	if ParsePluginHooksDigest("sha256:zz") != "" {
		t.Error("malformed digest accepted")
	}
}

func TestCheckPluginRows(t *testing.T) {
	hooks := PluginHooksBlock(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"x"}]}]}}`)
	ok := PluginIntegrity{RootKnown: true, RecordedHooks: hooks.Digest, CurrentHooks: hooks, RecordedBinary: "AB12", CurrentBinary: "ab12"}
	cases := []struct {
		name string
		mod  func(*PluginIntegrity)
		want GuardVerdict
	}{
		{"verified", func(*PluginIntegrity) {}, GuardVerified},
		{"no plugin root", func(p *PluginIntegrity) { p.RootKnown = false }, GuardChanged},
		{"no recorded digest", func(p *PluginIntegrity) { p.RecordedHooks = "" }, GuardChanged},
		{"hooks file gone", func(p *PluginIntegrity) { p.CurrentHooks = HookBlock{} }, GuardChanged},
		{"hooks edited", func(p *PluginIntegrity) { p.CurrentHooks.Digest = "sha256:" + strings.Repeat("0", 64) }, GuardChanged},
		{"no binary record", func(p *PluginIntegrity) { p.RecordedBinary = "" }, GuardChanged},
		{"binary replaced", func(p *PluginIntegrity) { p.CurrentBinary = "ffff" }, GuardChanged},
	}
	for _, c := range cases {
		p := ok
		c.mod(&p)
		v, r := CheckPlugin(p)
		if v != c.want || (v == GuardChanged && r != ReasonPluginChanged) || (v == GuardVerified && r != "") {
			t.Errorf("%s: %s %s", c.name, v, r)
		}
	}
}

// TestDeferRows: the plugin defers only when the repository's committed
// Rail S block delivers to the plugin's OWN destination (finding B2), and
// each deferral names its coverage reason.
func TestDeferRows(t *testing.T) {
	org, _ := ResolveDestination(DestOrg, "https://org.example.test")
	other, _ := ResolveDestination(DestOrg, "https://other.example.test")
	node, _ := ResolveDestination(DestNode, "https://org.example.test")
	relay, _ := ResolveDestination(DestRelay, DefaultRelayURL)
	base := DeferralInput{Placement: PlacementPlugin, RepoBlockPresent: true, RepoBinaryInstalled: true, RepoDestinations: []Destination{org}, Destination: org}
	cases := []struct {
		name string
		mod  func(*DeferralInput)
		want bool
	}{
		{"same destination", func(*DeferralInput) {}, true},
		{"repo ships elsewhere", func(i *DeferralInput) { i.RepoDestinations = []Destination{other} }, false},
		{"same URL, other kind", func(i *DeferralInput) { i.RepoDestinations = []Destination{node} }, false},
		{"plugin ships to the relay", func(i *DeferralInput) { i.Destination = relay }, false},
		{"one of two matches", func(i *DeferralInput) { i.RepoDestinations = []Destination{other, org} }, true},
		{"no repo flush parsed", func(i *DeferralInput) { i.RepoDestinations = nil }, false},
		{"no binary", func(i *DeferralInput) { i.RepoBinaryInstalled = false }, false},
		{"no block", func(i *DeferralInput) { i.RepoBlockPresent = false }, false},
		{"repo rail", func(i *DeferralInput) { i.Placement = PlacementRepo }, false},
	}
	for _, c := range cases {
		in := base
		c.mod(&in)
		_, reason, got := Defer(in)
		if got != c.want || (got && reason != ReasonDeferredToRepo) {
			t.Errorf("%s: defer=%v reason=%q", c.name, got, reason)
		}
	}
}

func TestPluginPinRoundTrip(t *testing.T) {
	body, err := RenderPluginPin("v1.47.0", cloudSessionPinsForTest())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(body, PinFileHeader()) {
		t.Error("pin file lacks its header")
	}
	v, pins := ParsePluginPin(body)
	if v != "1.47.0" || len(pins["x64"]) != 128 || len(pins["arm64"]) != 128 {
		t.Errorf("parsed %q %v", v, pins)
	}
	v, pins = ParsePluginPin("VERSION=1.0.0\nNPM_SHA512_X64=$(rm -rf /)\nNPM_SHA512_ARM64=abc\n")
	if v != "1.0.0" || pins["x64"] != "" || pins["arm64"] != "" {
		t.Errorf("malformed pins parsed: %q %v", v, pins)
	}
	if _, err := RenderPluginPin("main", nil); err == nil {
		t.Error("non-release version accepted")
	}
}

func cloudSessionPinsForTest() []NpmPin {
	x := sha512.Sum512([]byte("x64"))
	a := sha512.Sum512([]byte("arm64"))
	return []NpmPin{
		{Arch: "x64", Integrity: "sha512-" + base64.StdEncoding.EncodeToString(x[:])},
		{Arch: "arm64", Integrity: "sha512-" + base64.StdEncoding.EncodeToString(a[:])},
	}
}

// --- the launcher, run with a real sh --------------------------------

// pluginFixture is a plugin root with the rendered launcher, installer and
// a pin file, a data directory, a fake `observer` on PATH (which only a broken launcher would run),
// and a fake `curl` that serves a local npm tarball for cloud mode.
type pluginFixture struct {
	root, data, bin, log, tgz string
	env                       []string
}

func requirePOSIXTools(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh")
	}
	for _, tool := range []string{"sh", "tar", "sha512sum", "sha256sum", "awk", "sed", "find", "grep", "uname", "mktemp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found", tool)
		}
	}
	switch runtime.GOARCH {
	case "amd64", "arm64":
	default:
		t.Skip("the installer pins x64 and arm64 only")
	}
}

func newPluginFixture(t *testing.T, version string, pinMatches bool) *pluginFixture {
	t.Helper()
	f := &pluginFixture{root: t.TempDir(), data: t.TempDir(), bin: t.TempDir()}
	f.log = filepath.Join(t.TempDir(), "calls")
	write := func(p, body string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	launcher, err := RenderPluginLauncher()
	if err != nil {
		t.Fatal(err)
	}
	setup, err := RenderPluginSetup(PluginSetupOptions{VendorKeys: []string{"PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw="}})
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(f.root, PluginLauncherPath), launcher, 0o644)
	write(filepath.Join(f.root, PluginSetupPath), setup, 0o644)

	// The npm platform package: package/bin/observer, a stand-in that
	// answers --version, answers `cloud-session defer` with "do not defer"
	// unless SBO_TEST_DEFER=1, and records every call with the launcher's
	// marker.
	fake := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'observer version " + version + "'; exit 0; fi\n" +
		"if [ \"$1 $2\" = 'cloud-session defer' ]; then echo \"defer-check $*\" >>\"$SBO_TEST_LOG\"; [ \"${SBO_TEST_DEFER:-}\" = 1 ]; exit $?; fi\n" +
		"m=plugin; [ \"$1\" = hook ] && m=; out=; for a in \"$@\"; do if [ \"$a\" = " + PluginLaunchFlag + " ]; then m=plugin; else out=\"$out $a\"; fi; done\n" +
		"echo \"cloud[$m]$out\" >>\"$SBO_TEST_LOG\"\n"
	tgz := cloudTarGz(t, "package/bin/observer", fake)
	f.tgz = filepath.Join(t.TempDir(), "pkg.tgz")
	write(f.tgz, string(tgz), 0o644)
	sum := sha512.Sum512(tgz)
	if !pinMatches {
		sum = sha512.Sum512([]byte("another tarball"))
	}
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	pin, err := RenderPluginPin(version, []NpmPin{{Arch: "x64", Integrity: integrity}, {Arch: "arm64", Integrity: integrity}})
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(f.root, PluginPinPath), pin, 0o644)

	// PATH: a fake local observer and a fake curl serving the tarball.
	write(filepath.Join(f.bin, "observer"), "#!/bin/sh\necho \"local $*\" >>\"$SBO_TEST_LOG\"\n", 0o755)
	write(filepath.Join(f.bin, "curl"), "#!/bin/sh\nout=; url=\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=$2; shift 2 ;; -*) shift ;; *) url=$1; shift ;; esac; done\necho \"fetch $url\" >>\"$SBO_TEST_LOG\"\ncp \"$SBO_TEST_TGZ\" \"$out\"\n", 0o755)
	f.env = []string{
		"PATH=" + f.bin + ":" + os.Getenv("PATH"),
		"HOME=" + t.TempDir(),
		"SBO_TEST_LOG=" + f.log,
		"SBO_TEST_TGZ=" + f.tgz,
		"CLAUDE_PLUGIN_ROOT=" + f.root,
		"CLAUDE_PLUGIN_DATA=" + f.data,
		"CLAUDE_PROJECT_DIR=" + t.TempDir(),
	}
	return f
}

func cloudTarGz(t *testing.T, name, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// run runs the launcher with extra env and args; it returns the exit code.
func (f *pluginFixture) run(t *testing.T, extra []string, args ...string) int {
	t.Helper()
	cmd := exec.Command("sh", append([]string{filepath.Join(f.root, PluginLauncherPath)}, args...)...)
	cmd.Env = append(append([]string{}, f.env...), extra...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		t.Fatalf("launcher: %v\n%s", err, out)
	}
	return 0
}

func (f *pluginFixture) calls(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(f.log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

var orgDestination = []string{"CLAUDE_CODE_REMOTE=true", EnvDestination + "=org", EnvURL + "=https://org.example.test", EnvToken + "=sbocc-x"}

var relayDestination = []string{"CLAUDE_CODE_REMOTE=true", EnvDestination + "=relay", EnvRelayKey + "=k", EnvRelayMAC + "=m"}

func TestPluginLauncherCloudSilentWithoutDestination(t *testing.T) {
	requirePOSIXTools(t)
	f := newPluginFixture(t, "1.47.0", true)
	for _, extra := range [][]string{
		{"CLAUDE_CODE_REMOTE=true"},
		{"CLAUDE_CODE_REMOTE=true", EnvDestination + "=org", EnvURL + "=https://org.example.test"},                 // no token
		{"CLAUDE_CODE_REMOTE=true", EnvDestination + "=org", EnvToken + "=x"},                                      // no URL
		{"CLAUDE_CODE_REMOTE=true", EnvDestination + "=relay", EnvRelayKey + "=k"},                                 // no MAC
		{"CLAUDE_CODE_REMOTE=true", EnvDestination + "=relay", EnvRelayMAC + "=m", EnvURL + "=https://r.test"},     // no node key
		{"CLAUDE_CODE_REMOTE=true", EnvDestination + "=node", EnvURL + "=https://n.example.test", EnvToken + "=x"}, // not offered to the plugin
		{"CLAUDE_CODE_REMOTE=true", EnvDestination + "=file", EnvURL + "=/tmp/x"},
	} {
		for _, args := range [][]string{{"--cloud-only", "hook", "claude-code", "session-start"}, {"--cloud-only", "cloud-session", "flush"}} {
			if code := f.run(t, extra, args...); code != 0 {
				t.Errorf("%v %v: exit %d", extra, args, code)
			}
		}
	}
	if c := f.calls(t); c != "" {
		t.Errorf("cloud mode without a destination ran or fetched: %q", c)
	}
	if entries, _ := os.ReadDir(f.data); len(entries) != 0 {
		t.Errorf("cloud mode without a destination wrote: %v", entries)
	}
}

func TestPluginLauncherCloudInstallsPinnedObserver(t *testing.T) {
	requirePOSIXTools(t)
	f := newPluginFixture(t, "1.47.0", true)
	for _, extra := range [][]string{orgDestination, relayDestination} {
		if code := f.run(t, extra, "--cloud-only", "cloud-session", "flush", "--trigger", "start"); code != 0 {
			t.Fatalf("exit %d; log:\n%s", code, f.calls(t))
		}
	}
	calls := f.calls(t)
	if strings.Count(calls, "fetch https://registry.npmjs.org/@superbased/observer-linux-") != 1 {
		t.Errorf("want exactly one fetch from the npm registry, got:\n%s", calls)
	}
	if strings.Count(calls, "cloud[plugin] cloud-session flush --trigger start") != 2 || strings.Contains(calls, "local ") {
		t.Errorf("the installed observer did not run with the launcher marker (or the PATH one did):\n%s", calls)
	}
	if strings.Contains(calls, "defer-check") {
		t.Errorf("a flush entry asked the launcher's deferral (the flush decides itself):\n%s", calls)
	}
	bin := filepath.Join(f.data, "bin", "observer")
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	rec, _ := os.ReadFile(BinaryDigestPath(bin))
	if strings.TrimSpace(string(rec)) != hex.EncodeToString(sum[:]) {
		t.Errorf("binary digest record %q", rec)
	}
	if v, _ := os.ReadFile(bin + versionSuffix); strings.TrimSpace(string(v)) != "1.47.0" {
		t.Errorf("version record %q", v)
	}
	if _, err := os.Stat(filepath.Join(f.data, "install.lock")); !os.IsNotExist(err) {
		t.Error("install lock left behind")
	}

	// A newer plugin version pins a newer release: it reinstalls.
	pin, _ := os.ReadFile(filepath.Join(f.root, PluginPinPath))
	if err := os.WriteFile(filepath.Join(f.root, PluginPinPath), bytes.Replace(pin, []byte("VERSION=1.47.0"), []byte("VERSION=1.48.0"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	f.run(t, orgDestination, "--cloud-only", "hook", "claude-code", "stop")
	if strings.Count(f.calls(t), "fetch ") != 2 {
		t.Errorf("a changed pin did not reinstall:\n%s", f.calls(t))
	}
}

func TestPluginLauncherCloudRefusesPinMismatch(t *testing.T) {
	requirePOSIXTools(t)
	f := newPluginFixture(t, "1.47.0", false)
	if code := f.run(t, orgDestination, "--cloud-only", "hook", "claude-code", "session-start"); code != 0 {
		t.Fatalf("a refused install must stay silent, exit %d", code)
	}
	if c := f.calls(t); strings.Contains(c, "cloud[") {
		t.Errorf("an unverified observer ran:\n%s", c)
	}
	if _, err := os.Stat(filepath.Join(f.data, "bin", "observer")); !os.IsNotExist(err) {
		t.Error("an unverified observer was installed")
	}
	log, _ := os.ReadFile(filepath.Join(f.data, "install.log"))
	if !strings.Contains(string(log), "sha512 mismatch") {
		t.Errorf("install.log does not say why:\n%s", log)
	}
}

// TestPluginLauncherCloudWithoutPins: a pin file with empty pins (or no
// version) is refused ONCE with a recorded coverage reason: no fetch, no
// install loop, and later hooks neither run the installer nor grow the log
// (finding B4c).
func TestPluginLauncherCloudWithoutPins(t *testing.T) {
	requirePOSIXTools(t)
	for _, body := range []string{"empty-pins", "no-version"} {
		t.Run(body, func(t *testing.T) {
			f := newPluginFixture(t, "1.47.0", true)
			pin, _ := RenderPluginPin("1.47.0", nil)
			if body == "no-version" {
				pin = strings.Replace(pin, "VERSION=1.47.0", "VERSION=", 1)
			}
			if err := os.WriteFile(filepath.Join(f.root, PluginPinPath), []byte(pin), 0o644); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				if code := f.run(t, orgDestination, "--cloud-only", "hook", "claude-code", "session-start"); code != 0 {
					t.Fatalf("exit %d", code)
				}
			}
			if c := f.calls(t); strings.Contains(c, "fetch") || strings.Contains(c, "cloud[") {
				t.Errorf("an unpinned plugin fetched or ran:\n%s", c)
			}
			rec, err := os.ReadFile(filepath.Join(f.data, PluginRefusedFile))
			if err != nil || !strings.Contains(string(rec), "reason="+string(ReasonPluginPinMissing)) {
				t.Fatalf("refusal record %q %v", rec, err)
			}
			log, _ := os.ReadFile(filepath.Join(f.data, "install.log"))
			if n := strings.Count(string(log), "REFUSED"); n > 1 {
				t.Errorf("the installer ran %d times on one pin file:\n%s", n, log)
			}
			// A new pin file is tried again.
			if err := os.WriteFile(filepath.Join(f.root, PluginPinPath), []byte(pin+"# changed\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			f.run(t, orgDestination, "--cloud-only", "hook", "claude-code", "session-start")
			if body == "empty-pins" {
				if log2, _ := os.ReadFile(filepath.Join(f.data, "install.log")); strings.Count(string(log2), "REFUSED") != 2 {
					t.Errorf("a changed pin file was not tried again:\n%s", log2)
				}
			}
		})
	}
}

// TestPluginCloudEntries: one --cloud-only entry per event Rail S captures,
// one --cloud-gate entry for PreToolUse (gated, not captured), each running
// the local entry's own arguments, each with a timeout (finding B4g); an
// event the plugin wires no local entry for gets none.
func TestPluginCloudEntries(t *testing.T) {
	local := map[string][]string{
		"SessionStart": {"hook", "claude-code", "session-start"}, "UserPromptSubmit": {"hook", "claude-code", "user-prompt-submit"},
		"PostToolUse": {"hook", "claude-code", "post-tool"}, "PostToolUseFailure": {"hook", "claude-code", "post-tool-failure"},
		"SubagentStop": {"hook", "claude-code", "subagent-stop"}, "Stop": {"hook", "claude-code", "stop"},
		"PreToolUse": {"hook", "claude-code", "pre-tool"}, "Notification": {"hook", "claude-code", "notification"},
	}
	entries, err := PluginCloudEntries(func(e string) ([]string, bool) { a, ok := local[e]; return a, ok })
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]PluginHookEntry{}
	for _, e := range entries {
		if _, dup := got[e.Event]; dup {
			t.Errorf("two cloud entries for %s", e.Event)
		}
		got[e.Event] = e
		if e.TimeoutSeconds <= 0 {
			t.Errorf("%s has no timeout", e.Event)
		}
	}
	for ev, want := range map[string]string{
		"SessionStart":       `--cloud-only hook claude-code session-start`,
		"UserPromptSubmit":   `--cloud-only hook claude-code user-prompt-submit`,
		"PostToolUse":        `--cloud-only hook claude-code post-tool`,
		"PostToolUseFailure": `--cloud-only hook claude-code post-tool-failure`,
		"SubagentStop":       `--cloud-only hook claude-code subagent-stop`,
		"Stop":               `--cloud-only hook claude-code stop`,
		"PreToolUse":         `--cloud-gate hook claude-code pre-tool`,
	} {
		if !strings.HasSuffix(got[ev].Command, want) {
			t.Errorf("%s = %q, want ...%s", ev, got[ev].Command, want)
		}
	}
	for _, ev := range []string{"SessionEnd", "Notification"} {
		if _, ok := got[ev]; ok {
			t.Errorf("%s got a cloud entry (no local entry / not captured)", ev)
		}
	}
	if got["SessionStart"].TimeoutSeconds != 60 || got["UserPromptSubmit"].TimeoutSeconds != 30 || got["SubagentStop"].TimeoutSeconds != CloudCaptureTimeoutSeconds {
		t.Errorf("timeouts: %+v", got)
	}
}

// TestRepoFlushDestinations: the deferral reads the destination out of the
// repository's own committed flush commands (a real parse of init's
// rendering, never a grep for the owner tag).
func TestRepoFlushDestinations(t *testing.T) {
	a, _ := AgentByID("claude-code")
	env := func(m map[string]string) LookupEnv {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	render := func(dest DestinationKind, url string) string {
		t.Helper()
		opts := PlanOptions{Destination: dest, DestinationURL: url, ObserverVersion: "v1.47.0", VendorKeys: []string{"PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw="}, NpmPins: cloudSessionPinsForTest()}
		after, _, _, err := insertClaudeSettings(a, opts, "", false)
		if err != nil {
			t.Fatal(err)
		}
		return after
	}
	baked := RepoFlushDestinations(a, render(DestOrg, "https://org.example.test"), nil)
	if len(baked) == 0 {
		t.Fatal("no destination parsed from a rendered block")
	}
	for _, d := range baked {
		if d.Kind != DestOrg || d.Endpoint != "https://org.example.test/ingest/cloud-session/v1/batch" {
			t.Errorf("baked destination %+v", d)
		}
	}
	// No --url in the block: the run-time environment names it, as for the
	// flush itself.
	fromEnv := RepoFlushDestinations(a, render(DestOrg, ""), env(map[string]string{EnvURL: "https://env.example.test"}))
	if len(fromEnv) == 0 || fromEnv[0].Endpoint != "https://env.example.test/ingest/cloud-session/v1/batch" {
		t.Errorf("env destination %+v", fromEnv)
	}
	// A team's own entry that merely carries the owner tag in a comment is
	// not a flush, and a file that does not parse holds none.
	fake := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo hi # sbo-cloud-session"}]}]}}`
	if got := RepoFlushDestinations(a, fake, nil); len(got) != 0 {
		t.Errorf("a non-flush owned entry parsed as %+v", got)
	}
	if got := RepoFlushDestinations(a, "{", nil); len(got) != 0 {
		t.Errorf("unparseable file gave %+v", got)
	}
	if w, ok := shellWords(`'cloud-session' 'a'\''b' plain; exit 0`); !ok || strings.Join(w, "|") != "cloud-session|a'b|plain" {
		t.Errorf("shellWords = %q %v", w, ok)
	}
}

// TestGuardPostureTable: unset and unknown values are capture (the default
// row); only guard runs gate events and guard decisions.
func TestGuardPostureTable(t *testing.T) {
	for raw, want := range map[string]GuardPosture{"": PostureCapture, "capture": PostureCapture, "nonsense": PostureCapture, "GUARD": PostureGuard, "guard": PostureGuard} {
		p := ResolveGuardPosture(raw)
		if p.Posture != want {
			t.Errorf("%q -> %s", raw, p.Posture)
		}
		if (p.Posture == PostureGuard) != (p.RunsGateEvents && p.GuardDecisions) {
			t.Errorf("%s row: %+v", p.Posture, p)
		}
	}
	n := 0
	for _, p := range postures {
		if p.Default {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d default postures", n)
	}
}

// TestDecideCloudHook: one case per row of the cloud hook table.
func TestDecideCloudHook(t *testing.T) {
	capture, guard := ResolveGuardPosture(""), ResolveGuardPosture("guard")
	cases := []struct {
		name string
		in   CloudHookInput
		want CloudHookAction
	}{
		{"local machine, plugin entry", CloudHookInput{PluginHook: true, Posture: capture}, CloudHookRun},
		{"local machine, launcher marker ignored", CloudHookInput{PluginHook: true, Launched: true, Posture: capture}, CloudHookRun},
		{"plugin local entry in the cloud", CloudHookInput{InCloud: true, PluginHook: true, Posture: guard}, CloudHookSkip},
		{"plugin cloud entry, guard", CloudHookInput{InCloud: true, PluginHook: true, Launched: true, Posture: guard}, CloudHookRun},
		{"plugin cloud entry, capture", CloudHookInput{InCloud: true, PluginHook: true, Launched: true, Posture: capture}, CloudHookCaptureOnly},
		{"Rail S repository hook", CloudHookInput{InCloud: true, Posture: capture}, CloudHookRun},
		{"local node posture present, plugin local entry", CloudHookInput{InCloud: true, PluginHook: true, LocalNode: true, Posture: guard}, CloudHookRun},
		{"local node posture present, plugin cloud entry, capture", CloudHookInput{InCloud: true, PluginHook: true, Launched: true, LocalNode: true, Posture: capture}, CloudHookRun},
	}
	for _, c := range cases {
		if got, why := DecideCloudHook(c.in); got != c.want || why == "" {
			t.Errorf("%s: %s (%q)", c.name, got, why)
		}
	}
	env := func(m map[string]string) LookupEnv {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	in := CloudHookInputFor("claude-code", true, env(map[string]string{"CLAUDE_CODE_REMOTE": "true", "CLAUDE_PLUGIN_ROOT": "/p", EnvGuard: "guard"}))
	if !in.InCloud || !in.PluginHook || !in.Launched || in.Posture.Posture != PostureGuard {
		t.Errorf("input %+v", in)
	}
	if in := CloudHookInputFor("claude-code", false, env(map[string]string{"CLAUDE_CODE_REMOTE": "true", "CLAUDE_PLUGIN_ROOT": "/p", "SBO_CLOUD_SESSION_LAUNCHER": "plugin"})); in.Launched {
		t.Error("an environment variable (which a repository's settings can set) marked the hook launched; only the argv flag may")
	}
	if in := CloudHookInputFor("cursor", false, env(map[string]string{"CLAUDE_CODE_REMOTE": "true"})); in.InCloud {
		t.Error("a tool with no agent row was judged in the cloud")
	}
}

// TestPluginLauncherNoOpLocally: the plugin's local entries no longer run
// the launcher at all (they are `observer hook ...`, byte for byte as before
// cloud mode); a cloud entry the launcher does run on a developer machine
// does nothing and touches nothing.
func TestPluginLauncherNoOpLocally(t *testing.T) {
	requirePOSIXTools(t)
	f := newPluginFixture(t, "1.47.0", true)
	for _, extra := range [][]string{nil, {"CLAUDE_CODE_REMOTE=false"}, {EnvDestination + "=org", EnvURL + "=https://org.example.test", EnvToken + "=x", EnvGuard + "=guard"}} {
		for _, args := range [][]string{{"--cloud-only", "hook", "claude-code", "session-start"}, {"--cloud-gate", "hook", "claude-code", "pre-tool"}, {"--cloud-only", "cloud-session", "flush"}} {
			if code := f.run(t, extra, args...); code != 0 {
				t.Errorf("%v %v: exit %d", extra, args, code)
			}
		}
	}
	if c := f.calls(t); c != "" {
		t.Errorf("the launcher ran something locally: %q", c)
	}
	if entries, _ := os.ReadDir(f.data); len(entries) != 0 {
		t.Errorf("local mode wrote to the plugin data dir: %v", entries)
	}
}

// TestPluginLauncherCloudGatePosture: a --cloud-gate entry (PreToolUse)
// runs only under SBO_CLOUD_SESSION_GUARD=guard; capture, unset or an
// unknown value never runs it (finding B3).
func TestPluginLauncherCloudGatePosture(t *testing.T) {
	requirePOSIXTools(t)
	f := newPluginFixture(t, "1.47.0", true)
	for _, v := range []string{"", "capture", "Guarded", "off"} {
		extra := append(append([]string{}, orgDestination...), EnvGuard+"="+v)
		if code := f.run(t, extra, "--cloud-gate", "hook", "claude-code", "pre-tool"); code != 0 {
			t.Fatalf("exit %d", code)
		}
	}
	if c := f.calls(t); c != "" {
		t.Errorf("a gate entry ran (or installed) outside the guard posture: %q", c)
	}
	extra := append(append([]string{}, orgDestination...), EnvGuard+"= GUARD ")
	if code := f.run(t, extra, "--cloud-gate", "hook", "claude-code", "pre-tool"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if c := f.calls(t); !strings.Contains(c, "cloud[plugin] hook claude-code pre-tool") {
		t.Errorf("the guard posture did not run the gate entry: %q", c)
	}
}

// TestPluginLauncherAsksTheDeferral: before a capture or gate entry the
// launcher asks the installed observer (`cloud-session defer`, the one owner
// of the decision, finding B2) and skips the entry when it says defer; it
// never greps the repository's hook file itself.
func TestPluginLauncherAsksTheDeferral(t *testing.T) {
	requirePOSIXTools(t)
	f := newPluginFixture(t, "1.47.0", true)
	if code := f.run(t, orgDestination, "--cloud-only", "hook", "claude-code", "session-start"); code != 0 {
		t.Fatal(code)
	}
	if c := f.calls(t); !strings.Contains(c, "defer-check cloud-session defer --agent claude-code --rail plugin") || !strings.Contains(c, "cloud[plugin] hook claude-code session-start") {
		t.Errorf("no deferral asked, or the capture did not run:\n%s", c)
	}
	n := strings.Count(f.calls(t), "cloud[plugin]")
	if code := f.run(t, append(append([]string{}, orgDestination...), "SBO_TEST_DEFER=1"), "--cloud-only", "hook", "claude-code", "stop"); code != 0 {
		t.Fatal(code)
	}
	if strings.Count(f.calls(t), "cloud[plugin]") != n {
		t.Errorf("a deferred capture still ran:\n%s", f.calls(t))
	}
	launcher, _ := RenderPluginLauncher()
	if strings.Contains(launcher, "grep") || strings.Contains(launcher, OwnerTag) {
		t.Error("the launcher still reads the repository's hook file itself")
	}
}

// TestPluginLauncherRelayNeedsTheCapability: the relay destination installs
// nothing from a pin file whose release does not name the relay capability
// (a release without the injected shipper); the refusal is recorded once
// (finding B4d). The org destination is unaffected.
func TestPluginLauncherRelayNeedsTheCapability(t *testing.T) {
	requirePOSIXTools(t)
	f := newPluginFixture(t, "1.47.0", true)
	pin, _ := os.ReadFile(filepath.Join(f.root, PluginPinPath))
	noCaps := strings.Replace(string(pin), "CAPS="+PluginPinCaps+"\n", "", 1)
	if noCaps == string(pin) {
		t.Fatal("the rendered pin file carries no CAPS line")
	}
	if err := os.WriteFile(filepath.Join(f.root, PluginPinPath), []byte(noCaps), 0o644); err != nil {
		t.Fatal(err)
	}
	f.run(t, relayDestination, "--cloud-only", "cloud-session", "flush", "--trigger", "start")
	if c := f.calls(t); c != "" {
		t.Errorf("a release without the relay capability was fetched or run for the relay: %q", c)
	}
	rec, _ := os.ReadFile(filepath.Join(f.data, PluginRefusedFile))
	if !strings.Contains(string(rec), "reason="+string(ReasonRelayNotInPin)) || !strings.Contains(string(rec), "destination=relay") {
		t.Errorf("refusal record %q", rec)
	}
	f.run(t, orgDestination, "--cloud-only", "cloud-session", "flush", "--trigger", "start")
	if !strings.Contains(f.calls(t), "cloud[plugin] cloud-session flush") {
		t.Errorf("the org destination was refused too: %q", f.calls(t))
	}
}

// TestPluginLauncherBoundsTheInstallLog: past PluginInstallLogMax the log is
// moved aside before the next append, so a failing install cannot fill the
// data directory (finding B4c).
func TestPluginLauncherBoundsTheInstallLog(t *testing.T) {
	requirePOSIXTools(t)
	f := newPluginFixture(t, "1.47.0", false) // every install fails (mismatch)
	big := strings.Repeat("x", PluginInstallLogMax+10)
	if err := os.WriteFile(filepath.Join(f.data, "install.log"), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	f.run(t, orgDestination, "--cloud-only", "hook", "claude-code", "stop")
	st, err := os.Stat(filepath.Join(f.data, "install.log"))
	if err != nil || st.Size() > PluginInstallLogMax {
		t.Errorf("install.log not rotated: %v %v", st, err)
	}
	if old, _ := os.ReadFile(filepath.Join(f.data, "install.log.1")); string(old) != big {
		t.Error("the older generation was not kept")
	}
}

// TestPluginLauncherFirstRunIsQuiet: the first install, with no install.log
// yet, writes nothing to the hook's stderr (e2e v1.47.0 I-8: the log-size
// check's input redirection failed before its 2>/dev/null applied, so the
// shell printed "cannot open .../install.log: No such file").
func TestPluginLauncherFirstRunIsQuiet(t *testing.T) {
	requirePOSIXTools(t)
	f := newPluginFixture(t, "1.47.0", true)
	if _, err := os.Stat(filepath.Join(f.data, "install.log")); !os.IsNotExist(err) {
		t.Fatalf("fixture already has an install.log: %v", err)
	}
	cmd := exec.Command("sh", filepath.Join(f.root, PluginLauncherPath), "--cloud-only", "cloud-session", "flush", "--trigger", "start")
	cmd.Env = append(append([]string{}, f.env...), orgDestination...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("launcher: %v\nstderr: %s", err, stderr.String())
	}
	if strings.Contains(stderr.String(), "install.log") || strings.Contains(stderr.String(), "No such file") {
		t.Errorf("first run printed to stderr: %q", stderr.String())
	}
}

// TestPluginLauncherMCPLinkOwnership: the opted-in MCP link is made only
// where nothing is, recorded as the plugin's own; a link or file someone
// else put there is never replaced (finding B4e).
func TestPluginLauncherMCPLinkOwnership(t *testing.T) {
	requirePOSIXTools(t)
	launcher, err := RenderPluginLauncher()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(launcher, "ln -sf") || strings.Contains(launcher, "ln -fs") {
		t.Error("the launcher force-replaces a link")
	}
	repo, _ := PlacementFor(PlacementRepo)
	linkPath := repo.InstallDir + "/observer"
	f := newPluginFixture(t, "1.47.0", true)
	dir := t.TempDir()
	link := filepath.Join(dir, "observer")
	if err := os.WriteFile(filepath.Join(f.root, PluginLauncherPath), []byte(strings.ReplaceAll(launcher, shellQuote(linkPath), shellQuote(link))), 0o644); err != nil {
		t.Fatal(err)
	}
	mcp := append(append([]string{}, orgDestination...), EnvMCP+"=1")
	// Someone else's link: left alone.
	if err := os.Symlink("/somewhere/else", link); err != nil {
		t.Fatal(err)
	}
	f.run(t, mcp, "--cloud-only", "hook", "claude-code", "stop")
	if got, _ := os.Readlink(link); got != "/somewhere/else" {
		t.Errorf("a foreign link was replaced with %q", got)
	}
	if _, err := os.Stat(filepath.Join(f.data, PluginPathLinkFile)); !os.IsNotExist(err) {
		t.Error("ownership recorded for a link the plugin did not make")
	}
	// Nothing there: the plugin makes its own and records it.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	f.run(t, mcp, "--cloud-only", "hook", "claude-code", "stop")
	if got, _ := os.Readlink(link); got != filepath.Join(f.data, "bin", "observer") {
		t.Errorf("own link -> %q", got)
	}
	if rec, _ := os.ReadFile(filepath.Join(f.data, PluginPathLinkFile)); strings.TrimSpace(string(rec)) != link {
		t.Errorf("ownership record %q", rec)
	}
}

// TestPluginSetupHasNoDeadSignatureBranch: the plugin's installer trusts the
// release's pinned npm dist.integrity alone; the "vendor signature inside
// the package" branch, which no npm platform package can reach (none ships
// bin/observer.sig), is gone from it (finding B4a). The repository's Rail S
// installer is unchanged (its golden tests).
func TestPluginSetupHasNoDeadSignatureBranch(t *testing.T) {
	s, err := RenderPluginSetup(PluginSetupOptions{VendorKeys: []string{"PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw="}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "observer.sig") {
		t.Error("the plugin installer still carries the package-signature branch")
	}
	if !strings.Contains(s, `refuse_pin "no npm integrity pin for linux-$arch`) || strings.Contains(s, "re-run init") {
		t.Error("the plugin installer does not refuse a missing pin with its own status")
	}
}
