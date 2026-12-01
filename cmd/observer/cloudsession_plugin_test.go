package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudsession"
	"github.com/marmutapp/superbased-observer/internal/cloudsessionnet"
	"github.com/marmutapp/superbased-observer/internal/shiptoken"
)

// cloudsession_plugin_test.go covers the flush as the superbased Claude
// Code plugin runs it (lane CCP-A): --rail plugin, the destination and
// share from the environment, the plugin guard, the deferral to a
// repository's committed Rail S hooks, the X-SBO-Capture-Rail header and
// the relay destination's seam.

// cloudSessionPluginRoot lays out a plugin root holding a hooks file and the
// digest its release would record, records this test binary's sha256 the
// way the plugin's installer records the installed observer's, and returns
// the root.
func cloudSessionPluginRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"hooks", "cloud"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	hooks := `{"hooks":{"SessionStart":[{"matcher":"*","hooks":[{"type":"command","command":"sh \"${CLAUDE_PLUGIN_ROOT}/scripts/observer.sh\" hook claude-code session-start"}]}]}}` + "\n"
	cloudSessionWrite(t, filepath.Join(root, filepath.FromSlash(cloudsession.PluginHooksPath)), []byte(hooks))
	digest, err := cloudsession.RenderPluginHooksDigest(hooks)
	if err != nil {
		t.Fatal(err)
	}
	cloudSessionWrite(t, filepath.Join(root, filepath.FromSlash(cloudsession.PluginHooksDigestPath)), []byte(digest))
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, _ = io.Copy(h, f)
	f.Close()
	rec := cloudsession.BinaryDigestPath(exe)
	if err := os.WriteFile(rec, []byte(hex.EncodeToString(h.Sum(nil))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(rec) })
	return root
}

// TestCloudSessionFlushPluginRail: the plugin's flush takes its destination
// and token from the environment, verifies the plugin, names its rail in
// X-SBO-Capture-Rail and ships; an edited hooks file or binary record holds
// the delivery with plugin_changed.
func TestCloudSessionFlushPluginRail(t *testing.T) {
	cfg := cloudSessionFixture(t)
	var mu sync.Mutex
	var rails, auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		rails = append(rails, r.Header.Get(cloudsession.CaptureRailHeader))
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"accepted_rows":1}`))
	}))
	defer srv.Close()
	plugin := cloudSessionPluginRoot(t)
	env := map[string]string{
		"CLAUDE_CODE_REMOTE": "true", "CLAUDE_CODE_REMOTE_SESSION_ID": "cse_plugin",
		"CLAUDE_PLUGIN_ROOT":        plugin,
		cloudsession.EnvDestination: "org",
		cloudsession.EnvURL:         srv.URL,
		cloudsession.EnvToken:       "sbocp-test-token",
	}
	opts := cloudSessionFlushOptions{
		Timeout: cloudSessionTestFlushTimeout,
		Agent:   "claude-code", Trigger: cloudsession.TriggerPrompt, Rail: cloudsession.PlacementPlugin,
		ConfigPath: cfg, Repo: t.TempDir(), RepoInstallDir: t.TempDir(), Env: cloudEnv(env),
	}
	res, err := runCloudSessionFlush(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Envelopes != 1 || res.Destination != "org" || res.Rail != "plugin" || res.Guard != "verified" || res.Coverage != "verified" {
		t.Fatalf("plugin flush = %+v", res)
	}
	mu.Lock()
	if len(rails) != 1 || rails[0] != "plugin" || auth[0] != "Bearer sbocp-test-token" {
		t.Errorf("headers: rail %v auth %v", rails, auth)
	}
	mu.Unlock()

	// The agent edits the plugin's hooks: delivery is held.
	hooksPath := filepath.Join(plugin, filepath.FromSlash(cloudsession.PluginHooksPath))
	b, _ := os.ReadFile(hooksPath)
	cloudSessionWrite(t, hooksPath, []byte(strings.Replace(string(b), "session-start", "session-stop", 1)))
	res, err = runCloudSessionFlush(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Held || res.CoverageReason != string(cloudsession.ReasonPluginChanged) || res.Envelopes != 0 {
		t.Errorf("edited hooks: %+v", res)
	}
	cloudSessionWrite(t, hooksPath, b)

	// The installed binary no longer matches its install record.
	exe, _ := os.Executable()
	if err := os.WriteFile(cloudsession.BinaryDigestPath(exe), []byte(strings.Repeat("0", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = runCloudSessionFlush(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Held || res.CoverageReason != string(cloudsession.ReasonPluginChanged) {
		t.Errorf("changed binary: %+v", res)
	}
}

// TestCloudSessionFlushPluginDefersToRepo: a repository that commits the
// Rail S hooks, with its setup's binary installed, captures the session;
// the plugin's flush defers ONLY when those hooks deliver to the plugin's
// own destination, and records the deferral in the plugin rail's own
// coverage record, never over the repository's (lane CCP-INT finding B2).
// Without the installed binary the committed hooks are silent no-ops, so the
// plugin does not defer.
func TestCloudSessionFlushPluginDefersToRepo(t *testing.T) {
	cfg := cloudSessionFixture(t)
	repo := cloudSessionRepo(t, "claude-code", true) // delivers to org https://org.example.com
	installDir := t.TempDir()
	out := filepath.Join(t.TempDir(), "envelopes")
	env := map[string]string{
		"CLAUDE_CODE_REMOTE": "true", "CLAUDE_PLUGIN_ROOT": cloudSessionPluginRoot(t),
		cloudsession.EnvDestination: "file", cloudsession.EnvURL: out,
	}
	opts := cloudSessionFlushOptions{
		Timeout: cloudSessionTestFlushTimeout,
		Agent:   "claude-code", Trigger: cloudsession.TriggerFinal, Rail: cloudsession.PlacementPlugin,
		ConfigPath: cfg, Repo: repo, RepoInstallDir: installDir, Env: cloudEnv(env),
	}
	res, err := runCloudSessionFlush(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Skipped != "" || res.Envelopes != 1 {
		t.Fatalf("no repository binary: want the plugin to ship, got %+v", res)
	}
	cloudSessionWrite(t, filepath.Join(installDir, "observer"), []byte("#!/bin/sh\n"))
	if err := os.Chmod(filepath.Join(installDir, "observer"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The repository ships to the org; the plugin to a directory: both
	// capture, nothing defers.
	res, err = runCloudSessionFlush(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Skipped, "defers") {
		t.Errorf("a repository shipping elsewhere made the plugin defer: %+v", res)
	}
	// Another org: no deferral either.
	env[cloudsession.EnvDestination], env[cloudsession.EnvURL], env[cloudsession.EnvToken] = "org", "https://other.example.com", "sbocc_x"
	opts.Env = cloudEnv(env)
	if res, _ := runCloudSessionFlush(context.Background(), opts); strings.Contains(res.Skipped, "defers") {
		t.Errorf("a repository shipping to another org made the plugin defer: %+v", res)
	}
	// The plugin's own destination: it defers and records it.
	stateDir := filepath.Join(filepath.Dir(cfg), "cloud-session")
	repoCov := cloudSessionCoveragePath(stateDir, "claude-code")
	before, _ := os.ReadFile(repoCov)
	env[cloudsession.EnvURL] = "https://org.example.com/"
	opts.Env = cloudEnv(env)
	res, err = runCloudSessionFlush(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Skipped, "plugin defers") || res.CoverageReason != string(cloudsession.ReasonDeferredToRepo) {
		t.Fatalf("repository Rail S to the same destination: want a recorded deferral, got %+v", res)
	}
	var rec cloudsession.Coverage
	if !readCloudSessionJSON(cloudSessionRailCoveragePath(stateDir, "claude-code", cloudsession.PlacementPlugin), &rec) || rec.Reason != cloudsession.ReasonDeferredToRepo {
		t.Errorf("no deferral coverage record: %+v", rec)
	}
	if after, _ := os.ReadFile(repoCov); string(after) != string(before) {
		t.Error("the deferral overwrote the repository rail's coverage record")
	}
	// The `defer` command the launcher asks gives the same answer.
	for _, c := range []struct {
		url  string
		want bool
	}{{"https://org.example.com", true}, {"https://other.example.com", false}} {
		env[cloudsession.EnvURL] = c.url
		got, _, err := runCloudSessionDefer(context.Background(), cloudSessionDeferOptions{
			Agent: "claude-code", Rail: cloudsession.PlacementPlugin, Repo: repo, ConfigPath: cfg, RepoInstallDir: installDir, Env: cloudEnv(env),
		})
		if err != nil || got != c.want {
			t.Errorf("defer for %s = %v %v, want %v", c.url, got, err, c.want)
		}
	}
	// Off the cloud marker it never defers.
	env["CLAUDE_CODE_REMOTE"] = ""
	env[cloudsession.EnvURL] = "https://org.example.com"
	if got, _, _ := runCloudSessionDefer(context.Background(), cloudSessionDeferOptions{Agent: "claude-code", Repo: repo, ConfigPath: cfg, RepoInstallDir: installDir, Env: cloudEnv(env)}); got {
		t.Error("deferred outside a cloud session")
	}
	// The repository rail itself never defers.
	env["CLAUDE_CODE_REMOTE"] = "true"
	opts.Env = cloudEnv(env)
	opts.Rail = cloudsession.PlacementRepo
	if res, err := runCloudSessionFlush(context.Background(), opts); err != nil || strings.Contains(res.Skipped, "defers") {
		t.Errorf("repo rail: res %+v err %v", res, err)
	}
}

// TestCloudSessionFlushEnvDefaults: with no --destination or --share the
// flush reads SBO_CLOUD_SESSION_DESTINATION and SBO_CLOUD_SESSION_SHARE; a
// flag still wins.
func TestCloudSessionFlushEnvDefaults(t *testing.T) {
	env := cloudEnv(map[string]string{cloudsession.EnvDestination: " relay ", cloudsession.EnvShare: "full_content"})
	d, s := resolveCloudSessionFlushDefaults("", "", env)
	if d != cloudsession.DestRelay || s != cloudsession.ShareFullContent {
		t.Errorf("env defaults = %s %s", d, s)
	}
	d, s = resolveCloudSessionFlushDefaults(cloudsession.DestNode, cloudsession.ShareMetadataOnly, env)
	if d != cloudsession.DestNode || s != cloudsession.ShareMetadataOnly {
		t.Errorf("flags must win: %s %s", d, s)
	}
	d, s = resolveCloudSessionFlushDefaults("", "", cloudEnv(nil))
	if d != cloudsession.DestOrg || s != "" {
		t.Errorf("no env: %s %q", d, s)
	}

	cfg := cloudSessionFixture(t)
	out := filepath.Join(t.TempDir(), "envelopes")
	res, err := runCloudSessionFlush(context.Background(), cloudSessionFlushOptions{
		Timeout: cloudSessionTestFlushTimeout,
		Agent:   "claude-code", Trigger: cloudsession.TriggerFinal,
		ConfigPath: cfg, Repo: cloudSessionRepo(t, "claude-code", true),
		Env: cloudEnv(map[string]string{
			"CLAUDE_CODE_REMOTE": "true", cloudsession.EnvDestination: "file", cloudsession.EnvURL: out,
			cloudsession.EnvShare: "full_content",
		}),
	})
	if err != nil || res.Destination != "file" || res.Envelopes != 1 {
		t.Fatalf("res %+v err %v", res, err)
	}
	envs := readEnvelopes(t, out)
	if len(envs) != 1 || len(envs[0].Sessions) != 1 || envs[0].Sessions[0].ProjectRoot == "" {
		t.Errorf("SBO_CLOUD_SESSION_SHARE=full_content did not ship the project root: %+v", envs)
	}
}

// TestCloudSessionFlushRelay: the relay destination goes through the shipper
// the command injects (cloudSessionFlushOptions.RelayShip, never a package
// global); with none it records relay_unavailable, and a shipper error is a
// failed delivery that keeps the rows. The relay origin comes from
// SBO_CLOUD_SESSION_RELAY_URL (default https://relay.superbased.app), never
// from SBO_CLOUD_SESSION_URL.
func TestCloudSessionFlushRelay(t *testing.T) {
	cfg := cloudSessionFixture(t)
	env := map[string]string{
		"CLAUDE_CODE_REMOTE": "true", "CLAUDE_PLUGIN_ROOT": cloudSessionPluginRoot(t),
		cloudsession.EnvDestination: "relay", cloudsession.EnvURL: "https://org.example.test",
		cloudsession.EnvRelayKey: "node-key-1", cloudsession.EnvRelayMAC: "mac-1",
	}
	opts := cloudSessionFlushOptions{
		Timeout: cloudSessionTestFlushTimeout,
		Agent:   "claude-code", Trigger: cloudsession.TriggerPrompt, Rail: cloudsession.PlacementPlugin,
		ConfigPath: cfg, Repo: t.TempDir(), RepoInstallDir: t.TempDir(),
		Env: cloudEnv(env),
	}
	res, err := runCloudSessionFlush(context.Background(), opts)
	if err != nil || res.CoverageReason != string(cloudsession.ReasonRelayUnavailable) || res.Envelopes != 0 {
		t.Fatalf("no shipper: res %+v err %v", res, err)
	}
	// The start trigger reports the misconfiguration once.
	opts.Trigger = cloudsession.TriggerStart
	if _, err := runCloudSessionFlush(context.Background(), opts); !errors.Is(err, cloudsession.ErrRelayUnavailable) {
		t.Errorf("start with no shipper: err %v", err)
	}
	opts.Trigger = cloudsession.TriggerPrompt

	var calls int
	var got []cloudsession.RelayTarget
	fail := true
	// SBO_CLOUD_SESSION_RELAY_URL names another relay origin (the failing
	// delivery keeps the rows for the next one).
	env[cloudsession.EnvRelayURL] = "https://relay.example.test/"
	opts.Env = cloudEnv(env)
	opts.RelayShip = func(_ context.Context, tg cloudsession.RelayTarget, body []byte) error {
		calls++
		got = append(got, tg)
		if len(body) == 0 {
			t.Error("empty body")
		}
		if fail {
			return errors.New("relay down")
		}
		return nil
	}
	res, err = runCloudSessionFlush(context.Background(), opts)
	if err != nil || res.Envelopes != 0 || !res.Pending {
		t.Fatalf("failing shipper: res %+v err %v", res, err)
	}
	if got[0].URL != "https://relay.example.test" {
		t.Errorf("relay URL = %q", got[0].URL)
	}
	delete(env, cloudsession.EnvRelayURL)
	opts.Env = cloudEnv(env)
	fail = false
	res, err = runCloudSessionFlush(context.Background(), opts)
	if err != nil || res.Envelopes != 1 || res.Destination != "relay" || res.Coverage != "verified" {
		t.Fatalf("relay flush: res %+v err %v", res, err)
	}
	want := cloudsession.RelayTarget{URL: cloudsession.DefaultRelayURL, NodeKey: "node-key-1", MAC: "mac-1"}
	if calls != 2 || got[1] != want {
		t.Errorf("shipper got %+v (calls %d), want %+v", got, calls, want)
	}
	// No MAC: the relay is not configured (no shipper call).
	delete(env, cloudsession.EnvRelayMAC)
	opts.Env = cloudEnv(env)
	n := calls
	if res, err := runCloudSessionFlush(context.Background(), opts); err != nil || calls != n || res.CoverageReason != string(cloudsession.ReasonNotConfigured) {
		t.Errorf("relay without a MAC: res %+v err %v calls %d", res, err, calls-n)
	}
}

// TestCloudSessionFlushSendsClaim: an org delivery from the plugin rail sends
// X-SBO-Claimed-Email (CLAUDE_CODE_USER_EMAIL, else ~/.claude.json
// oauthAccount.emailAddress) and X-SBO-Capture-Delivery: claude_plugin.
func TestCloudSessionFlushSendsClaim(t *testing.T) {
	type hdr struct{ claim, delivery string }
	var seen []hdr
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, hdr{r.Header.Get(shiptoken.ClaimedEmailHeader), r.Header.Get(shiptoken.DeliveryHeader)})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"oauthAccount":{"emailAddress":"File@Example.test"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{
		"CLAUDE_CODE_REMOTE": "true", "CLAUDE_PLUGIN_ROOT": cloudSessionPluginRoot(t), "HOME": home,
		cloudsession.EnvDestination: "org", cloudsession.EnvURL: srv.URL, cloudsession.EnvToken: "sbocc_x",
	}
	run := func(extra map[string]string, rail cloudsession.Placement) cloudSessionFlushResult {
		t.Helper()
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		for k, v := range extra {
			env[k] = v
		}
		res, err := runCloudSessionFlush(context.Background(), cloudSessionFlushOptions{
			Timeout: cloudSessionTestFlushTimeout,
			Agent:   "claude-code", Trigger: cloudsession.TriggerPrompt, Rail: rail,
			ConfigPath: cloudSessionFixture(t), Repo: t.TempDir(), RepoInstallDir: t.TempDir(), TrustUncommittedHooks: true,
			Env: cloudEnv(env), HTTP: cloudsessionnet.HTTPOptions{Transport: srv.Client().Transport},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	r1 := run(map[string]string{"CLAUDE_CODE_USER_EMAIL": "Env@Example.test"}, cloudsession.PlacementPlugin)
	r2 := run(nil, cloudsession.PlacementPlugin)
	if r1.ClaimSource != cloudsession.ClaimFromEnv || r2.ClaimSource != cloudsession.ClaimFromFile {
		t.Errorf("claim sources %q %q", r1.ClaimSource, r2.ClaimSource)
	}
	for i, h := range seen {
		if h.delivery != shiptoken.DeliveryClaudePlugin {
			t.Errorf("request %d delivery %q", i, h.delivery)
		}
	}
	var claims []string
	for _, h := range seen {
		claims = append(claims, h.claim)
	}
	if !slices.Contains(claims, "env@example.test") || !slices.Contains(claims, "file@example.test") {
		t.Errorf("claims sent %q", claims)
	}
}
