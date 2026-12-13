package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/devcontainer"
	"github.com/marmutapp/superbased-observer/internal/govern"
	"github.com/marmutapp/superbased-observer/internal/sandboxkey"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/zenpass"
)

// opencode_zen.go picks OpenCode Zen's route for one launch (owner decision
// 2026-12-02; internal/zenpass holds the rules). With a Zen key configured
// for the opencode provider in this launch, Zen keeps the proxy's
// opencode-zen lane (prepareOpencodeZenRoute): every request is read, the
// prompt checks run, and the cost counts as paid. Without one, Zen's free
// tier would refuse the relayed request, so OpenCode's HTTPS_PROXY points at
// the proxy's pass-through instead (prepareOpencodeZenPass): the request
// reaches opencode.ai unopened and is recorded as a free Zen call. The choice
// is made from what OpenCode itself reads (zenpass.Keyed), never from a URL.

// zenPassThroughOn reports whether this node serves the keyless pass-through:
// the [proxy] zen_pass_through switch is on and the Zen agent lane is
// configured (fork review ZEN-3). The daemon and the launcher both read it, so
// a launch never points OpenCode at a tunnel the proxy refuses.
func zenPassThroughOn(cfg config.Config) bool {
	return cfg.Proxy.ZenPassThrough && effectiveAgentUpstreams(cfg)[config.OpenCodeZenLane] != ""
}

// zenPassOrgFacts is the organization half of zenpass.PassFacts for one
// resolved governance posture (operator ruling for v1.49.2, ZEN-3): a
// managed enrolment whose signed grant has enforce.egress or
// enforce.admission in force. govern's predicates are already managed-only,
// so an individual node's grant never sets either.
func zenPassOrgFacts(eff govern.Effective) zenpass.PassFacts {
	return zenpass.PassFacts{
		EgressEnforced:    eff.GrantsEgressEnforcement(),
		AdmissionEnforced: eff.GrantsAdmissionEnforcement(),
	}
}

// zenPassReadFacts reads the organization half from the node's stored grant
// the way the managed launch gates do (governanceIdentityLoader, then
// govern.Resolve). err is a store error: the node could not read its grant.
// An unenrolled node, or one with no grant yet, has nothing in force.
func zenPassReadFacts(ctx context.Context, st *store.Store, now time.Time) (zenpass.PassFacts, error) {
	loader := governanceIdentityLoader(st)
	if loader == nil {
		return zenpass.PassFacts{}, nil
	}
	grant, live, err := loader(ctx)
	if err != nil {
		return zenpass.PassFacts{}, err
	}
	if grant == nil {
		return zenpass.PassFacts{}, nil
	}
	return zenPassOrgFacts(govern.Resolve(govern.Delivered{}, grant, live, now)), nil
}

// zenPassStoreFacts is zenPassReadFacts for the launcher, which makes one
// reading and has no earlier one to fall back on: a grant it cannot read
// sets PolicyUnread, so a keyless launch fails closed.
func zenPassStoreFacts(ctx context.Context, st *store.Store, now time.Time) zenpass.PassFacts {
	f, err := zenPassReadFacts(ctx, st, now)
	if err != nil {
		return zenpass.PassFacts{PolicyUnread: true}
	}
	return f
}

// zenPassGovernedTTL is how long the daemon keeps one reading of the grant
// for the per-tunnel refusal: a grant that changes takes effect on a tunnel
// opened at most this long after.
const zenPassGovernedTTL = 5 * time.Second

// zenPassGovernedRefusal is the daemon's proxy.Options.ZenPassRefusal: the
// plain why when the organization rules the pass-through out, else "". It
// reads the daemon's own store at most once per zenPassGovernedTTL.
func zenPassGovernedRefusal(st *store.Store) func() string {
	return zenPassGovernedRefusalFrom(func(ctx context.Context, now time.Time) (zenpass.PassFacts, error) {
		return zenPassReadFacts(ctx, st, now)
	}, time.Now)
}

// zenPassGovernedRefusalFrom is zenPassGovernedRefusal over a read of the
// organization half and a clock. A read that fails with a store error goes
// on zenpass.AfterReadError (v1.49.2 FU-S2): only a node whose last good
// reading had enforce.egress or enforce.admission in force fails closed;
// every other node keeps its last good reading, or the default when it has
// none, so an open tunnel, which asks this on every tick, is left alone.
func zenPassGovernedRefusalFrom(read func(context.Context, time.Time) (zenpass.PassFacts, error), clock func() time.Time) func() string {
	var (
		mu     sync.Mutex
		readAt time.Time
		why    string
		last   zenpass.PassFacts
		good   bool
	)
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		now := clock()
		if !readAt.IsZero() && now.Sub(readAt) < zenPassGovernedTTL {
			return why
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		f, err := read(ctx, now.UTC())
		if err != nil {
			f, _ = zenpass.AfterReadError(last, good)
		} else {
			last, good = f, true
		}
		f.Switch, f.Lane = true, true
		why = ""
		if v := zenpass.Pass(f); v.Refused {
			why = v.Reason
		}
		readAt = now
		return why
	}
}

// opencodeZenLaunchFacts is the launcher's organization half: it opens the
// node database only when it exists (a node with none is not enrolled) and
// reads the grant from it. A database that exists but cannot be opened sets
// PolicyUnread. A test replaces it.
var opencodeZenLaunchFacts = func(ctx context.Context, cfg config.Config) zenpass.PassFacts {
	if cfg.Observer.DBPath == "" {
		return zenpass.PassFacts{}
	}
	if _, err := os.Stat(cfg.Observer.DBPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return zenpass.PassFacts{}
		}
		return zenpass.PassFacts{PolicyUnread: true}
	}
	database, cleanup, err := openDBForConfig(ctx, cfg)
	if err != nil {
		return zenpass.PassFacts{PolicyUnread: true}
	}
	defer cleanup()
	return zenPassStoreFacts(ctx, store.New(database), time.Now().UTC())
}

// opencodeZenPassVerdict decides the keyless route for one launch: the
// organization's rule, then this node's own switch and lane.
func opencodeZenPassVerdict(ctx context.Context, cfg config.Config) zenpass.PassVerdict {
	f := opencodeZenLaunchFacts(ctx, cfg)
	f.Switch = cfg.Proxy.ZenPassThrough
	f.Lane = effectiveAgentUpstreams(cfg)[config.OpenCodeZenLane] != ""
	return zenpass.Pass(f)
}

// opencodeZenRefusal is the launcher's error for a keyless launch the
// organization rules out (ZEN-3): nothing starts.
func opencodeZenRefusal(reason string) string {
	return "observer opencode: not started: this launch has no OpenCode Zen key, and " + reason +
		". Without a key, OpenCode's free Zen models would reach OpenCode through a tunnel Observer cannot read, or around the proxy." +
		" Add a Zen key for the opencode provider (Zen requests then go through the proxy), or ask your organization's admin."
}

// opencodeZenMaxFile caps one config or auth file read.
const opencodeZenMaxFile = 1 << 20

// opencodeReadSmall reads a file of at most opencodeZenMaxFile bytes.
func opencodeReadSmall(p string) ([]byte, bool) {
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > opencodeZenMaxFile {
		return nil, false
	}
	b, err := os.ReadFile(p) //nolint:gosec // OpenCode's own config and auth paths
	return b, err == nil
}

// opencodeConfigAPIKey is provider.opencode.options.apiKey of one JSONC
// document ("" when absent or not a string).
func opencodeConfigAPIKey(b []byte) string {
	var doc struct {
		Provider map[string]struct {
			Options map[string]any `json:"options"`
		} `json:"provider"`
	}
	if json.Unmarshal(devcontainer.StripJSONC(b), &doc) != nil {
		return ""
	}
	s, _ := doc.Provider[zenpass.Provider].Options["apiKey"].(string)
	return s
}

// opencodeMaxWalk caps how many directories the project walk visits. Each
// step goes to the parent and the walk ends at the root, so this only guards
// the loop: it is above any real path's depth (a 4096-byte path holds at
// most 2048 levels), so no ancestor's config is ever skipped (v1.49.2 round
// 2, review NIT: 64 could leave a deep launch directory's upper config, and
// a Zen key in it, unread).
const opencodeMaxWalk = 4096

// opencodeTruthy is OpenCode's own reading of a boolean environment flag
// ("true" or "1", any case; 1.19.6 and 2.x alike).
func opencodeTruthy(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "true" || v == "1"
}

// opencodeProjectConfigOff reports whether the launch turns OpenCode's
// project config off: OPENCODE_DISABLE_PROJECT_CONFIG for OpenCode 1, and for
// OpenCode 2 (or an unknown version) OPENCODE_CONFIG_PROJECT_DISABLE when set,
// else OPENCODE_DISABLE_PROJECT_CONFIG (2.4.3 and 2.5.1 read
// `CONFIG_PROJECT_DISABLE ?? DISABLE_PROJECT_CONFIG`).
func opencodeProjectConfigOff(env []string, major int) bool {
	if major != 1 {
		if v, ok := lookupEnvValue(env, "OPENCODE_CONFIG_PROJECT_DISABLE"); ok {
			return opencodeTruthy(v)
		}
	}
	v, _ := lookupEnvValue(env, "OPENCODE_DISABLE_PROJECT_CONFIG")
	return opencodeTruthy(v)
}

// opencodeProjectDirs are the directories OpenCode reads project config from,
// nearest first (fork review OC-1). OpenCode 1 (1.19.6) walks from the launch
// directory up to the project's worktree, the nearest directory holding
// .git, or to the file-system root when there is none. OpenCode 2 (2.4.3,
// 2.5.1) walks up with no stop, to the root; an unknown version walks as
// OpenCode 2 does, the wider of the two. At most opencodeMaxWalk directories.
func opencodeProjectDirs(dir string, major int) []string {
	dir = filepath.Clean(dir)
	var out []string
	for d := dir; len(out) < opencodeMaxWalk; {
		out = append(out, d)
		if major == 1 {
			if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
				break
			}
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return out
}

// opencodeSystemConfigDir is OpenCode 2's system-wide config directory
// (/etc/opencode, /Library/Application Support/opencode, or
// %ProgramData%\opencode); "" where it has none. A var for tests.
var opencodeSystemConfigDir = func(env []string) string {
	switch runtime.GOOS {
	case "linux":
		return "/etc/opencode"
	case "darwin":
		return "/Library/Application Support/opencode"
	case "windows":
		pd, _ := lookupEnvValue(env, "ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "opencode")
	}
	return ""
}

// opencodeZenKeyFacts gathers what OpenCode reads for a Zen key, from the
// child environment env, the launch directory dir ("" is the current
// directory) and OpenCode's major version (0 when unknown): OPENCODE_API_KEY;
// an "opencode" entry in auth.json in its data directory; and
// provider.opencode.options.apiKey in every config file OpenCode reads (the
// global directory, OPENCODE_CONFIG_DIR, ~/.opencode, OpenCode 2's system
// directory, $OPENCODE_CONFIG, each project directory's opencode.json[c] and
// .opencode/ up the walk, unless project config is off) and in a caller's
// OPENCODE_CONFIG_CONTENT. Reading a file OpenCode would not read only makes a
// launch keyed, which keeps the inspected lane.
func opencodeZenKeyFacts(env []string, dir string, major int) zenpass.KeyFacts {
	var f zenpass.KeyFacts
	f.Env, _ = lookupEnvValue(env, "OPENCODE_API_KEY")
	home, _ := lookupEnvValue(env, "HOME")
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	dataDir, _ := lookupEnvValue(env, "XDG_DATA_HOME")
	if dataDir == "" && home != "" {
		dataDir = filepath.Join(home, ".local", "share")
	}
	if dataDir != "" {
		if b, ok := opencodeReadSmall(filepath.Join(dataDir, "opencode", "auth.json")); ok {
			var auth map[string]json.RawMessage
			if json.Unmarshal(b, &auth) == nil {
				_, f.Connection = auth[zenpass.Provider]
			}
		}
	}
	var files []string
	configNames := func(d string, names ...string) {
		for _, n := range names {
			files = append(files, filepath.Join(d, n))
		}
	}
	cfgDir, _ := lookupEnvValue(env, "XDG_CONFIG_HOME")
	if cfgDir == "" && home != "" {
		cfgDir = filepath.Join(home, ".config")
	}
	if cfgDir != "" {
		configNames(filepath.Join(cfgDir, "opencode"), "config.json", "opencode.json", "opencode.jsonc")
	}
	if d, ok := lookupEnvValue(env, "OPENCODE_CONFIG_DIR"); ok && d != "" {
		configNames(d, "opencode.json", "opencode.jsonc")
	}
	if home != "" {
		configNames(filepath.Join(home, ".opencode"), "opencode.json", "opencode.jsonc")
	}
	if major != 1 {
		if d := opencodeSystemConfigDir(env); d != "" {
			configNames(d, "opencode.json", "opencode.jsonc")
		}
	}
	if p, ok := lookupEnvValue(env, "OPENCODE_CONFIG"); ok && p != "" {
		files = append(files, p)
	}
	if dir == "" {
		dir, _ = os.Getwd()
	}
	if dir != "" && !opencodeProjectConfigOff(env, major) {
		for _, d := range opencodeProjectDirs(dir, major) {
			configNames(d, "opencode.json", "opencode.jsonc", filepath.Join(".opencode", "opencode.json"), filepath.Join(".opencode", "opencode.jsonc"))
		}
	}
	for _, p := range files {
		if b, ok := opencodeReadSmall(p); ok {
			f.ConfigKeys = append(f.ConfigKeys, opencodeConfigAPIKey(b))
		}
	}
	if raw, ok := lookupEnvValue(env, "OPENCODE_CONFIG_CONTENT"); ok && raw != "" {
		f.ConfigKeys = append(f.ConfigKeys, opencodeConfigAPIKey([]byte(raw)))
	}
	return f
}

// opencodeLaunchModel is the model a launch's argv names (--model, -m), or
// "".
func opencodeLaunchModel(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "--model" || a == "-m") && i+1 < len(args):
			return args[i+1]
		case strings.HasPrefix(a, "--model="):
			return strings.TrimPrefix(a, "--model=")
		}
	}
	return ""
}

// opencodeCallerHTTPSProxy reports an HTTPS proxy the caller set: the
// launcher never replaces it.
func opencodeCallerHTTPSProxy(env []string) bool {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy"} {
		if v, ok := lookupEnvValue(env, k); ok && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// opencodePassProxyURL is the HTTPS_PROXY value for the pass-through: the
// proxy's scheme and host, with the launch's model label as the user name
// (zenpass.Label: what the proxy records; never a secret). ok is false when
// proxyURL does not parse.
func opencodePassProxyURL(proxyURL, model string) (string, bool) {
	u, err := url.Parse(strings.TrimRight(proxyURL, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	label := zenpass.UnknownModel
	if strings.HasPrefix(model, zenpass.Provider+"/") {
		label = zenpass.Label(model)
	}
	return (&url.URL{Scheme: u.Scheme, User: url.User(label), Host: u.Host}).String(), true
}

// opencodeProviderHosts are the provider API hosts a host launch keeps
// direct (the sandbox key table's hosts).
func opencodeProviderHosts() []string {
	var out []string
	for _, p := range sandboxkey.Providers() {
		out = append(out, p.Host)
	}
	return out
}

// prepareOpencodeZenPass is the keyless route: OPENCODE_CONFIG_CONTENT keeps
// only the openai provider's route (CLI-2, when openaiBase is set), and
// HTTPS_PROXY points at the proxy's pass-through with NO_PROXY keeping this
// machine and the other providers direct. A caller-set
// OPENCODE_CONFIG_CONTENT or HTTPS_PROXY is left alone (passed=false).
func prepareOpencodeZenPass(parent []string, proxyURL, openaiBase, model string) (env []string, passed bool) {
	env = opencodeOpenAIContent(parent, openaiBase)
	if opencodeCallerHTTPSProxy(env) {
		return env, false
	}
	pu, ok := opencodePassProxyURL(proxyURL, model)
	if !ok {
		return env, false
	}
	noProxy, _ := lookupEnvValue(env, "NO_PROXY")
	if lower, ok := lookupEnvValue(env, "no_proxy"); ok && noProxy == "" {
		noProxy = lower
	}
	out := make([]string, 0, len(env)+3)
	for _, kv := range env {
		if strings.HasPrefix(kv, "NO_PROXY=") || strings.HasPrefix(kv, "no_proxy=") {
			continue
		}
		out = append(out, kv)
	}
	np := zenpass.NoProxy(noProxy, opencodeProviderHosts())
	return append(out, "HTTPS_PROXY="+pu, "NO_PROXY="+np, "no_proxy="+np), true
}

// opencodeOpenAIContent sets OPENCODE_CONFIG_CONTENT to keep only the openai
// provider's route at openaiBase (CLI-2); "" or a caller-set value leaves env
// alone.
func opencodeOpenAIContent(env []string, openaiBase string) []string {
	if openaiBase == "" {
		return env
	}
	b, err := json.Marshal(map[string]any{"provider": map[string]any{
		"openai": map[string]any{"options": map[string]any{"baseURL": openaiBase}},
	}})
	if err == nil {
		env, _, _ = applyBaseURLEnv(env, map[string]string{"OPENCODE_CONFIG_CONTENT": string(b)})
	}
	return env
}

// opencodeZenPassOffNotice is the launcher's line for a keyless launch on a
// node whose own switch or lane turns the pass-through off (ZEN-3); reason is
// zenpass.Pass's.
func opencodeZenPassOffNotice(reason string) string {
	return "observer opencode: no OpenCode Zen key, and " + reason + ": free Zen models go straight to OpenCode and Observer does not see them."
}

// opencodeZenNotice is the launcher's one line about the Zen route it chose.
func opencodeZenNotice(keyed, routed bool, why string) string {
	switch {
	case keyed && routed:
		return "observer opencode: OpenCode Zen key found (" + why + "): Zen requests go through the proxy, which checks prompts and counts their cost as paid."
	case keyed:
		return "observer opencode: OPENCODE_CONFIG_CONTENT already set in env; OpenCode Zen models are not routed through the proxy."
	case routed:
		return "observer opencode: no OpenCode Zen key: free Zen models are passed through Observer unopened (HTTPS_PROXY) and recorded as free Zen calls at zero cost; Observer cannot check prompts on this route. HTTPS hosts other than OpenCode's and those in NO_PROXY are refused by the pass-through."
	}
	return "observer opencode: no OpenCode Zen key, and OPENCODE_CONFIG_CONTENT or HTTPS_PROXY is already set in env: free Zen models go their own way and Observer does not see them."
}
