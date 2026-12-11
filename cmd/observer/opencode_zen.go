package main

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/devcontainer"
	"github.com/marmutapp/superbased-observer/internal/sandboxkey"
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

// opencodeZenKeyFacts gathers what OpenCode reads for a Zen key, from the
// child environment env and the launch directory dir ("" is the current
// directory): OPENCODE_API_KEY; an "opencode" entry in auth.json in its data
// directory; provider.opencode.options.apiKey in the global config files,
// $OPENCODE_CONFIG, the project's files and a caller's
// OPENCODE_CONFIG_CONTENT.
func opencodeZenKeyFacts(env []string, dir string) zenpass.KeyFacts {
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
	cfgDir, _ := lookupEnvValue(env, "XDG_CONFIG_HOME")
	if cfgDir == "" && home != "" {
		cfgDir = filepath.Join(home, ".config")
	}
	if cfgDir != "" {
		for _, n := range []string{"config.json", "opencode.json", "opencode.jsonc"} {
			files = append(files, filepath.Join(cfgDir, "opencode", n))
		}
	}
	if p, ok := lookupEnvValue(env, "OPENCODE_CONFIG"); ok && p != "" {
		files = append(files, p)
	}
	if dir == "" {
		dir, _ = os.Getwd()
	}
	if dir != "" {
		for _, n := range []string{"opencode.json", "opencode.jsonc", filepath.Join(".opencode", "opencode.json"), filepath.Join(".opencode", "opencode.jsonc")} {
			files = append(files, filepath.Join(dir, n))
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
	env = parent
	if openaiBase != "" {
		b, err := json.Marshal(map[string]any{"provider": map[string]any{
			"openai": map[string]any{"options": map[string]any{"baseURL": openaiBase}},
		}})
		if err == nil {
			env, _, _ = applyBaseURLEnv(env, map[string]string{"OPENCODE_CONFIG_CONTENT": string(b)})
		}
	}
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
