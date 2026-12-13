package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// opencode_v2.go adapts the launch to OpenCode 2 (@opencode/cli, 2.4.3 read
// 2026-12-02). OpenCode 2 changed two things the launcher depends on:
//
//   - its interactive interface refuses --model ("Unrecognized flag: --model
//     in command opencode"); only `opencode run` takes -m/--model. The model a
//     launch picks goes in as the "model" key of OPENCODE_CONFIG_CONTENT,
//     which OpenCode 2 still merges over its config files (checked with
//     `opencode debug config`).
//   - by default it connects to a shared background service, which was
//     started with some earlier environment, so this launch's proxy route
//     (OPENAI_BASE_URL, the Zen lane in OPENCODE_CONFIG_CONTENT) would not
//     apply. --standalone runs a private server as this launch's own child.
//     The root `opencode` command declares it in 2.4.3 and 2.5.1 (read from
//     the published @opencode/cli-linux-x64 binaries, 2026-12-11, fork review
//     NIT: its params spread the {standalone, server} pair, "Run with a
//     private server instead of the background service"); not run live.
//
// OpenCode 1 (opencode-ai, 1.19.6 and earlier) keeps its argv unchanged.
// The launcher asks the binary its version once per launch
// (opencodeVersionOf, at most opencodeVersionTimeout) and passes the major
// version to both the Zen key check and opencodeAdaptV2.

// opencodeSubcommands are OpenCode 2's verbs (`opencode --help`, 2.4.3): a
// launch that names one is not the interactive interface.
var opencodeSubcommands = map[string]bool{
	"upgrade": true, "update": true, "uninstall": true, "acp": true, "api": true, "debug": true,
	"auth": true, "mcp": true, "plugin": true, "models": true, "stats": true, "mini": true,
	"run": true, "session": true, "service": true, "reload": true, "machine": true, "pair": true, "serve": true,
}

// opencodeVersionRe finds the version in `opencode --version` ("opencode
// v2.4.3" from OpenCode 2, "1.19.6" from OpenCode 1).
var opencodeVersionRe = regexp.MustCompile(`(\d+)\.\d+\.\d+`)

// opencodeMajor is the major version in a --version answer (0 when none).
func opencodeMajor(version string) int {
	m := opencodeVersionRe.FindStringSubmatch(version)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// opencodeVersionTimeout bounds the one `opencode --version` a launch runs.
// A warm answer takes well under a second, but a first start of OpenCode 2
// on a slow disk can take several, and a probe that runs out reads as an
// unknown version (major 0): the key check then reads config as OpenCode 2
// does, the wider of the two, but the OpenCode 2 argv rules are not applied.
// So the bound stays generous (v1.49.2 round 2, review NIT); it only costs
// time when the binary hangs.
const opencodeVersionTimeout = 15 * time.Second

// opencodeVersionOf asks the binary its version (a seam for tests).
var opencodeVersionOf = func(bin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), opencodeVersionTimeout)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, "--version").Output() //nolint:gosec // the resolved tool binary
	return string(out)
}

// opencodeV2Args rewrites a launch's argv for OpenCode 2: it takes the
// model flag off the interactive interface (returned as model, for the
// config content) and adds --standalone unless the argv already picks a
// server. A `run` keeps its own -m/--model; other verbs are left alone.
func opencodeV2Args(args []string) (out []string, model string) {
	verb := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			if opencodeSubcommands[a] {
				verb = a
			}
			break
		}
	}
	if verb != "" && verb != "run" {
		return args, ""
	}
	server := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--standalone" || a == "--server" || strings.HasPrefix(a, "--server="):
			server = true
			out = append(out, a)
		case verb == "" && (a == "--model" || a == "-m") && i+1 < len(args):
			model = args[i+1]
			i++
		case verb == "" && strings.HasPrefix(a, "--model="):
			model = strings.TrimPrefix(a, "--model=")
		default:
			out = append(out, a)
		}
	}
	if !server {
		out = append([]string{"--standalone"}, out...)
	}
	return out, model
}

// opencodeWithModel puts model in the launcher's OPENCODE_CONFIG_CONTENT
// (adding the variable when the launch set none). A value the caller
// exported is never changed: ok is false and the model is not applied.
func opencodeWithModel(env []string, model string, launcherSet bool) (out []string, ok bool) {
	raw, has := lookupEnvValue(env, "OPENCODE_CONFIG_CONTENT")
	if has && !launcherSet {
		return env, false
	}
	doc := map[string]any{}
	if has && strings.TrimSpace(raw) != "" {
		if json.Unmarshal([]byte(raw), &doc) != nil {
			return env, false
		}
	}
	doc["model"] = model
	b, err := json.Marshal(doc)
	if err != nil {
		return env, false
	}
	out = make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, "OPENCODE_CONFIG_CONTENT=") {
			out = append(out, kv)
		}
	}
	return append(out, "OPENCODE_CONFIG_CONTENT="+string(b)), true
}

// opencodeAdaptV2 applies the OpenCode 2 rules to a launch's argv and env
// (a no-op for OpenCode 1 or an unknown version, major < 2). launcherSet says
// the launcher wrote OPENCODE_CONFIG_CONTENT itself (the Zen route).
func opencodeAdaptV2(major int, args, env []string, launcherSet bool, stderr io.Writer) ([]string, []string) {
	if major < 2 {
		return args, env
	}
	args, model := opencodeV2Args(args)
	if model != "" {
		var ok bool
		if env, ok = opencodeWithModel(env, model, launcherSet); !ok {
			fmt.Fprintf(stderr, "observer opencode: OpenCode 2 takes the model from its config, and OPENCODE_CONFIG_CONTENT is already set in your environment, so %s was not applied; add \"model\": %q to it\n", model, model)
		}
	}
	return args, env
}
