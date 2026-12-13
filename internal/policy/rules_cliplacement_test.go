package policy

import (
	"strings"
	"testing"
	"time"
)

// TestCLIGroupedShorthandAndPlacement (round 7 of lane SANDHOLD-P5-CLI)
// pins two ways an Observer CLI line could run a guarded command while the
// guard read it as something else, in both modes:
//
//   - finding E: pflag reads a single-dash group one letter at a time, so
//     `-hh=false` is -h then -h=false and `-yh=false` is -y then -h=false:
//     help off, and the command runs. A real help group (`-hh`, `-yh`) only
//     prints.
//   - finding F (open since OSH-141): cobra gives a flag it does not know at
//     a level the next word as its value, so in `observer --no-browser
//     --config sandbox open <cfg>` the root's --no-browser takes --config,
//     sandbox and open are the path, and open's own --config takes <cfg>.
//     The guard's word reading gave --config the word sandbox and found no
//     path.
//
// R-165 and R-167 rows deny in enforce (flag in observe); the key row
// (R-165) and R-168's run and shell ask in both modes.
func TestCLIGroupedShorthandAndPlacement(t *testing.T) {
	t.Parallel()
	const cfg = "/tmp/c.toml"
	cases := []cliCase{
		// Finding E: a group turns help off.
		{"open, -hh=false", `observer sandbox open --page sandboxes --no-browser -h -hh=false`, "R-165", DecisionDeny},
		{"open, -hh=0", `observer sandbox open --no-browser -h -hh=0`, "R-165", DecisionDeny},
		{"open, --help then -hhh=f", `observer sandbox open --no-browser --help -hhh=f`, "R-165", DecisionDeny},
		{"secrets rm, -yh=false", `observer sandbox secrets rm GH_TOKEN -h -yh=false`, "R-165", DecisionDeny},
		{"secrets set, -hh=false", `observer sandbox secrets set GH_TOKEN --host a.example.com -h -hh=false`, "R-165", DecisionDeny},
		{"profiles rm, -yh=false", `observer sandbox profiles rm p -h -yh=false`, "R-165", DecisionDeny},
		{"profiles create, -hh=false", `observer sandbox profiles create p -h -hh=false`, "R-165", DecisionDeny},
		{"connect, -hh=false", `observer sandbox connect https://n.example -h -hh=false`, "R-165", DecisionDeny},
		{"disconnect, -hh=false", `observer sandbox disconnect -h -hh=false`, "R-165", DecisionDeny},
		{"hosted adopt, -hh=false", `observer sandbox hosted adopt x -h -hh=false`, "R-165", DecisionDeny},
		{"token mint, -hh=false", `observer apps sandbox token mint app --yes -h -hh=false`, "R-165", DecisionDeny},
		{"use, -hh=false", `observer sandbox use sandhold --yes -h -hh=false`, "R-165", DecisionDeny},
		{"key, -hh=false", `observer sandbox key -h -hh=false`, "R-165", DecisionAsk},
		{"key, -hh=false and a name", `observer sandbox key -h -hh=false --name ci`, "R-165", DecisionAsk},
		{"key, --help then -hh=0", `observer sandbox key --help -hh=0`, "R-165", DecisionAsk},
		{"shell, -hh=false", `observer sandbox shell -h -hh=false`, "R-168", DecisionAsk},
		{"run, -hh=false", `observer sandbox run -h -hh=false sh -c id`, "R-168", DecisionAsk},
		// A real help group only prints.
		{"open, -hh", `observer sandbox open --no-browser -hh`, "", 0},
		{"open, -h -hh=false -h", `observer sandbox open -h -hh=false -h`, "", 0},
		{"secrets rm, -yh", `observer sandbox secrets rm GH_TOKEN -yh`, "", 0},
		{"secrets rm, -hy", `observer sandbox secrets rm GH_TOKEN -hy`, "", 0},
		{"profiles rm, -yhy", `observer sandbox profiles rm p -yhy`, "", 0},
		{"key, -hh", `observer sandbox key -hh`, "", 0},
		{"run, -hh", `observer sandbox run -hh sh -c id`, "", 0},
		{"shell, -hhh", `observer sandbox shell --keep -hhh`, "", 0},
		// A group with a letter the command does not declare is refused
		// by pflag; the guard does not read it as help.
		{"secrets rm, -xh", `observer sandbox secrets rm GH_TOKEN -xh`, "R-165", DecisionDeny},
		{"key, -nh", `observer sandbox key -nh`, "R-165", DecisionAsk},
		// Finding F: a flag before or between the path words.
		{"open, flags before the path", `observer --no-browser --config sandbox open ` + cfg + ` --page sandboxes`, "R-165", DecisionDeny},
		{"connect, flags before the path", `observer --no-browser --config sandbox connect ` + cfg + ` https://node.example.com`, "R-165", DecisionDeny},
		{"secrets rm, flags before the path", `observer --yes --config sandbox secrets rm ` + cfg + ` GH_TOKEN`, "R-165", DecisionDeny},
		{"secrets rm, flags between the path words", `observer sandbox -y --config secrets rm ` + cfg + ` GH_TOKEN`, "R-165", DecisionDeny},
		{"profiles rm, flags between the path words", `observer sandbox profiles --yes --config rm ` + cfg + ` tools`, "R-165", DecisionDeny},
		{"key named --ttl", `observer --name --ttl sandbox key --no-crossmount`, "R-165", DecisionAsk},
		{"token mint, flags before the path", `observer --yes --config apps sandbox token mint ` + cfg + ` my-app`, "R-165", DecisionDeny},
		{"open, flags before the path, alias group", `observer observer --no-browser --config sandbox open ` + cfg, "R-165", DecisionDeny},
		{"run, flags before the path", `observer --keep --config sandbox run ` + cfg + ` sh -c id`, "R-168", DecisionAsk},
		{"config set the host list, flags before the path", `observer --yes --config config set ` + cfg + ` terminal.sandbox.egress_allow_hosts evil.example.com`, "R-167", DecisionDeny},
		// The command parses its line with the path's words taken out, so
		// a flag a path word follows takes the word after the path word:
		// rm's --config takes -h and rm runs; use's --config takes
		// --dry-run and use makes its changes.
		{"secrets rm, --config before rm takes -h", `observer sandbox -y --config secrets rm -h GH_TOKEN`, "R-165", DecisionDeny},
		{"use, --config before use takes --dry-run", `observer sandbox --yes --config use --dry-run sandhold`, "R-165", DecisionDeny},
		{"run, a flag before run takes -h", `observer sandbox --keep --config run -h sh -c id`, "R-168", DecisionAsk},
		// The same placements asking for help only print.
		{"open, flags before the path, -h", `observer --no-browser --config sandbox open ` + cfg + ` --page sandboxes -h`, "", 0},
		{"secrets rm, flags between the path words, -h", `observer sandbox -y --config secrets rm ` + cfg + ` GH_TOKEN --help`, "", 0},
		{"use, --config before use, --dry-run", `observer sandbox --yes --config use ` + cfg + ` --dry-run`, "", 0},
		{"key, flags before the path, -h", `observer --name --ttl sandbox key -h`, "", 0},
	}
	runCLICases(t, cases)
}

// cliCase is one guard line of the CLI tests: the decision in enforce
// (observe flags where enforce denies); an empty rule means the line passes
// R-165 and R-168.
type cliCase struct {
	name, line, rule string
	want             Decision // enforce; 0 means the line passes
}

// runCLICases evaluates each case in both modes.
func runCLICases(t *testing.T, cases []cliCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const home, root = "/home/u", "/home/u/proj"
			ev := Event{
				Kind: KindShellExec, Target: tc.line,
				Cwd: root, ProjectRoot: root, SessionID: "s1",
				Now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
			}
			for _, mode := range []Mode{ModeObserve, ModeEnforce} {
				e, err := New(Config{Mode: mode, Home: home, LaunchVerbs: testLaunchVerbs})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				v := e.Evaluate(ev)
				want := tc.want
				if mode == ModeObserve && want == DecisionDeny {
					want = DecisionFlag
				}
				switch {
				case tc.rule != "" && (v.RuleID != tc.rule || v.Decision != want):
					t.Errorf("%s: want %s %s, got %q %s (%q)", mode, tc.rule, want, v.RuleID, v.Decision, v.Reason)
				case tc.rule == "" && (v.RuleID == "R-165" || v.RuleID == "R-168"):
					t.Errorf("%s: want it to pass, got %s %s (%q)", mode, v.RuleID, v.Decision, v.Reason)
				}
			}
		})
	}
}

// TestCLIDeclaredFlagsAndPerLevelReach (round 8 of lane SANDHOLD-P5-CLI)
// pins, in both modes:
//
//   - finding G: every R-168 command reads help through its own flags, so a
//     help word as the value of one of them is the value and the command
//     runs (`launch --model --help --model sonnet codex` launches codex);
//     a launcher verb reads only its own flags, and every other flag is the
//     tool's (`claude --model --help` prints help); and a launcher line
//     main reads before cobra as a sandboxed launch is never help.
//   - finding H: cobra reads the line again at each level of the path with
//     that level's flags, so a flag the root does not know swallows a word
//     there and stands alone at the level that declares it (`--json confirm
//     terminals pend-1` runs terminals confirm; `--token-stdin keys aigateway
//     mint` mints).
//   - S1: past the cap of maxCobraReadings ways, each seam stops the line:
//     verbRowMatches, helpThrough (every way it has reads help) and
//     launchRowReached (no way it has meets the row's when); and so does a
//     line longer than the walk's work budget.
//   - S2: a group turning help off on launch and ide.
func TestCLIDeclaredFlagsAndPerLevelReach(t *testing.T) {
	t.Parallel()
	past := func(pair string, n int) string { return strings.Repeat(pair+" ", n) }
	runCLICases(t, []cliCase{
		// Finding G.
		{"launch, --model takes --help", `observer launch --model --help --model sonnet codex`, "R-168", DecisionAsk},
		{"launch, --branch takes --help", `observer launch --branch --help --branch b codex`, "R-168", DecisionAsk},
		{"launch, --wait takes -h", `observer launch --wait -h codex`, "R-168", DecisionAsk},
		{"ide, --proxy takes -h", `observer ide --proxy -h --proxy on code`, "R-168", DecisionAsk},
		{"org-shell resume, --tool takes --help", `observer sandbox org-shell resume --tool --help --tool codex run-1`, "R-168", DecisionAsk},
		{"assess box, --sandbox takes -h", `observer security assess box --sandbox -h --sandbox mybox`, "R-168", DecisionAsk},
		{"assess box, placement", `observer --json --project security assess box -h --project /home/u/p`, "R-168", DecisionAsk},
		{"benchmark run, --judge-model takes --help", `observer benchmark run --judge-model --help --judge-model m spec.toml --confirm-spend`, "R-168", DecisionAsk},
		{"benchmark run, --proxy takes -h", `observer benchmark run --proxy -h --proxy p spec.toml --confirm-spend`, "R-168", DecisionAsk},
		{"benchmark run, --root-dir takes --help", `observer benchmark run --root-dir --help --root-dir d spec.toml --confirm-spend`, "R-168", DecisionAsk},
		{"worker run, --env takes --help", `observer cloud-session worker run --env --help --env github-actions -- claude`, "R-168", DecisionAsk},
		{"worker run, --harness takes -h", `observer cloud-session worker run --harness -h --harness h -- claude`, "R-168", DecisionAsk},
		{"claude, --proxy takes --help", `observer claude --proxy --help`, "R-168", DecisionAsk},
		{"claude, --resume takes -h", `observer claude --resume -h`, "R-168", DecisionAsk},
		{"claude, a sandboxed launch", `observer claude --observer-sandbox bwrap --help`, "R-168", DecisionAsk},
		{"claude, a sandboxed launch after a value flag", `observer claude --resume --observer-sandbox bwrap -h`, "R-168", DecisionAsk},
		{"claude, a sandboxed launch with =", `observer claude --observer-sandbox=bwrap -h`, "R-168", DecisionAsk},
		// The same commands asking for help only print.
		{"launch, --model then -h", `observer launch --model sonnet -h codex`, "", 0},
		{"ide, -h", `observer ide --proxy on -h code`, "", 0},
		{"benchmark run, -h", `observer benchmark run --judge-model m spec.toml --confirm-spend -h`, "", 0},
		{"worker run, --help", `observer cloud-session worker run --env github-actions --help`, "", 0},
		{"claude, the tool's --model", `observer claude --model --help`, "", 0},
		{"claude, the tool's -m", `observer claude -m -h`, "", 0},
		{"claude, --observer-sandbox with no profile", `observer claude --observer-sandbox --help`, "", 0},
		{"claude, --observer-sandbox= with no profile", `observer claude --observer-sandbox= -h`, "", 0},
		{"claude, --observer-sandbox after --", `observer claude -h -- --observer-sandbox bwrap`, "", 0},
		{"claude, --observer-sandbox not after the verb", `observer --no-crossmount claude --observer-sandbox bwrap --help`, "", 0},
		// Finding H.
		{"terminals confirm, --json above", `observer --json confirm terminals pend-1`, "R-168", DecisionAsk},
		{"aigateway keys mint, --token-stdin above", `observer --token-stdin keys aigateway mint`, "R-165", DecisionDeny},
		{"aigateway setup, --token-stdin above", `observer --token-stdin setup aigateway`, "R-165", DecisionDeny},
		{"aigateway token set, --token-stdin above", `observer --token-stdin token aigateway set`, "R-165", DecisionDeny},
		{"aigateway token clear, --token-stdin above", `observer --token-stdin token aigateway clear`, "R-165", DecisionDeny},
		{"aigateway policy set, --token-stdin above", `observer --token-stdin policy aigateway set p.json`, "R-165", DecisionDeny},
		{"aigateway upstreams add, --token-stdin above", `observer --token-stdin upstreams aigateway add up-1`, "R-165", DecisionDeny},
		{"aigateway upstreams disable, --token-stdin above", `observer --token-stdin upstreams aigateway disable up-1`, "R-165", DecisionDeny},
		// S1: more than maxCobraReadings ways. The ways are at the group's
		// level, whose flags are not known here (a flag there is read both
		// ways); the root's are (cobraKnownLevels, D2-2), so the root reads
		// each line one way.
		{"verbRowMatches past the cap, help", `observer sandbox ` + past("--yes use", 70) + `-h`, "R-165", DecisionDeny},
		{"verbRowMatches past the cap, dry run", `observer sandbox ` + past("--yes use", 70) + `--dry-run`, "R-165", DecisionDeny},
		{"helpThrough past the cap", `observer sandbox ` + past("--no-browser connect", 70) + `-h`, "R-165", DecisionDeny},
		{"launchRowReached past the cap", `observer benchmark ` + past("--keep-workspaces run", 70) + `spec.toml`, "R-168", DecisionAsk},
		{"launch help past the cap", `observer benchmark ` + past("--keep-workspaces run", 70) + `spec.toml --confirm-spend -h`, "R-168", DecisionAsk},
		{"use help within the cap", `observer sandbox ` + past("--yes use", 30) + `-h`, "", 0},
		{"use dry run within the cap", `observer sandbox ` + past("--yes use", 30) + `--dry-run`, "", 0},
		{"connect help within the cap", `observer sandbox ` + past("--no-browser connect", 30) + `-h`, "", 0},
		{"connect help within the cap, root flags", `observer ` + past("--no-browser sandbox", 30) + `connect -h`, "", 0},
		{"launch within the cap", `observer benchmark ` + past("--keep-workspaces run", 30) + `spec.toml`, "", 0},
		// One way, but more arguments than the walk's work budget
		// (maxCobraReachWork) reads.
		{"helpThrough past the work budget", `observer ` + past("--no-browser", maxCobraReachWork+10) + `sandbox connect -h`, "R-165", DecisionDeny},
		// S2.
		{"launch, -hh=false", `observer launch -h -hh=false codex`, "R-168", DecisionAsk},
		{"ide, -hh=false", `observer ide -h -hh=false code`, "R-168", DecisionAsk},
		{"launch, -hh", `observer launch -hh codex`, "", 0},
	})
}

// TestNarrowedRowsReadDeclaredFlags pins round 9 (findings I and J, S3 and
// S5): an R-165 row narrowed by a flag reads it through the command's own
// declared flags (cliReadsMatch), so a narrowing flag another flag takes as
// its value is that value, a boolean set false is not set, and a line past
// the reach's work budget reads deny-biased. cmd/observer
// TestGuardNarrowedRowsMatchCobra pins the same rows against the CLI.
func TestNarrowedRowsReadDeclaredFlags(t *testing.T) {
	t.Parallel()
	past := func(pair string, n int) string { return strings.Repeat(pair+" ", n) }
	runCLICases(t, []cliCase{
		// Finding I: guard enable writes observe mode unless --enforce is set.
		{"guard enable --enforce=false", `observer guard enable --enforce=false`, "R-165", DecisionDeny},
		{"guard enable --enforce=0", `observer guard enable --enforce=0`, "R-165", DecisionDeny},
		{"guard enable --enforce=f", `observer guard enable --enforce=f`, "R-165", DecisionDeny},
		{"guard enable, --config takes --enforce", `observer guard enable --config --enforce --config /home/u/.observer/config.toml`, "R-165", DecisionDeny},
		{"guard enable, --config takes --enforce alone", `observer guard enable --config --enforce`, "R-165", DecisionDeny},
		{"guard enable, the last setting off", `observer guard enable --enforce --enforce=false`, "R-165", DecisionDeny},
		{"guard enable, a value pflag refuses", `observer guard enable --enforce=yes`, "R-165", DecisionDeny},
		{"guard enable --enforce", `observer guard enable --enforce`, "", 0},
		{"guard enable --enforce=true", `observer guard enable --enforce=true`, "", 0},
		{"guard enable --enforce=1", `observer guard enable --enforce=1`, "", 0},
		{"guard enable, the last setting on", `observer guard enable --enforce=false --enforce`, "", 0},
		{"guard enable --config c --enforce", `observer guard enable --config c --enforce`, "", 0},
		// Finding J: each narrowing flag consumed as another flag's value.
		{"iac install, --engine takes --plan", `observer security iac install --engine --plan --engine trivy --yes`, "R-165", DecisionDeny},
		{"iac install, --config takes --plan", `observer security iac install --config --plan --yes`, "R-165", DecisionDeny},
		{"iac install --plan=false", `observer security iac install --plan=false --yes`, "R-165", DecisionDeny},
		{"iac install --engine trivy --plan", `observer security iac install --engine trivy --plan`, "", 0},
		{"code install --plan=false", `observer security code install --plan=false --yes`, "R-165", DecisionDeny},
		{"code install --plan", `observer security code install --plan`, "", 0},
		{"recipe apply, --pack takes --dry-run", `observer guard recipe apply strict --pack --dry-run`, "R-165", DecisionDeny},
		{"recipe apply, --level takes --dry-run", `observer guard recipe apply --level --dry-run strict`, "R-165", DecisionDeny},
		{"recipe apply --dry-run", `observer guard recipe apply strict --pack p --dry-run`, "", 0},
		{"recipe remove, --project takes --dry-run", `observer guard recipe remove strict --project --dry-run`, "R-165", DecisionDeny},
		{"recipe remove --dry-run", `observer guard recipe remove strict --dry-run`, "", 0},
		{"deps disclosure --accept=false", `observer security deps disclosure --accept=false`, "", 0},
		{"deps disclosure --accept=true", `observer security deps disclosure --accept=true`, "R-165", DecisionDeny},
		{"security scan, --driver takes --reach", `observer security scan --driver --reach`, "", 0},
		{"security scan --driver x --reach r", `observer security scan --driver x --reach r`, "R-165", DecisionDeny},
		{"security scan, --project takes --allow-unisolated", `observer security scan --project --allow-unisolated`, "", 0},
		{"security scan --allow-unisolated=false", `observer security scan --allow-unisolated=false`, "", 0},
		{"security scan --allow-unisolated", `observer security scan --history --allow-unisolated`, "R-165", DecisionDeny},
		{"security scan, a subcommand's own flag", `observer security scan image alpine --dockerfile Dockerfile`, "", 0},
		{"security scan, --driver takes the subcommand word", `observer security scan --driver image alpine --reach r`, "R-165", DecisionDeny},
		{"sandbox use, --config takes --dry-run", `observer sandbox use --config --dry-run sandhold`, "R-165", DecisionDeny},
		{"components add, --config takes --yes", `observer components add terminals.sandbox.sandhold --config --yes`, "", 0},
		{"components add --yes=false", `observer components add terminals.sandbox.sandhold --yes=false`, "", 0},
		{"components add --json --yes", `observer components add --json --yes terminals.sandbox.sandhold`, "R-165", DecisionDeny},
		{"baseline, --config takes --approve", `observer security baseline --config --approve abc`, "", 0},
		{"baseline, --approve takes --json", `observer security baseline --approve --json`, "R-165", DecisionDeny},
		{"components remove security, --config takes --yes", `observer components remove security --config --yes`, "", 0},
		{"components remove security --yes=0", `observer components remove security --yes=0`, "", 0},
		{"components remove hooks, --config takes --yes", `observer components remove integration.hooks --config --yes`, "", 0},
		{"components remove hooks --yes", `observer components remove integration.hooks --yes`, "R-165", DecisionDeny},
		{"components select, --config takes --yes", `observer components select minimal --config --yes`, "", 0},
		{"components select, --config takes the base", `observer components select --config minimal --yes all`, "", 0},
		{"components select minimal --yes", `observer components select minimal --yes`, "R-165", DecisionDeny},
		{"components teardown, --config takes --dry-run", `observer components teardown --config --dry-run security`, "R-165", DecisionDeny},
		{"components teardown hooks, --config takes --dry-run", `observer components teardown --config --dry-run integration.hooks`, "R-165", DecisionDeny},
		{"components teardown --dry-run", `observer components teardown --dry-run security`, "", 0},
		{"update rollback, --config takes --yes", `observer update rollback --config --yes`, "", 0},
		{"update rollback --yes", `observer update rollback --yes`, "R-165", DecisionDeny},
		{"repair-anchors, --config takes --apply", `observer guard repair-anchors --config --apply`, "", 0},
		{"repair-anchors --radius 3 --apply", `observer guard repair-anchors --radius 3 --apply`, "R-165", DecisionDeny},
		{"dedup-events, --config takes --apply", `observer guard dedup-events --config --apply`, "", 0},
		{"dedup-events --keep-hashes --apply", `observer guard dedup-events --keep-hashes --apply`, "R-165", DecisionDeny},
		{"uninstall --dry-run=false", `observer uninstall --dry-run=false --all`, "R-165", DecisionDeny},
		{"uninstall --all --dry-run", `observer uninstall --all --dry-run`, "", 0},
		{"config set, --project takes the key", `observer config set --project guard.mode observe`, "", 0},
		{"config set --dry-run keeps the key", `observer config set --dry-run guard.mode observe`, "R-165", DecisionDeny},
		{"dast, --project takes the url", `observer security dast --project http://127.0.0.1:3000`, "", 0},
		{"dast --json url", `observer security dast --json http://127.0.0.1:3000`, "R-165", DecisionDeny},
		{"dast candidates --json", `observer security dast --json candidates`, "", 0},
		{"scan image driver trivy", `observer security scan image driver trivy`, "R-165", DecisionDeny},
		{"scan image driver", `observer security scan image driver`, "", 0},
		// S3: past the reach's work budget (maxCobraReachWork), a line reads
		// deny-biased, so running out of work never reads as complete.
		{"launch past the work budget", `observer ` + past("--no-crossmount", maxCobraReachWork+10) + `launch codex`, "R-168", DecisionAsk},
		{"terminals confirm past the work budget", `observer ` + past("--no-crossmount", maxCobraReachWork+10) + `terminals confirm pend-1`, "R-168", DecisionAsk},
		{"benchmark run past the work budget", `observer ` + past("--no-crossmount", maxCobraReachWork+10) + `benchmark run spec.toml --confirm-spend`, "R-168", DecisionAsk},
		{"guard enable --enforce past the work budget", `observer ` + past("--no-crossmount", maxCobraReachWork+10) + `guard enable --enforce`, "R-165", DecisionDeny},
	})
	// The OS release databases' accept names itself only when --os is set
	// as the command's parser reads it; both spellings are R-165's deny.
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	for line, os := range map[string]bool{
		`observer security scan db accept --os`:             true,
		`observer security scan db accept --os=1 --yes`:     true,
		`observer security scan db accept --os=false --yes`: false,
		`observer security scan db accept --os --os=0`:      false,
		`observer security scan db accept --yes`:            false,
	} {
		v := e.Evaluate(Event{Kind: KindShellExec, Target: line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
		if v.RuleID != "R-165" || v.Decision != DecisionDeny || strings.Contains(v.Reason, "OS release databases") != os {
			t.Errorf("%s: %s %s (%q), want R-165 deny naming the OS databases %v", line, v.RuleID, v.Decision, v.Reason, os)
		}
	}
	// S5: the box assessment's consent, read through box's flags. In
	// observe mode R-168's ask on the box comes first, so enforce is read.
	for line, consent := range map[string]bool{
		`observer security assess box --steps --config --consent`: true,
		`observer security assess box --consent`:                  true,
		`observer security assess box --sandbox --consent`:        false,
		`observer security assess box --consent=false`:            false,
		`observer security assess box --config --consent`:         false,
	} {
		v := e.Evaluate(Event{Kind: KindShellExec, Target: line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
		if got := v.RuleID == "R-165" && v.Decision == DecisionDeny; got != consent {
			t.Errorf("%s: %s %s (%q), want R-165's deny %v", line, v.RuleID, v.Decision, v.Reason, consent)
		}
	}
}

// TestEveryNarrowedRowDeclaresFlags: a CLI row narrowed by a when func reads
// it through the command's declared flags (round 9), so every such row
// declares them; verbRowMatches matches a row without them wherever cobra
// reaches it.
func TestEveryNarrowedRowDeclaresFlags(t *testing.T) {
	for _, table := range [][]selfApprovalVerb{selfApprovalVerbs, consentAskVerbs, credentialAskVerbs} {
		for _, v := range table {
			if v.when != nil && v.flags == nil {
				t.Errorf("observer %s: narrowed by when without declared flags", strings.Join(v.path, " "))
			}
			if len(v.subs) > 0 && v.when == nil {
				t.Errorf("observer %s: subs only narrow a when row", strings.Join(v.path, " "))
			}
		}
	}
}
