package main

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/integration"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// guardHelpSettings are the help flag's own settings the help pins try:
// -h and --help are one flag, the last setting wins, and pflag reads a
// boolean's value with strconv.ParseBool.
var guardHelpSettings = [][]string{
	{"-h", "--help=false"},
	{"--help", "-h=false"},
	{"-h", "--help=0"},
	{"--help=false", "-h"},
	{"-h=false"},
	{"-h", "--help=f"},
	{"-h", "--help=F"},
	{"-h", "--help=FALSE"},
	{"-h", "--help=False"},
	{"-h=false", "--help=true"},
	{"-h=0", "--help=1"},
	{"--help=t"},
	{"-h=T"},
	{"--help=TRUE", "-h=False"},
	{"--help=false", "--help"},
	{"-h", "-h=false"},
	{"--help=yes"},
	{"-h="},
}

// registryLaunchVerbs are the per-tool launcher verbs of the integration
// registry and their aliases, the list the guard is given (internal/guard
// launchverbs.go).
func registryLaunchVerbs() []string {
	var verbs []string
	for _, tool := range integration.Tools() {
		if c, ok := integration.For(tool); ok && c.Handoff.Launch != nil && c.Handoff.Launch.Subcommand != "" {
			verbs = append(verbs, c.Handoff.Launch.Subcommand)
			verbs = append(verbs, c.Handoff.Launch.Aliases...)
		}
	}
	slices.Sort(verbs)
	return slices.Compact(verbs)
}

// registryLaunchVerbAliases maps each alias in registryLaunchVerbs to its
// verb, the map the guard gives the policy (internal/guard launchverbs.go,
// pinned to the registry there by TestLaunchVerbsForPolicyMatchRegistry).
func registryLaunchVerbAliases() map[string]string {
	aliases := map[string]string{}
	for _, tool := range integration.Tools() {
		if c, ok := integration.For(tool); ok && c.Handoff.Launch != nil && c.Handoff.Launch.Subcommand != "" {
			for _, a := range c.Handoff.Launch.Aliases {
				aliases[a] = c.Handoff.Launch.Subcommand
			}
		}
	}
	return aliases
}

// launcherFlagValue is a value the flag f accepts, and one that starts
// with a dash.
func launcherFlagValue(f *pflag.Flag) (val, dashed string) {
	switch f.Value.Type() {
	case "int", "int64", "uint", "uint64":
		return "1", "-1"
	case "duration":
		return "1m", "-1m"
	}
	return "v", "-x"
}

// TestLauncherVerbsGuardHelpMatchesSplit pins the guard's help reading of
// every per-tool launcher verb of the integration registry and each of its
// aliases (R-168; round 8, finding G) to what the CLI does with the line: main's sandboxed launch
// first (`--observer-sandbox <profile>`, read before cobra when the verb
// is the first word; it builds a sandbox and runs the launcher in it, its
// help included), then the verb's own argv split (splitLauncherArgs: only
// the verb's own flags are read, a value flag takes the next argument, -h
// and --help are one flag with the last setting winning, and any other
// flag, a single-dash group included, is the tool's and takes no value).
// For every flag the verb declares, long and short; every value flag any
// launcher verb or other R-168 command declares (so a flag the guard reads
// as a value where the verb passes it to the tool fails here, and a value
// flag the verb adds without a guard entry fails as `--flag -h`); the help
// flag's settings; single-dash groups; and the sandbox flags, the guard
// stops the line exactly when the CLI launches. A line the CLI refuses (a
// value flag with nothing after it, a value its flag refuses, a sandbox
// flag with no profile) launches nothing and is not compared. Placement:
// one or two flags or words before the verb, the line resolved by the
// root's Find (main reads --observer-sandbox only after a verb that comes
// first).
func TestLauncherVerbsGuardHelpMatchesSplit(t *testing.T) {
	verbs := registryLaunchVerbs()
	if len(verbs) < 20 {
		t.Fatalf("only %d launcher verbs in the registry", len(verbs))
	}
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u", LaunchVerbs: verbs, LaunchVerbAliases: registryLaunchVerbAliases()})
	if err != nil {
		t.Fatal(err)
	}
	stopsLine := func(line []string) bool {
		v := e.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: "observer " + strings.Join(line, " "), Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
		return v.RuleID == "R-168" && v.Decision == policy.DecisionAsk
	}
	root := newRootCmd()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	// union is every value flag of the launcher verbs and the other R-168
	// commands, by its long spelling.
	var union []string
	addValues := func(fs *pflag.FlagSet) {
		fs.VisitAll(func(f *pflag.Flag) {
			if f.NoOptDefVal == "" && !slices.Contains(union, "--"+f.Name) {
				union = append(union, "--"+f.Name)
			}
		})
	}
	for _, p := range [][]string{{"launch"}, {"ide"}, {"benchmark", "run"}, {"cloud-session", "worker", "run"}, {"sandbox", "org-shell", "resume"}, {"security", "assess", "box"}, {"sandbox", "run"}} {
		if c, _, err := root.Find(p); err == nil && c.Name() == p[len(p)-1] {
			addValues(c.Flags())
		}
	}
	// isVerb resolves v the way the CLI does and reports whether it names
	// that command (its name or one of its aliases).
	isVerb := func(c *cobra.Command, v string) bool { return c.Name() == v || slices.Contains(c.Aliases, v) }
	for _, v := range verbs {
		c, _, err := root.Find([]string{v})
		if err != nil || !isVerb(c, v) {
			t.Fatalf("observer %s: not found in the root (%v)", v, err)
		}
		// Every other name of the command is a verb the guard asks about
		// (the registry's LaunchSpec.Aliases, round 8).
		for _, a := range c.Aliases {
			if !slices.Contains(verbs, a) {
				t.Errorf("observer %s is an alias of %s that the registry does not declare (LaunchSpec.Aliases), so the guard does not ask about it", a, c.Name())
			}
		}
		c.InitDefaultHelpFlag()
		addValues(c.Flags())
	}
	total, totalPlaced := 0, 0
	for _, v := range verbs {
		t.Run(v, func(t *testing.T) {
			verb, _, err := root.Find([]string{v})
			if err != nil || !isVerb(verb, v) {
				t.Fatalf("observer %s: not found in the root (%v)", v, err)
			}
			if !verb.DisableFlagParsing {
				t.Fatalf("observer %s reads its flags with cobra: give it an R-168 row with its flags instead", v)
			}
			// launches reports whether the CLI launches for `observer line`
			// (parsed false: it refuses the line or it is not this verb's).
			launches := func(line []string) (runs, parsed bool) {
				if handled, ok := launcherSandboxedLaunch(append([]string{"observer"}, line...)); handled {
					return ok, ok
				}
				c, rest, err := root.Find(line)
				if err != nil || c != verb {
					return false, false
				}
				if err := verb.Flags().Set("help", "false"); err != nil {
					t.Fatal(err)
				}
				_, err = splitLauncherArgs(verb, rest)
				switch {
				case errors.Is(err, errLauncherHelpShown):
					return false, true
				case err != nil:
					return false, false
				}
				return true, true
			}
			var shapes [][]string
			letters := []string{"h", "x", "y"}
			var own []string
			verb.Flags().VisitAll(func(f *pflag.Flag) {
				if f.Name == "help" {
					return
				}
				names := []string{"--" + f.Name}
				if f.Shorthand != "" {
					names = append(names, "-"+f.Shorthand)
					if f.NoOptDefVal != "" {
						letters = append(letters, f.Shorthand)
					}
				}
				own = append(own, names...)
				for _, name := range names {
					if f.NoOptDefVal != "" {
						shapes = append(shapes,
							[]string{name, "-h"}, []string{name, "--help"}, []string{name, "-h", name}, []string{name, "-h", "--help=false"},
							[]string{name, "--help", "x"}, []string{name, "x", "--help"}, []string{name + "=false", "-h"}, []string{"-h", name + "=0"},
							[]string{name + "=bad", "-h"})
						continue
					}
					val, dashed := launcherFlagValue(f)
					shapes = append(shapes,
						[]string{name, "-h"}, []string{name, "--help"}, []string{name, "-h=1"}, []string{name},
						[]string{name, val, "--help"}, []string{name, "-h", name, val}, []string{name, "--help", name, val},
						[]string{name, dashed, "--help"}, []string{name, dashed, "-h", "x"}, []string{name + "=" + val, "-h"},
						[]string{name, val, "-h", "--help=0"}, []string{name, "--help=false", "-h"},
						[]string{name, val, "-h", "x"}, []string{name, val, "x", "--help"},
						[]string{name + "=--help"}, []string{name + "=-h"}, []string{name + "=-h", "--help"}, []string{"-h", name + "=--help=false"},
						[]string{"x", name, "--help"}, []string{"--no-crossmount", name, "-h"}, []string{name, "--", "-h"})
				}
			})
			for _, u := range union {
				shapes = append(shapes, []string{u, "--help"}, []string{u, "-h", "x"}, []string{u, "x", "-h"}, []string{u + "=--help"}, []string{"x", u, "-h"})
			}
			for _, hs := range guardHelpSettings {
				shapes = append(shapes, hs, append(slices.Clone(hs), "x", "-c", "id"))
			}
			var groups []string
			var grow func(g string)
			grow = func(g string) {
				if g != "" {
					groups = append(groups, g)
				}
				if len(g) < 3 {
					for _, l := range letters {
						grow(g + l)
					}
				}
			}
			grow("")
			for _, g := range groups {
				for _, val := range []string{"", "=false", "=0", "=1"} {
					shapes = append(shapes, []string{"-" + g + val}, []string{"-h", "-" + g + val}, []string{"--help", "-" + g + val},
						[]string{"-" + g + val, "x"}, []string{"-" + g + val, "-h"})
				}
			}
			shapes = append(shapes,
				[]string{"--help"}, []string{"-h"}, []string{"x", "--help"}, []string{"--", "x", "-h"}, []string{"-h", "--", "x"}, []string{"--weird", "-h"},
				[]string{"--observer-sandbox", "bwrap", "--help"}, []string{"--observer-sandbox", "--help"}, []string{"--observer-sandbox=bwrap", "-h"},
				[]string{"--observer-sandbox=", "-h"}, []string{"--observer-sandbox-source", "live", "-h"}, []string{"--observer-sandbox-source", "-h"},
				[]string{"--observer-sandbox-remote", "r", "--help"}, []string{"--resume", "--observer-sandbox", "bwrap", "-h"},
				[]string{"--config", "--observer-sandbox", "bwrap", "-h"}, []string{"--", "--observer-sandbox", "bwrap", "-h"},
				[]string{"-h", "--observer-sandbox", "bwrap"}, []string{"--observer-sandbox", "bwrap", "--observer-sandbox-source", "live", "-h"},
				[]string{"--observer-sandbox", "-x", "-h"}, []string{"--observer-sandbox", "", "-h"})
			compared := 0
			for _, args := range shapes {
				line := append([]string{v}, args...)
				runs, parsed := launches(line)
				if !parsed {
					continue
				}
				compared++
				if got := stopsLine(line); got != runs {
					t.Errorf("observer %s: the CLI launches it %v, guard stops it %v", strings.Join(line, " "), runs, got)
				}
			}
			if compared < 4*len(own)+3*len(union)+len(guardHelpSettings)+len(groups) {
				t.Fatalf("%s: only %d of %d shapes parsed", v, compared, len(shapes))
			}
			// Placement: one or two flags before the verb.
			// The verb's own flags are not the root's: there they read as
			// --x does.
			tokens := []string{"--config", "--config=c", "--x", "-x", "--no-crossmount", "-h", "--help", "-hh=false", "v", "--observer-sandbox", "bwrap", "--"}
			placed := 0
			for _, tail := range [][]string{{"x"}, {"x", "-h"}, {"-h"}, {"--observer-sandbox", "b", "-h"}} {
				for _, a := range tokens {
					lines := [][]string{append([]string{a, v}, tail...)}
					for _, b := range tokens {
						lines = append(lines, append([]string{a, b, v}, tail...))
					}
					for _, line := range lines {
						runs, landed := launches(line)
						if !landed {
							continue
						}
						placed++
						if got := stopsLine(line); got != runs {
							t.Errorf("observer %s: the CLI launches %s %v, guard stops it %v", strings.Join(line, " "), v, runs, got)
						}
					}
				}
			}
			if placed < len(tokens) {
				t.Fatalf("%s: only %d placed lines reach the verb", v, placed)
			}
			total += compared
			totalPlaced += placed
		})
	}
	t.Logf("%d launcher verbs: %d lines compared, %d placed", len(verbs), total, totalPlaced)
}
