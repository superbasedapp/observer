package main

import (
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// reachTails are the argument lines the every-level pass tries after a
// command's path, to find the lines the guard stops: an operand, the
// benchmark spend flag, a SandHold box word and a second operand.
var reachTails = [][]string{{"x"}, {"--confirm-spend", "x"}, {"x", "y"}, {}}

// permutations returns every order of words.
func permutations(words []string) [][]string {
	if len(words) <= 1 {
		return [][]string{slices.Clone(words)}
	}
	var out [][]string
	for i := range words {
		rest := append(slices.Clone(words[:i]), words[i+1:]...)
		for _, p := range permutations(rest) {
			out = append(out, append([]string{words[i]}, p...))
		}
	}
	return out
}

// insertAt returns words with w inserted before index i.
func insertAt(words []string, i int, w ...string) []string {
	out := slices.Clone(words[:i])
	out = append(out, w...)
	return append(out, words[i:]...)
}

// TestGuardReachMatchesCobraAtEveryLevel pins the guard's reach (round 8,
// finding H: cobra's Find reads the line again at each level of the path
// with that level's flags, so a flag unknown above but boolean below
// swallows a word above and stands alone below: `observer --json confirm
// terminals pend-1` runs terminals confirm). For every command the guard
// stops on its plain line (R-165, R-167 or R-168, enforce, a tail from
// reachTails; the launcher verbs read their own line and are pinned by
// TestLauncherVerbsGuardHelpMatchesSplit), every boolean flag known at any
// level of its path and one flag known at none are placed, one at a time
// and then in pairs, before any word of every order of the path's words.
// Where cobra's Find lands on the command and the command parses what Find
// leaves, the guard's decision on the line is the decision on the line
// cobra runs, `observer <path> <what Find leaves>`, or stricter (a line
// the guard cannot read one way only, deny-biased); it is never weaker.
func TestGuardReachMatchesCobraAtEveryLevel(t *testing.T) {
	verbs := registryLaunchVerbs()
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u", LaunchVerbs: verbs, LaunchVerbAliases: registryLaunchVerbAliases()})
	if err != nil {
		t.Fatal(err)
	}
	verdict := func(line []string) policy.Verdict {
		return e.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: "observer " + strings.Join(line, " "), Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
	}
	strictness := map[policy.Decision]int{policy.DecisionAllow: 0, policy.DecisionAsk: 1, policy.DecisionDeny: 2}
	guarded := func(v policy.Verdict) bool {
		return (v.RuleID == "R-165" || v.RuleID == "R-167" || v.RuleID == "R-168") && strictness[v.Decision] > 0
	}
	root := newRootCmd()
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	type target struct {
		cmd  *cobra.Command
		path []string
		tail []string
	}
	var targets []target
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		if c == root || !c.Runnable() || c.DisableFlagParsing {
			return
		}
		path := strings.Fields(strings.TrimPrefix(c.CommandPath(), root.Name()))
		for _, tail := range reachTails {
			if guarded(verdict(append(slices.Clone(path), tail...))) {
				targets = append(targets, target{cmd: c, path: path, tail: tail})
				return
			}
		}
	}
	walk(root)
	if len(targets) < 40 {
		t.Fatalf("only %d guarded commands found", len(targets))
	}
	var lines, exact, stricter, paths int
	for _, tg := range targets {
		cmdLine := strings.Join(tg.path, " ")
		// The booleans each level of the path knows (cobra's Find reads
		// level k with the flags of the command it has reached), and one
		// flag no level knows.
		bools := []string{"--zz"}
		c := root
		for k := 0; k <= len(tg.path); k++ {
			c.InheritedFlags().VisitAll(func(*pflag.Flag) {})
			c.Flags().VisitAll(func(f *pflag.Flag) {
				if f.NoOptDefVal != "" && f.Name != "help" && !slices.Contains(bools, "--"+f.Name) {
					bools = append(bools, "--"+f.Name)
				}
			})
			if k < len(tg.path) {
				next, _, err := c.Find([]string{tg.path[k]})
				if err != nil {
					t.Fatalf("%s: level %d: %v", cmdLine, k, err)
				}
				c = next
			}
		}
		tg.cmd.InitDefaultHelpFlag()
		// landed reports what Find leaves when it resolves line to the
		// command, false when it resolves elsewhere or the command refuses
		// what is left.
		landed := func(line []string) ([]string, bool) {
			found, rest, err := root.Find(line)
			if err != nil || found != tg.cmd {
				return nil, false
			}
			if err := found.Flags().Set("help", "false"); err != nil {
				t.Fatal(err)
			}
			if err := found.ParseFlags(rest); err != nil {
				return nil, false
			}
			return rest, true
		}
		check := func(line []string) {
			rest, ok := landed(line)
			if !ok {
				return
			}
			lines++
			got := verdict(line)
			want := verdict(append(slices.Clone(tg.path), rest...))
			switch {
			case got.RuleID == want.RuleID && got.Decision == want.Decision:
				exact++
			case strictness[got.Decision] > strictness[want.Decision]:
				stricter++
			default:
				t.Errorf("observer %s: cobra runs `observer %s %s` (%s %s), guard gives %s %s",
					strings.Join(line, " "), cmdLine, strings.Join(rest, " "), want.RuleID, want.Decision, got.RuleID, got.Decision)
			}
		}
		paths++
		for _, order := range permutations(tg.path) {
			for _, b := range bools {
				for i := 0; i <= len(order); i++ {
					check(append(insertAt(order, i, b), tg.tail...))
				}
			}
		}
		// Pairs, on the path's own order and its reverse.
		orders := [][]string{tg.path}
		if len(tg.path) > 1 {
			orders = append(orders, slices.Clone(tg.path))
			slices.Reverse(orders[1])
		}
		for _, order := range orders {
			for _, a := range bools {
				for _, b := range bools {
					for i := 0; i <= len(order); i++ {
						for j := i; j <= len(order); j++ {
							check(append(insertAt(insertAt(order, j, b), i, a), tg.tail...))
						}
					}
				}
			}
		}
	}
	t.Logf("%d guarded commands: %d lines reach them, %d with the plain line's decision, %d stricter", paths, lines, exact, stricter)
	if lines < 10*paths {
		t.Fatalf("only %d lines reach the %d commands", lines, paths)
	}
}
