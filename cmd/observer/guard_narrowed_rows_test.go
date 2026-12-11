package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// narrowedRow is one R-165 row narrowed by its command's flags or operands
// (internal/policy selfApprovalVerbs, a row with a when func), for
// TestGuardNarrowedRowsMatchCobra.
type narrowedRow struct {
	path []string
	// desc is a phrase of the row's verdict detail, so a line another R-165
	// row denies is not read as this row's.
	desc string
	// narrow are the flags the row's condition reads.
	narrow []string
	// ops are operand lists: the first makes the row's word condition hold
	// (or carries the operands the command needs), the others do not.
	ops [][]string
	// acts reports whether the command, its line parsed (fs, args), does
	// what the row guards.
	acts func(fs *pflag.FlagSet, args []string) bool
	// omitTag names a build tag that leaves the command out of the root.
	omitTag string
	// inBuild, when set, reports whether a line of the row can act in this
	// build at all; false skips the row (a build that compiles no code
	// security component has no base that drops one).
	inBuild func() bool
}

// keepsBase reports whether selecting base keeps every code security
// component this build runs, by the binary's own list.
func keepsBase(base string) bool {
	return strings.EqualFold(base, "all") ||
		slices.ContainsFunc(thisBuildKeepingBases(), func(b string) bool { return strings.EqualFold(b, base) })
}

// boolSet reads a boolean flag the command has parsed.
func boolSet(fs *pflag.FlagSet, name string) bool {
	b, err := fs.GetBool(name)
	return err == nil && b
}

// given reports whether the command's parse set the flag at all.
func given(fs *pflag.FlagSet, name string) bool {
	f := fs.Lookup(name)
	return f != nil && f.Changed
}

// guardNarrowedRows are the narrowed R-165 rows, one per row of
// selfApprovalVerbs with a when func (the two components remove and the two
// teardown rows share one entry each, their operands naming each), with
// what the command does.
var guardNarrowedRows = []narrowedRow{
	{
		path: []string{"guard", "recipe", "apply"}, desc: "applies a guard recipe", narrow: []string{"--dry-run"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "dry-run") },
	},
	{
		path: []string{"guard", "recipe", "remove"}, desc: "removes a guard recipe", narrow: []string{"--dry-run"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "dry-run") },
	},
	{
		path: []string{"guard", "enable"}, desc: "sets the guard to observe mode", narrow: []string{"--enforce"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "enforce") },
	},
	{
		path: []string{"config", "set"}, desc: "changes a [guard]",
		ops:  [][]string{{"guard.mode", "observe"}, {"compression.enabled", "false"}},
		acts: func(_ *pflag.FlagSet, args []string) bool { return len(args) > 0 && args[0] == "guard.mode" },
	},
	{
		path: []string{"security", "code", "install"}, desc: "installs the Opengrep engine", narrow: []string{"--plan"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "plan") }, omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "iac", "install"}, desc: "installs an IaC engine", narrow: []string{"--plan"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "plan") }, omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "assess", "box"}, desc: "gives the person's consent", narrow: []string{"--consent"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "consent") }, omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "deps", "disclosure"}, desc: "accepts the online package checks", narrow: []string{"--accept"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "accept") }, omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "scan", "db", "accept"}, desc: "OS release databases", narrow: []string{"--os"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "os") }, omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "scan", "image", "driver"}, desc: "chooses the driver that scans container images",
		ops:  [][]string{{"trivy"}, {}},
		acts: func(_ *pflag.FlagSet, args []string) bool { return len(args) > 0 }, omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "scan"}, desc: "runs the Go source check", narrow: []string{"--reach", "--allow-unisolated"},
		ops: [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool {
			return given(fs, "reach") || boolSet(fs, "allow-unisolated")
		},
		omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "dast"}, desc: "runs the local DAST checker",
		ops:  [][]string{{"http://127.0.0.1:3000"}, {}},
		acts: func(_ *pflag.FlagSet, args []string) bool { return len(args) > 0 && args[0] != "candidates" }, omitTag: "sbo_omit_security",
	},
	{
		path: []string{"sandbox", "use"}, desc: "makes sandboxed terminals run on SandHold", narrow: []string{"--dry-run"},
		ops:  [][]string{{"sandhold"}, {}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "dry-run") }, omitTag: "sbo_omit_terminals_sandbox_sandhold",
	},
	{
		path: []string{"components", "add"}, desc: "turns on the SandHold component", narrow: []string{"--yes"},
		ops: [][]string{{"terminals.sandbox.sandhold"}, {"proxy"}},
		acts: func(fs *pflag.FlagSet, args []string) bool {
			return boolSet(fs, "yes") && slices.Contains(args, "terminals.sandbox.sandhold")
		},
	},
	{
		path: []string{"security", "baseline"}, desc: "approves a baseline commit", narrow: []string{"--approve"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return given(fs, "approve") }, omitTag: "sbo_omit_security",
	},
	{
		path: []string{"components", "remove"}, desc: "removes a code security component", narrow: []string{"--yes"},
		ops: [][]string{{"security"}, {"proxy"}},
		acts: func(fs *pflag.FlagSet, args []string) bool {
			return boolSet(fs, "yes") && slices.Contains(args, "security")
		},
	},
	{
		path: []string{"components", "remove"}, desc: "removes the hook registration", narrow: []string{"--yes"},
		ops: [][]string{{"integration.hooks"}, {"proxy"}},
		acts: func(fs *pflag.FlagSet, args []string) bool {
			return boolSet(fs, "yes") && slices.Contains(args, "integration.hooks")
		},
	},
	{
		path: []string{"components", "select"}, desc: "selects a base without a code security component", narrow: []string{"--yes"},
		ops: [][]string{{"minimal"}, {"all"}},
		// Whether a base drops a code security component is this build's
		// own list: a build that compiles none drops none.
		acts: func(fs *pflag.FlagSet, args []string) bool {
			return boolSet(fs, "yes") && len(args) > 0 && !keepsBase(args[0])
		},
		inBuild: func() bool { return !keepsBase("minimal") },
	},
	{
		path: []string{"components", "teardown"}, desc: "undoes what a code security component wrote", narrow: []string{"--dry-run"},
		ops: [][]string{{"security"}, {"proxy"}},
		acts: func(fs *pflag.FlagSet, args []string) bool {
			return !boolSet(fs, "dry-run") && slices.Contains(args, "security")
		},
	},
	{
		path: []string{"components", "teardown"}, desc: "undoes the gate hooks", narrow: []string{"--dry-run"},
		ops: [][]string{{"integration.hooks"}, {"proxy"}},
		acts: func(fs *pflag.FlagSet, args []string) bool {
			return !boolSet(fs, "dry-run") && slices.Contains(args, "integration.hooks")
		},
	},
	{
		path: []string{"update", "rollback"}, desc: "rolls the node back", narrow: []string{"--yes"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "yes") }, omitTag: "sbo_omit_org_update",
	},
	{
		path: []string{"guard", "repair-anchors"}, desc: "writes action ids", narrow: []string{"--apply"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "apply") },
	},
	{
		path: []string{"guard", "dedup-events"}, desc: "deletes guard audit rows", narrow: []string{"--apply"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "apply") },
	},
	{
		path: []string{"guard", "relink-gaps"}, desc: "rewrites the guard audit chain", narrow: []string{"--apply"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "apply") },
	},
	{
		path: []string{"uninstall"}, desc: "removes Observer's gate hooks", narrow: []string{"--dry-run"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "dry-run") },
	},
}

// TestGuardNarrowedRowsMatchCobra pins the R-165 rows narrowed by a flag or
// an operand (round 9, findings I and J and S5) to each command's real
// cobra parse, built inside Observer's root so it carries the flags it
// inherits. Each row's narrowing flag, and its operands, are given as
// another flag's value (`guard enable --config --enforce`, `iac install
// --engine --plan --engine trivy --yes`, `config set --project guard.mode
// observe`), after a flag's value, with a boolean setting (=true, =false,
// =0, =1, the last setting winning), after "--", with help, and with one
// flag placed before the path's words (the root's Find resolving the
// line). Where the line lands on the command and the command parses it,
// the guard denies it in enforce mode, naming the row, exactly when cobra
// does what the row guards. A flag the command adds without a guard entry
// fails here: a boolean read as unknown denies `--flag <narrow>` where the
// command only previews, and a value flag read as unknown denies `--flag v
// <narrow>`. A line that lands on one of the command's subcommands is that
// subcommand's, and never denied as the row's (`security scan image alpine
// --dockerfile D`).
func TestGuardNarrowedRowsMatchCobra(t *testing.T) {
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range guardNarrowedRows {
		name := strings.Join(row.path, " ") + " (" + row.desc + ")"
		t.Run(name, func(t *testing.T) {
			root := newRootCmd()
			if verbCompiledOut(strings.Join(row.path, " ")) {
				// The stand-in (D-535) refuses every line under it, so the
				// command is not in this build even where a dashboard verb
				// put a group of the same name under it (`security scan`).
				t.Skipf("observer %s is not in this build: %s is its compiled-out stand-in", strings.Join(row.path, " "), row.path[0])
			}
			verb, _, err := root.Find(row.path)
			if err != nil || verb.Name() != row.path[len(row.path)-1] {
				if row.omitTag != "" {
					t.Skipf("observer %s is not in this build (%s)", strings.Join(row.path, " "), row.omitTag)
				}
				t.Fatalf("observer %s: not found in the root (%v)", strings.Join(row.path, " "), err)
			}
			if row.inBuild != nil && !row.inBuild() {
				t.Skipf("observer %s: no line can act in this build", strings.Join(row.path, " "))
			}
			verb.InitDefaultHelpFlag()
			stops := func(line []string) bool {
				v := e.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: "observer " + strings.Join(line, " "), Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
				return v.RuleID == "R-165" && v.Decision == policy.DecisionDeny && strings.Contains(v.Reason, row.desc)
			}
			// runs reports whether cobra, given the line, runs the
			// command and does what the row guards; landed is false when
			// the line is another command's, or the command refuses it.
			runs := func(line []string) (acts, landed bool) {
				c, rest, err := root.Find(line)
				if err != nil || c != verb {
					return false, false
				}
				verb.Flags().VisitAll(func(f *pflag.Flag) {
					if f.Value.Type() == "bool" {
						if err := f.Value.Set("false"); err != nil {
							t.Fatal(err)
						}
					}
					f.Changed = false
				})
				if err := verb.ParseFlags(rest); err != nil {
					return false, false
				}
				args := verb.Flags().Args()
				if verb.ValidateArgs(args) != nil || verb.ValidateRequiredFlags() != nil || verb.ValidateFlagGroups() != nil {
					return false, false
				}
				if boolSet(verb.Flags(), "help") {
					return false, true
				}
				return row.acts(verb.Flags(), args), true
			}
			var flags []*pflag.Flag
			verb.Flags().VisitAll(func(f *pflag.Flag) {
				if f.Name != "help" {
					flags = append(flags, f)
				}
			})
			valueOf := func(f *pflag.Flag) string {
				switch f.Value.Type() {
				case "int", "int64", "uint", "uint64":
					return "3"
				case "duration":
					return "1m"
				}
				return "v"
			}
			// narrowShapes are the narrowing flags' own settings.
			var narrowShapes [][]string
			for _, n := range row.narrow {
				f := verb.Flags().Lookup(strings.TrimPrefix(n, "--"))
				if f == nil {
					t.Fatalf("%s has no flag %s", name, n)
				}
				if f.Value.Type() == "bool" {
					narrowShapes = append(narrowShapes, []string{n}, []string{n + "=true"}, []string{n + "=false"}, []string{n + "=0"},
						[]string{n + "=1"}, []string{n, n + "=false"}, []string{n + "=false", n}, []string{n + "=yes"})
					continue
				}
				narrowShapes = append(narrowShapes, []string{n, "r"}, []string{n + "=r"}, []string{n + "="}, []string{n, "--json"}, []string{n})
			}
			narrowShapes = append(narrowShapes, nil)
			var lines [][]string
			add := func(parts ...[]string) {
				line := slices.Clone(row.path)
				for _, p := range parts {
					line = append(line, p...)
				}
				lines = append(lines, line)
			}
			for _, ops := range row.ops {
				for _, ns := range narrowShapes {
					add(ops, ns)
					add(ns, ops)
					add(ops, ns, []string{"-h"})
					add([]string{"--help=false"}, ns, ops)
					add(ops, []string{"--"}, ns)
				}
				for _, f := range flags {
					names := []string{"--" + f.Name}
					if f.Shorthand != "" {
						names = append(names, "-"+f.Shorthand)
					}
					for _, fn := range names {
						for _, n := range append(slices.Clone(row.narrow), "") {
							nn := []string{}
							if n != "" {
								nn = []string{n}
							}
							if f.Value.Type() == "bool" {
								add([]string{fn}, nn, ops)
								add(ops, []string{fn}, nn)
								add([]string{fn + "=false"}, nn, ops)
								continue
							}
							// The narrowing flag, or the first operand, as
							// the flag's value; then after a plain value.
							add([]string{fn}, nn, ops)
							add(ops, []string{fn}, nn)
							add([]string{fn}, nn, []string{fn, valueOf(f)}, ops)
							add([]string{fn, valueOf(f)}, nn, ops)
							add([]string{fn + "=" + valueOf(f)}, nn, ops)
							add([]string{fn, "x"}, ops, nn)
							// A value flag that takes an Observer-wide value
							// flag's name (`--steps --config --consent`, S5).
							add([]string{fn, "--config"}, nn, ops)
						}
					}
				}
				// One token placed before a path word, the root's Find
				// resolving the line.
				tokens := []string{"--no-crossmount", "--config", "--json", "--yes", "--x", "-x", "-h"}
				tokens = append(tokens, row.narrow...)
				for _, f := range flags {
					if !slices.Contains(tokens, "--"+f.Name) {
						tokens = append(tokens, "--"+f.Name)
					}
				}
				for g := range row.path {
					for _, tok := range tokens {
						for _, ns := range narrowShapes {
							line := slices.Clone(row.path[:g])
							line = append(line, tok)
							line = append(line, row.path[g:]...)
							line = append(line, ops...)
							lines = append(lines, append(line, ns...))
						}
					}
				}
			}
			// The command's subcommands: a line that lands on one is not
			// the row's, whatever flags it carries.
			for _, sub := range verb.Commands() {
				parent := verb.Flags()
				var own []string
				sub.Flags().VisitAll(func(f *pflag.Flag) {
					if parent.Lookup(f.Name) == nil {
						own = append(own, "--"+f.Name)
						if f.Value.Type() != "bool" {
							own = append(own, "v")
						}
					}
				})
				for _, ns := range narrowShapes {
					add([]string{sub.Name()}, own, ns)
					add([]string{sub.Name(), "x"}, own, ns)
				}
			}
			compared, acted := 0, 0
			for _, line := range lines {
				acts, landed := runs(line)
				if !landed {
					if c, _, err := root.Find(line); err == nil && c != verb && isSubcommandOf(c, verb) {
						if stops(line) {
							t.Errorf("observer %s: lands on %s, guard denies it as the row", strings.Join(line, " "), c.CommandPath())
						}
					}
					continue
				}
				compared++
				if acts {
					acted++
				}
				if got := stops(line); got != acts {
					t.Errorf("observer %s: cobra does it %v, guard denies it %v", strings.Join(line, " "), acts, got)
				}
			}
			t.Logf("%d lines, %d compared, %d act", len(lines), compared, acted)
			if compared < 20 || acted == 0 || acted == compared {
				t.Fatalf("%s: %d lines compared, %d of them act: the shapes do not reach the command", name, compared, acted)
			}
		})
	}
}

// isSubcommandOf reports whether c is below parent in the command tree.
func isSubcommandOf(c, parent *cobra.Command) bool {
	for p := c.Parent(); p != nil; p = p.Parent() {
		if p == parent {
			return true
		}
	}
	return false
}
