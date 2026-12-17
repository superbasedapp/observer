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

// telemetryDataHasForce reports whether this tree's `observer telemetry
// data` has lane TELEM's --force (the guard row reads it whether or not it
// is here; the cobra pins compare once it is).
func telemetryDataHasForce() bool {
	c, _, err := newRootCmd().Find([]string{"telemetry", "data"})
	return err == nil && c.Name() == "data" && c.Flags().Lookup("force") != nil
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
		path: []string{"security", "scan", "install-osv-scanner"}, desc: "downloads and installs the pinned osv-scanner release", narrow: []string{"--how"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "how") }, omitTag: "sbo_omit_security_scan_osv",
	},
	{
		path: []string{"security", "scan", "host"}, desc: "scans a host's OS packages", narrow: []string{"--print-command"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "print-command") }, omitTag: "sbo_omit_security_scan_host",
		// A build without the host scan, or without the OS scan or SCALIBR
		// it needs (the developer edition), carries a hidden stand-in
		// `host` that only answers "not in this build" and has no flags.
		inBuild: func() bool { return buildOffers("security.scan.host") },
	},
	{
		path: []string{"security", "upgrade", "try"}, desc: "gives the person's agreement that a project's own install", narrow: []string{"--agree"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "agree") }, omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "assess", "box"}, desc: "gives the person's consent", narrow: []string{"--consent"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "consent") }, omitTag: "sbo_omit_security",
	},
	// v1.49.2 lane GUARD (D2-1): the box's other ticks. A line that also
	// gives an earlier tick is that earlier row's (the guard names the
	// first row that holds), so each acts only without one.
	{
		path: []string{"security", "assess", "box"}, desc: "the project's own code runs in a box", narrow: []string{"--run-confirm"},
		ops: [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool {
			return boolSet(fs, "run-confirm") && !boolSet(fs, "consent")
		},
		omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "assess", "box"}, desc: "an active scan of the app runs inside the box", narrow: []string{"--dast-accept"},
		ops: [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool {
			return boolSet(fs, "dast-accept") && !boolSet(fs, "consent") && !boolSet(fs, "run-confirm")
		},
		omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "assess", "box"}, desc: "selected files of the project go to the review model's provider", narrow: []string{"--review-confirm"},
		ops: [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool {
			return boolSet(fs, "review-confirm") && !boolSet(fs, "consent") && !boolSet(fs, "run-confirm") && !boolSet(fs, "dast-accept")
		},
		omitTag: "sbo_omit_security",
	},
	{
		path: []string{"security", "assess", "box", "profiles"}, desc: "creates the box assessment's sandbox profiles", narrow: []string{"--create"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "create") }, omitTag: "sbo_omit_security",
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
	// v1.49.2 lane GUARD (D2-1): nudge-scan saves its suggestions only
	// with --apply.
	{
		path: []string{"telemetry", "nudge-scan"}, desc: "saves prompt-pattern suggestions", narrow: []string{"--apply"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "apply") },
	},
	// v1.49.2 lane GUARD round 5 (lane TELEM's review R3-M1): data asks
	// the server without a record of sending only with --force. The flag is
	// lane TELEM's; until it is in this tree the row has no line that acts.
	{
		path: []string{"telemetry", "data"}, desc: "without a record of sending", narrow: []string{"--force"},
		ops:     [][]string{{}},
		acts:    func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "force") },
		inBuild: telemetryDataHasForce,
	},
	// v1.49.2 lane GUARD (FMR2 deferred 4): connect connects unless it only
	// prints its status, or only signs in (--identity-only, which a
	// --reconsent overrides: runConnect runs the reconsent first).
	{
		path: []string{"connect"}, desc: "connects this machine to a dashboard or team", narrow: []string{"--status", "--identity-only", "--reconsent"},
		ops: [][]string{{"acme"}, {}},
		acts: func(fs *pflag.FlagSet, _ []string) bool {
			return !boolSet(fs, "status") && (!boolSet(fs, "identity-only") || boolSet(fs, "reconsent"))
		},
	},
	// v1.49.2 lead ruling (option b): leaving the organization that manages
	// this machine is the person's unless --plan, which only prints the
	// conferred -> retired table. The hidden `org unenroll` is the same
	// command.
	{
		path: []string{"unenroll"}, desc: "takes this machine out of the organization that manages it", narrow: []string{"--plan"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "plan") },
	},
	{
		path: []string{"disconnect"}, desc: "takes this machine out of the organization that manages it", narrow: []string{"--plan"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "plan") },
	},
	{
		path: []string{"org", "unenroll"}, desc: "takes this machine out of the organization that manages it", narrow: []string{"--plan"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "plan") },
	},
	// GRD-S3: cloud login accepts the cloud's terms only with --accept-terms.
	{
		path: []string{"cloud", "login"}, desc: "accepts the superbased cloud's Terms of Service", narrow: []string{"--accept-terms"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return boolSet(fs, "accept-terms") }, omitTag: "sbo_omit_cloud_intelligence",
	},
	// PLN-1 (Rahul Raj's L2 row): cloud delete-account deletes the account
	// unless --local-only, which only clears this machine's sign-in.
	{
		path: []string{"cloud", "delete-account"}, desc: "deletes the person's Observer Cloud account", narrow: []string{"--local-only"},
		ops:  [][]string{{}},
		acts: func(fs *pflag.FlagSet, _ []string) bool { return !boolSet(fs, "local-only") }, omitTag: "sbo_omit_cloud_intelligence",
	},
	// PLN-2: cloud consent itself records a session's upload consent; a line
	// that lands on its grant, list or revoke subcommand is theirs.
	{
		path: []string{"cloud", "consent"}, desc: "records the person's consent that a session's evidence is uploaded",
		ops:  [][]string{{}},
		acts: func(*pflag.FlagSet, []string) bool { return true }, omitTag: "sbo_omit_cloud_intelligence",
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
	// A managed node: the managed-leave rows deny only there.
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u", ManagedNode: func() bool { return true }})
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

// narrowedRowExempt are the narrowed CLI rows TestGuardNarrowedRowsMatchCobra
// does not pin, each with where it is pinned instead.
var narrowedRowExempt = map[string]string{
	// The connection row reads its flags on every org-console verb, not one
	// command's parse: internal/policy TestOrgConsoleConnectionFlagsAreTheMembers
	// and the help pin (TestGuardVerbRowsHelpMatchesCobra) cover it.
	"org-console": "R-116 over every org-console verb",
	// call's row is deny-biased by design (GRD-S1): a line whose method it
	// cannot read is a write (`call --server post /x` sends nothing, cobra
	// taking post as the server), so it cannot equal the command's parse
	// line for line. internal/policy's GRD-S1 rows (rules_routeverbs_test.go)
	// and the help pin cover it.
	"org-console call": "deny-biased method reading (GRD-S1)",
}

// TestGuardNarrowedRowsCoverPolicy pins guardNarrowedRows to the guard's
// narrowed rows both ways (D2-1, v1.49.2 lane GUARD): every R-165 row a
// flag or an operand narrows (policy.NarrowedVerbRows) has an entry, or a
// reasoned exemption, and every entry names such a row (its path, and a
// phrase of its verdict detail). A narrowed row added to the guard without
// a pin, or an entry left after its row went, fails here.
func TestGuardNarrowedRowsCoverPolicy(t *testing.T) {
	rows := policy.NarrowedVerbRows()
	if len(rows) == 0 {
		t.Fatal("the guard exports no narrowed rows")
	}
	pinned := func(r policy.NarrowedVerbRow) bool {
		for _, e := range guardNarrowedRows {
			if slices.Equal(e.path, r.Path) && strings.Contains(r.Desc, e.desc) {
				return true
			}
		}
		return false
	}
	for _, r := range rows {
		key := strings.Join(r.Path, " ")
		if _, ok := narrowedRowExempt[key]; ok {
			continue
		}
		if r.Rule != "R-165" {
			t.Errorf("observer %s (%s): a narrowed %s row; TestGuardNarrowedRowsMatchCobra pins R-165 rows only, so exempt it with a reason", key, r.Desc, r.Rule)
			continue
		}
		if !pinned(r) {
			t.Errorf("observer %s (%s): a narrowed R-165 row with no entry in guardNarrowedRows", key, r.Desc)
		}
	}
	for _, e := range guardNarrowedRows {
		found := false
		for _, r := range rows {
			if slices.Equal(e.path, r.Path) && strings.Contains(r.Desc, e.desc) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("guardNarrowedRows: observer %s (%q) names no narrowed row of the guard", strings.Join(e.path, " "), e.desc)
		}
	}
	for key := range narrowedRowExempt {
		if !slices.ContainsFunc(rows, func(r policy.NarrowedVerbRow) bool { return strings.Join(r.Path, " ") == key }) {
			t.Errorf("narrowedRowExempt: observer %s is no narrowed row of the guard", key)
		}
	}
}
