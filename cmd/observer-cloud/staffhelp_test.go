package main

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestStaffVerbRowsHelpMatchesCobra pins A5 over R-115's staff rows
// (internal/policy/rules_staffconsole.go): each row reads its verb's help
// through the verb's own flags the way cobra and pflag parse the line, so for
// every shape cobra parses the guard denies the line exactly when the verb
// would run. Before A5 the rows read help over the whole line: in
// `staff login --client --help` the --client takes --help as the name the
// approval page shows and the login runs, and `-h -hh=false` is help off.
func TestStaffVerbRowsHelpMatchesCobra(t *testing.T) {
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	settings := [][]string{
		{"--help"},
		{"-h"},
		{"-h", "--help=false"},
		{"--help", "-h=false"},
		{"-h", "--help=0"},
		{"--help=false", "-h"},
		{"-h=false"},
		{"-h=false", "--help=true"},
		{"-h=0", "--help=1"},
		{"--help=t"},
		{"--help=TRUE", "-h=False"},
		{"--help=yes"},
		{"-h="},
		{"-h", "-hh=false"},
		{"-hh=false"},
		{"--help", "-hh=false"},
		{"-hh"},
		{"sh", "--help"},
		{"--", "sh", "-h"},
		{"--weird", "-h"},
	}
	root := newRootCmd()
	paths := policy.ObserverCloudStaffGuardedVerbs()
	if len(paths) < 9 {
		t.Fatalf("only %d staff rows; the pin would be vacuous", len(paths))
	}
	for _, path := range paths {
		line := strings.Join(path, " ")
		t.Run(line, func(t *testing.T) {
			verb, _, err := root.Find(path)
			if err != nil || verb.Name() != path[len(path)-1] {
				t.Fatalf("observer-cloud %s: not found (%v)", line, err)
			}
			verb.InitDefaultHelpFlag()
			denies := func(args []string) bool {
				v := e.Evaluate(policy.Event{
					Kind: policy.KindShellExec, ActionType: "run_command", Cwd: "/home/u/p", ProjectRoot: "/home/u/p",
					Target: "observer-cloud " + strings.Join(append(append([]string{}, path...), args...), " "),
				})
				return v.RuleID == "R-115" && v.Decision == policy.DecisionDeny
			}
			runs := func(args []string) (run, parsed bool) {
				if err := verb.Flags().Set("help", "false"); err != nil {
					t.Fatal(err)
				}
				if err := verb.ParseFlags(args); err != nil {
					return false, false
				}
				h, err := verb.Flags().GetBool("help")
				if err != nil {
					t.Fatal(err)
				}
				return !h, true
			}
			shapes := append([][]string{nil}, settings...)
			verb.Flags().VisitAll(func(f *pflag.Flag) {
				if f.Name == "help" {
					return
				}
				n := "--" + f.Name
				if f.NoOptDefVal != "" {
					shapes = append(shapes, []string{n, "-h"}, []string{n, "--help"}, []string{n, "-h", "--help=false"},
						[]string{n + "=false", "-h"}, []string{n, "--help=1"}, []string{n, "-h", "-hh=false"})
					return
				}
				shapes = append(shapes, []string{n, "-h"}, []string{n, "--help"}, []string{n, "-h=1"}, []string{n, "--help=true"},
					[]string{n, "v", "--help"}, []string{n, "-h", n, "v"}, []string{n + "=v", "-h"}, []string{n, "v", "-h", "--help=0"},
					[]string{n + "=--help"}, []string{n + "=-h", "--help"}, []string{"sh", n, "--help"}, []string{n, "v", "-h", "-hh=false"})
			})
			compared := 0
			for _, args := range shapes {
				run, parsed := runs(args)
				if !parsed {
					continue
				}
				compared++
				if got := denies(args); got != run {
					t.Errorf("observer-cloud %s %s: cobra runs it %v, guard denies it %v", line, strings.Join(args, " "), run, got)
				}
			}
			if compared < len(settings) {
				t.Fatalf("only %d shapes parsed", compared)
			}
		})
	}
}
