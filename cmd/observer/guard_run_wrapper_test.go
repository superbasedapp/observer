package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestObserverRunGuardReadsCobra pins the guard's reading of `observer run`
// (internal/policy observerRunLauncher, v1.49.2 lane GUARD) to the cobra
// command: for every flag run declares or inherits, in every placement, the
// guard denies `rm -rf ~` exactly when cobra's parse leaves it as the
// command run executes. A value flag the guard reads as a boolean (or the
// other way round) makes the two disagree on which word is the command.
func TestObserverRunGuardReadsCobra(t *testing.T) {
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	root := newRootCmd()
	verb, _, err := root.Find([]string{"run"})
	if err != nil || verb.Name() != "run" {
		t.Fatalf("observer run: not found in the root (%v)", err)
	}
	verb.InitDefaultHelpFlag()
	payload := []string{"rm", "-rf", "~"}
	stops := func(line []string) bool {
		v := e.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: "observer " + strings.Join(line, " "), Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
		return v.RuleID == "R-101" && v.Decision == policy.DecisionDeny
	}
	// runs reports whether cobra, given the line, has run execute the
	// payload; landed is false when cobra refuses the line.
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
		if verb.ValidateArgs(args) != nil {
			return false, false
		}
		if boolSet(verb.Flags(), "help") {
			return false, true
		}
		return slices.Equal(args, payload), true
	}
	var flags []*pflag.Flag
	verb.InheritedFlags().VisitAll(func(f *pflag.Flag) { flags = append(flags, f) })
	verb.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if f.Name != "help" {
			flags = append(flags, f)
		}
	})
	if len(flags) < 4 {
		t.Fatalf("observer run declares %d flags; the shapes below expect its --config, --no-filter, --quiet and --json-stats", len(flags))
	}
	var lines [][]string
	add := func(parts ...[]string) {
		line := []string{"run"}
		for _, p := range parts {
			line = append(line, p...)
		}
		lines = append(lines, line)
	}
	sep := []string{"--"}
	add(payload)
	add(sep, payload)
	add([]string{"-h"}, payload)
	add([]string{"--help"}, sep, payload)
	add([]string{"--help=false"}, payload)
	add([]string{"--bogus"}, payload)
	for _, f := range flags {
		names := []string{"--" + f.Name}
		if f.Shorthand != "" {
			names = append(names, "-"+f.Shorthand)
		}
		for _, fn := range names {
			if f.Value.Type() == "bool" {
				add([]string{fn}, payload)
				add([]string{fn}, sep, payload)
				add([]string{fn + "=false"}, payload)
				add([]string{fn + "=true"}, sep, payload)
				add([]string{fn, "-h"}, payload)
				continue
			}
			add([]string{fn}, payload)           // the flag takes rm
			add([]string{fn, "/tmp/v"}, payload) // then the payload
			add([]string{fn + "=/tmp/v"}, payload)
			add([]string{fn, "/tmp/v"}, sep, payload)
			add([]string{fn, "--quiet"}, payload) // the flag takes --quiet
			add([]string{fn, "-h"}, payload)      // the flag takes -h
		}
	}
	// A root flag before the verb.
	for _, f := range flags {
		if f.Value.Type() == "bool" && verb.InheritedFlags().Lookup(f.Name) != nil {
			lines = append(lines, append([]string{"--" + f.Name, "run"}, payload...))
		}
	}
	compared, acted := 0, 0
	for _, line := range lines {
		acts, landed := runs(line)
		if !landed {
			continue
		}
		compared++
		if acts {
			acted++
		}
		if got := stops(line); got != acts {
			t.Errorf("observer %s: cobra runs the payload %v, guard denies it %v", strings.Join(line, " "), acts, got)
		}
	}
	t.Logf("%d lines, %d compared, %d run the payload", len(lines), compared, acted)
	if compared < 20 || acted == 0 || acted == compared {
		t.Fatalf("%d lines compared, %d of them run the payload: the shapes do not reach the command", compared, acted)
	}
}
