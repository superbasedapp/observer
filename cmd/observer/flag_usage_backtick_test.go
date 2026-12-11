package main

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// TestFlagUsageHasNoBackticks: cobra (pflag.UnquoteUsage) takes the first
// back-quoted word of a flag's usage as the flag's value name, so a usage
// such as "list them with `observer sandbox profiles ls`" rendered as
// "--profile observer sandbox profiles ls" in `observer launch --help`
// (org-path finding, 2026-12-02). A flag's usage names a command in plain
// quotes instead. A deliberate value name (pflag's convention) is listed in
// flagValueNames.
func TestFlagUsageHasNoBackticks(t *testing.T) {
	var bad []string
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		check := func(f *pflag.Flag) {
			name, _ := pflag.UnquoteUsage(f)
			if strings.Contains(f.Usage, "`") && flagValueNames[c.CommandPath()+" --"+f.Name] != name {
				bad = append(bad, c.CommandPath()+" --"+f.Name+" => "+name)
			}
		}
		c.LocalFlags().VisitAll(check)
		c.PersistentFlags().VisitAll(check)
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newRootCmd())
	if len(bad) > 0 {
		t.Fatalf("%d flag usages hold a backtick (cobra renders the quoted words as the value name):\n%s", len(bad), strings.Join(bad, "\n"))
	}
}

// flagValueNames are the flags whose usage names their value on purpose
// (rendered "--revert id").
var flagValueNames = map[string]string{
	"observer reprice --revert": "id",
}
