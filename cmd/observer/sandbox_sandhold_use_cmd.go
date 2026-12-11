//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
)

// sandbox_sandhold_use_cmd.go is `observer sandbox use sandhold`, the
// command-line form of the SandHold card's Use SandHold button, over the
// same plan and writers (sandbox_sandhold_use.go); `--undo` is Stop using
// SandHold. It prints every change before it makes one and asks, unless
// --yes is given.

func init() {
	sandboxSubcommands = append(sandboxSubcommands, newSandboxUseCmd)
}

func newSandboxUseCmd() *cobra.Command {
	var (
		cfgPath string
		yes     bool
		undo    bool
		dryRun  bool
	)
	cmd := &cobra.Command{
		Use:   "use sandhold",
		Short: "Make sandboxed terminals run on SandHold (the dashboard's Use SandHold); --undo puts back what it changed",
		Long: "Make this machine's sandboxed terminals run on SandHold, the same change as the Use SandHold button on the SandHold\n" +
			"card (Terminals > Settings > Sandboxes) and in New Terminal. It turns on the SandHold sandboxes component, turns on\n" +
			"sandboxed launches, puts sandhold first in [terminal.sandbox].backends (the others kept, in order) and checks Run in\n" +
			"sandbox in New Terminal by default. Each change is printed before it is made; nothing else in config.toml is rewritten,\n" +
			"and a running Observer picks it up without a restart. It contacts nothing: connect to a node afterwards with the card's\n" +
			"Connect or `observer sandbox connect <node-url>`.\n\n" +
			"Allowing an agent and a project folder stays New Terminal's own first-launch step.\n\n" +
			"With --undo it puts back each setting it changed, where you have not changed it again since. Turning the SandHold\n" +
			"component back off also stops the sandboxes for your AI apps (apps.sandbox), which run on SandHold.",
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{sandboxbackend.BackendSandHold},
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] != sandboxbackend.BackendSandHold {
				return fmt.Errorf("sandbox use: %q is not a backend this command sets up (only sandhold)", args[0])
			}
			deps, err := sandholdDefaultDeps(cfgPath)
			if err != nil {
				return fmt.Errorf("sandbox use: %w", err)
			}
			return runSandholdUse(cmd, cfgPath, deps.observerDir, undo, yes, dryRun)
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "config file (default ~/.observer/config.toml)")
	cmd.Flags().BoolVar(&yes, "yes", false, "make the changes without asking")
	cmd.Flags().BoolVar(&undo, "undo", false, "stop using SandHold: put back the settings Use SandHold changed")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the changes and make none")
	return cmd
}

// runSandholdUse prints the plan, asks (or takes --yes), then applies it.
func runSandholdUse(cmd *cobra.Command, cfgPath, observerDir string, undo, yes, dryRun bool) error {
	out := cmd.OutOrStdout()
	uio := sandholdUseIOFor(cfgPath, "cli")
	v, err := sandholdUsePlanView(cmd.Context(), cfgPath, observerDir, uio)
	if err != nil {
		return fmt.Errorf("sandbox use: %w", err)
	}
	changes, fp, verb := v.Changes, v.Fingerprint, "Use SandHold"
	if undo {
		changes, fp, verb = v.Undo, v.UndoFingerprint, "Stop using SandHold"
	}
	if len(changes) == 0 {
		switch {
		case undo && len(v.Kept) > 0:
			fmt.Fprintf(out, "Nothing to put back: you changed these again since Use SandHold, so they stay as they are: %v\n", v.Kept)
		case undo:
			fmt.Fprintln(out, "Nothing to put back: Use SandHold has not changed anything on this machine.")
		default:
			fmt.Fprintln(out, "This machine already uses SandHold for sandboxed terminals.")
			sandholdUseNext(out, observerDir)
		}
		return nil
	}
	if !undo && v.Refused != "" {
		return errors.New("sandbox use: " + v.Refused)
	}
	fmt.Fprintf(out, "%s changes:\n", verb)
	sandholdUsePrint(out, changes)
	if undo && len(v.Kept) > 0 {
		fmt.Fprintf(out, "Left as they are (you changed them again since): %v\n", v.Kept)
	}
	if dryRun {
		fmt.Fprintln(out, "Dry run: nothing was changed.")
		return nil
	}
	if !yes {
		if !isInteractiveTerminal(cmd) {
			return errors.New("sandbox use: run it again with --yes to make these changes (or answer in a terminal)")
		}
		ok, err := promptYesNo(cmd, "Make these changes? [y/N] ")
		if err != nil || !ok {
			fmt.Fprintln(out, "Nothing was changed.")
			return err
		}
	}
	run := sandholdUseApply
	if undo {
		run = sandholdUseUndo
	}
	res, _, err := run(cmd.Context(), cfgPath, observerDir, fp, uio)
	if err != nil {
		return fmt.Errorf("sandbox use: %w", err)
	}
	if undo {
		fmt.Fprintln(out, "Done: sandboxed terminals no longer run on SandHold by default. The SandHold connection, if any, is kept (`observer sandbox disconnect` removes it).")
	} else {
		fmt.Fprintln(out, "Done: sandboxed terminals run on SandHold by default.")
		sandholdUseNext(out, observerDir)
	}
	if res.Note != "" {
		fmt.Fprintln(out, res.Note)
	}
	return nil
}

// sandholdUsePrint prints each change as "- label: from -> to (setting)".
func sandholdUsePrint(out io.Writer, changes []sandholdUseChange) {
	for _, c := range changes {
		fmt.Fprintf(out, "  - %s: %s -> %s (%s)\n", c.Label, c.From, c.To, c.Setting)
	}
}

// sandholdUseNext says what comes after Use SandHold: connecting, unless
// this machine already has a connection (a key, or an org member's through
// the org), when New Terminal is the next step.
func sandholdUseNext(out io.Writer, observerDir string) {
	if c, err := sandholdLoadConnection(observerDir); err == nil && c != nil {
		via := ""
		if c.ViaOrg() {
			via = " through your organization"
		}
		fmt.Fprintf(out, "This machine is already connected to SandHold node %s%s. Next: open New Terminal.\n", c.URL, via)
		return
	}
	fmt.Fprintln(out, "Next: connect this machine to a SandHold node (Connect on the SandHold card in Terminals > Settings > Sandboxes, or `observer sandbox connect <node-url>`), then open New Terminal.")
}
