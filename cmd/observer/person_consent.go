package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/procmodel"
)

// person_consent.go is the CLI's own refusal of a consent verb run from an
// AI agent's process (headless plan docs/plans/headless-node-and-online-
// dashboard-parity-2026-12-14.md, phase 1, decision 5, ruled L-490). Guard
// rule R-165 already judges these verbs at the agent's hook, but it only
// flags them in observe mode (the default) and denies them only in enforce
// mode, and a verb's `--yes` records the consent without a terminal. So an
// agent that runs `observer security scan db accept --yes` on an observe
// node gave the person's consent for them. The dashboard's routes refuse an
// agent's request with personOnly (cliparity_routes.go); this is the same
// refusal for the in-process verbs, in every guard mode: the verb is run in
// this process, so this process is the caller, judged by its ancestry and
// its environment (thisProcessCaller).
//
// It refuses before the verb runs (a PreRunE, so `--help` and an argument
// error still answer as before) and hands the person the exact command to
// type in their own terminal. A person at a terminal no AI agent started is
// not refused. The table is the one owner of which verbs it covers; a row
// whose verb is not in this build (an omitted component) is skipped.

// personConsentExitCode is a refused verb's exit code: the code of a launch
// held for a person (launchExitPending), since in both a person must act.
const personConsentExitCode = 6

// personConsentVerb is one consent verb the CLI refuses from an agent.
type personConsentVerb struct {
	// path is the subcommand path below the root.
	path []string
	// category is the plan's name for the row's kind of consent.
	category string
	// what names the act for the refusal ("accept the OSV database
	// download").
	what string
	// applies, if set, narrows the row to the runs that give the consent
	// (as R-165's row is narrowed): a preview (`--plan`, `--how`) or a read
	// is not refused. nil refuses every run.
	applies func(cmd *cobra.Command, args []string) bool
}

// boolFlagSet reports whether the boolean flag name is set true on cmd.
func boolFlagSet(cmd *cobra.Command, name string) bool {
	f := cmd.Flags().Lookup(name)
	return f != nil && f.Changed && f.Value.String() == "true"
}

// unlessFlag applies unless the boolean flag name is set (a preview).
func unlessFlag(name string) func(*cobra.Command, []string) bool {
	return func(cmd *cobra.Command, _ []string) bool { return !boolFlagSet(cmd, name) }
}

// withFlag applies only when the boolean flag name is set (the consent).
func withFlag(name string) func(*cobra.Command, []string) bool {
	return func(cmd *cobra.Command, _ []string) bool { return boolFlagSet(cmd, name) }
}

// The plan's consent categories (section 6.3).
const (
	consentOSVDB      = "OSV database accept"
	consentTrivyDB    = "Trivy database accept"
	consentLookups    = "online lookups"
	consentScanners   = "scanner installs"
	consentDAST       = "DAST"
	consentProvenance = "provenance"
	consentGuard      = "guard approvals"
	consentProposals  = "settings proposals"
	consentTelemetry  = "telemetry"
	consentCloud      = "cloud"
	consentTriage     = "AI sorting"
)

// personConsentVerbs is the table (TestPersonConsentRows, one case per
// row). Every row is also an R-165 row (internal/policy
// rules_selfapproval.go), so the guard asks or denies at the agent's hook
// before the verb runs; this is the second, mode-independent check. The
// security-assessments module's consent verbs (`security assess box
// install-nuclei`, `security assess box profiles`) are that module's to add.
var personConsentVerbs = []personConsentVerb{
	{path: []string{"security", "scan", "db", "accept"}, category: consentOSVDB, what: "accept the OSV database download"},
	{path: []string{"security", "scan", "trivy-db", "accept"}, category: consentTrivyDB, what: "accept the Trivy vulnerability database download"},
	{path: []string{"security", "deps", "disclosure"}, category: consentLookups, what: "accept the online package checks' disclosure", applies: withFlag("accept")},
	{path: []string{"security", "lookup", "mode"}, category: consentLookups, what: "choose the package lookup mode"},
	{path: []string{"security", "lookup", "kinds"}, category: consentLookups, what: "choose which package kinds the superbased lookup covers"},
	{path: []string{"security", "lookup", "private"}, category: consentLookups, what: "choose whether the superbased lookup sends private package names"},
	{path: []string{"security", "lookup", "withdraw"}, category: consentLookups, what: "withdraw a package lookup consent"},
	{path: []string{"security", "code", "install"}, category: consentScanners, what: "download and install the Opengrep engine", applies: unlessFlag("plan")},
	{path: []string{"security", "iac", "install"}, category: consentScanners, what: "download and install an IaC engine", applies: unlessFlag("plan")},
	{path: []string{"security", "scan", "install-osv-scanner"}, category: consentScanners, what: "download and install osv-scanner", applies: unlessFlag("how")},
	{path: []string{"security", "scan", "db", "import"}, category: consentScanners, what: "install an OSV database set that every dependency scan matches against"},
	{path: []string{"security", "scanners", "import"}, category: consentScanners, what: "accept a custom scanner that runs a program on every scan"},
	{path: []string{"security", "code", "rules", "import"}, category: consentScanners, what: "install a code rule pack that every code scan runs"},
	{path: []string{"security", "dast", "accept"}, category: consentDAST, what: "accept the local DAST checker's requests to dev servers"},
	{path: []string{"security", "dast"}, category: consentDAST, what: "run the local DAST checker against a dev server", applies: func(_ *cobra.Command, args []string) bool {
		return len(args) > 0
	}},
	{path: []string{"security", "dast", "run"}, category: consentDAST, what: "run the local DAST checker against a dev server"},
	{path: []string{"security", "triage", "accept"}, category: consentTriage, what: "turn on sorting findings with a model, which sends code to it"},
	{path: []string{"security", "triage", "run"}, category: consentTriage, what: "sort a project's findings with a model, which sends code to it"},
	{path: []string{"security", "provenance", "consent"}, category: consentProvenance, what: "give or withdraw consent for the AI change records' repository writers"},
	{path: []string{"security", "provenance", "rotate-key"}, category: consentProvenance, what: "reset the AI change records' signing key"},
	{path: []string{"guard", "approve"}, category: consentGuard, what: "grant a guard exception"},
	{path: []string{"guard", "mcp", "approve"}, category: consentGuard, what: "approve an MCP server the guard flagged"},
	{path: []string{"guard", "prompt", "allow"}, category: consentGuard, what: "allow a prompt detector the guard blocks"},
	{path: []string{"config", "proposals", "approve"}, category: consentProposals, what: "approve a settings change an AI agent asked for"},
	{path: []string{"config", "proposals", "reject"}, category: consentProposals, what: "reject a settings change an AI agent asked for"},
	{path: []string{"telemetry", "consent"}, category: consentTelemetry, what: "set the usage telemetry consent tier"},
	{path: []string{"telemetry", "enable"}, category: consentTelemetry, what: "turn usage telemetry sending on"},
	{path: []string{"telemetry", "disable"}, category: consentTelemetry, what: "turn usage telemetry sending off"},
	{path: []string{"telemetry", "register"}, category: consentTelemetry, what: "register this install with a telemetry reporter"},
	{path: []string{"telemetry", "link", "join"}, category: consentTelemetry, what: "link this machine with your other machines"},
	{path: []string{"telemetry", "link", "new"}, category: consentTelemetry, what: "make a link code for this machine's group"},
	{path: []string{"telemetry", "link", "leave"}, category: consentTelemetry, what: "unlink this machine from your other machines"},
	{path: []string{"telemetry", "link", "remove"}, category: consentTelemetry, what: "take another machine out of this machine's group"},
	{path: []string{"telemetry", "view-token", "create"}, category: consentTelemetry, what: "make a usage telemetry view token"},
	{path: []string{"telemetry", "view-token", "revoke"}, category: consentTelemetry, what: "end a usage telemetry view token"},
	{path: []string{"cloud", "consent"}, category: consentCloud, what: "consent to upload a session's evidence to Observer Cloud"},
	{path: []string{"cloud", "consent", "grant"}, category: consentCloud, what: "record a standing Observer Cloud consent"},
	{path: []string{"cloud", "consent", "revoke"}, category: consentCloud, what: "revoke a standing Observer Cloud consent"},
	{path: []string{"cloud", "enable"}, category: consentCloud, what: "turn Observer Cloud background enrichment on"},
	{path: []string{"cloud", "relay", "enable"}, category: consentCloud, what: "accept the cloud session relay's consent"},
	{path: []string{"cloud", "login"}, category: consentCloud, what: "accept Observer Cloud's terms", applies: withFlag("accept-terms")},
}

// consentCaller is who runs this CLI process, as the refusal judges it.
type consentCaller struct {
	// agent: an AI agent's process runs it.
	agent bool
	// session is the agent's session id, "" when not known.
	session string
	// rule names the row that decided (internal/agentlaunch's attribution
	// row where the terminals component is in the build).
	rule string
}

// thisProcessCaller judges this CLI process for configPath's node. The
// terminals component's build replaces it with the full judgement (its
// ancestry against the session bridge, and the session marker in its and
// its ancestors' environment; person_consent_ancestry.go); without it only
// this process's own environment is read. TestMain stubs it to a person, so
// no test inherits the agent that runs the suite.
var thisProcessCaller = envMarkerCaller

// envMarkerCaller reads the agent session marker (procmodel's one
// allow-list) from this process's own environment: an agent's shell passes
// it to every process it starts.
func envMarkerCaller(context.Context, string) consentCaller {
	return envMarkerCallerOf(os.Getenv)
}

// envMarkerCallerOf is envMarkerCaller over getenv.
func envMarkerCallerOf(getenv func(string) string) consentCaller {
	for _, k := range procmodel.SessionTokenEnvKeys {
		if v := getenv(k); v != "" {
			return consentCaller{agent: true, session: v, rule: "I2-agent-env-marker"}
		}
	}
	return consentCaller{rule: "I5-cli"}
}

// guardPersonConsentVerbs puts the refusal in front of every row's verb
// found in root's tree (a PreRunE that runs before the verb's own).
func guardPersonConsentVerbs(root *cobra.Command) {
	for i := range personConsentVerbs {
		row := personConsentVerbs[i]
		cmd, ok := findExactCommand(root, row.path)
		if !ok {
			continue
		}
		prev, prevPlain := cmd.PreRunE, cmd.PreRun
		cmd.PreRun = nil
		cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
			if err := refuseAgentConsent(cmd, args, row); err != nil {
				return err
			}
			switch {
			case prev != nil:
				return prev(cmd, args)
			case prevPlain != nil:
				prevPlain(cmd, args)
			}
			return nil
		}
	}
}

// findExactCommand is the command at path below root, when path names one
// exactly (not a parent that takes the rest as arguments).
func findExactCommand(root *cobra.Command, path []string) (*cobra.Command, bool) {
	cur := root
	for _, word := range path {
		var next *cobra.Command
		for _, c := range cur.Commands() {
			if c.Name() == word {
				next = c
				break
			}
		}
		if next == nil {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

// refuseAgentConsent refuses row's verb when an AI agent's process runs
// it: it prints the refusal and the command for the person, and returns the
// exit code. A run the row does not apply to, or a person's, passes.
func refuseAgentConsent(cmd *cobra.Command, args []string, row personConsentVerb) error {
	if row.applies != nil && !row.applies(cmd, args) {
		return nil
	}
	configPath := ""
	if f := cmd.Flags().Lookup("config"); f != nil {
		configPath = f.Value.String()
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	who := thisProcessCaller(ctx, configPath)
	if !who.agent {
		return nil
	}
	writePersonConsentRefusal(cmd.ErrOrStderr(), row, who, personCommandLine(cmd, args))
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	if r := cmd.Root(); r != nil {
		r.SilenceErrors = true
	}
	return exitErr(personConsentExitCode)
}

// writePersonConsentRefusal is the refusal's text: what was refused, why
// this process was judged an agent's, and the exact command to type.
func writePersonConsentRefusal(w io.Writer, row personConsentVerb, who consentCaller, line string) {
	why := "it runs under an AI agent's session"
	if who.session != "" {
		why = "it runs under AI agent session " + who.session
	}
	fmt.Fprintf(w, "An AI agent's process asked to %s. Only a person does that (%s), so nothing was changed.\n", row.what, why)
	fmt.Fprintln(w, "Type this yourself, in a terminal no AI agent started:")
	fmt.Fprintln(w, "  "+line)
	fmt.Fprintln(w, "(An agent can tell the person this command; it cannot run it for them, in any guard mode.)")
}

// personCommandLine is the command as this run was asked for: the command
// path, the flags it set and its arguments, shell-quoted.
func personCommandLine(cmd *cobra.Command, args []string) string {
	parts := []string{cmd.CommandPath()}
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if f.Value.Type() == "bool" {
			if f.Value.String() == "true" {
				parts = append(parts, "--"+f.Name)
			} else {
				parts = append(parts, "--"+f.Name+"=false")
			}
			return
		}
		if sv, ok := f.Value.(pflag.SliceValue); ok {
			for _, v := range sv.GetSlice() {
				parts = append(parts, "--"+f.Name, personConsentQuote(v))
			}
			return
		}
		parts = append(parts, "--"+f.Name, personConsentQuote(f.Value.String()))
	})
	for _, a := range args {
		parts = append(parts, personConsentQuote(a))
	}
	return strings.Join(parts, " ")
}

// personConsentQuote quotes a word for a POSIX shell when it needs it.
func personConsentQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`&|;<>(){}*?#~!") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
