package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/policyaccept"
)

// `observer org policy` (org-of-one fix, docs/policy-families.md): list the
// policy families this build can accept, which the organization publishes and
// how each stands here, and accept or decline them. Every write goes through
// decidePolicyFamily (org_policy_families.go), the same function the
// dashboard's Policy families control calls.

// newOrgPolicyCmd is `observer org policy`; with no subcommand it lists.
func newOrgPolicyCmd() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "List, accept or decline the policy families your organization publishes",
		Long: "Your organization publishes signed policy per family (admission.input, node.governance, ...).\n" +
			"This machine installs a family's policy only when its [org_client.policy] lists accept it,\n" +
			"and runs an enforce-mode policy only when enforcement is pre-authorized too.\n\n" +
			"In your own organization (you are its only admin and developer, as its signed grant states)\n" +
			"every family it publishes is accepted automatically once you have been told so, with\n" +
			"enforcement for the families your grant's authority governs. In a team organization you\n" +
			"answer once (`accept --published` or `decline --published`) or decide per family.",
		Args: unknownSubcommandArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runOrgPolicyList(cmd, configPath)
		},
	}
	cmd.PersistentFlags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	list := &cobra.Command{
		Use:     "list",
		Aliases: []string{"status"},
		Short:   "Show the families this machine can accept, which are published and which are accepted",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runOrgPolicyList(cmd, configPath)
		},
	}
	repair := &cobra.Command{
		Use:   "repair",
		Short: "Set aside a policy family record that cannot be read, so decisions can be recorded again",
		Long: "This machine keeps its policy family decisions in policy-family-decisions.json beside its database.\n" +
			"If that file cannot be read, nothing is accepted automatically and nothing is written. repair renames\n" +
			"it to <name>.corrupt-<time> and starts a fresh record; the declines it held must be made again.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runOrgPolicyRepair(cmd, configPath)
		},
	}
	cmd.AddCommand(list, newOrgPolicyDecideCmd("accept", &configPath), newOrgPolicyDecideCmd("decline", &configPath), repair)
	return cmd
}

// runOrgPolicyRepair is `observer org policy repair`.
func runOrgPolicyRepair(cmd *cobra.Command, configPath string) error {
	env, cleanup, err := policyFamilyEnvFor(cmd.Context(), configPath)
	if err != nil {
		return err
	}
	defer cleanup()
	moved, err := repairPolicyFamilyRecord(policyFamilyRecordPath(env.Cfg), time.Now())
	if err != nil {
		return fmt.Errorf("observer org policy repair: %w", err)
	}
	out := cmd.OutOrStdout()
	if moved == "" {
		fmt.Fprintln(out, "The policy family record reads fine; nothing to repair.")
		return nil
	}
	fmt.Fprintf(out, "Set the unreadable record aside as %s.\n", moved)
	fmt.Fprintln(out, "A fresh record starts with the next decision. Decline again any family you had declined: `observer org policy decline <family>`.")
	return nil
}

// newOrgPolicyDecideCmd builds `accept` and `decline`.
func newOrgPolicyDecideCmd(action string, configPath *string) *cobra.Command {
	var enforce, published, removeAccepted bool
	c := &cobra.Command{
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			req := dashapi.PolicyFamilyRequest{Action: action, Enforce: enforce, Published: published, RemoveAutoAccepted: removeAccepted}
			if len(args) == 1 {
				req.Family = strings.TrimSpace(args[0])
			}
			if req.Family == "" && !published {
				return fmt.Errorf("name a family (see `observer org policy list`) or pass --published")
			}
			return runOrgPolicyDecide(cmd, *configPath, req)
		},
	}
	switch action {
	case "accept":
		c.Use = "accept [<family>]"
		c.Short = "Accept a policy family on this machine (--enforce also allows enforce mode)"
		c.Flags().BoolVar(&enforce, "enforce", false, "also pre-authorize enforce mode for the family (preauthorize_enforce)")
		c.Flags().BoolVar(&published, "published", false,
			"accept, with enforcement, every family your organization publishes, now and later (a team organization's one-time answer)")
	default:
		c.Use = "decline [<family>]"
		c.Short = "Decline a policy family on this machine (removes it from both lists; never re-added automatically)"
		c.Flags().BoolVar(&published, "published", false,
			"accept nothing automatically from now on (families already accepted stay unless --remove-accepted)")
		c.Flags().BoolVar(&removeAccepted, "remove-accepted", false,
			"with --published, also remove the families this machine accepted automatically for this enrolment")
	}
	return c
}

// policyFamilyEnvFor opens what the shared functions need for a CLI run.
func policyFamilyEnvFor(ctx context.Context, configPath string) (policyFamilyEnv, func(), error) {
	cfgPath, err := config.ResolveGlobalPath(configPath)
	if err != nil {
		return policyFamilyEnv{}, nil, fmt.Errorf("resolve config path: %w", err)
	}
	b, err := buildOrgBundle(ctx, configPath)
	if err != nil {
		return policyFamilyEnv{}, nil, err
	}
	return policyFamilyEnv{
		CfgPath: cfgPath, Cfg: b.cfg, Store: b.store,
		DaemonRunning: daemonRunningOn(b.cfg.Observer.DBPath),
	}, b.cleanup, nil
}

func runOrgPolicyList(cmd *cobra.Command, configPath string) error {
	env, cleanup, err := policyFamilyEnvFor(cmd.Context(), configPath)
	if err != nil {
		return err
	}
	defer cleanup()
	st, err := buildPolicyFamiliesStatus(cmd.Context(), env)
	if err != nil {
		return err
	}
	printPolicyFamiliesStatus(cmd.OutOrStdout(), st)
	return nil
}

func runOrgPolicyDecide(cmd *cobra.Command, configPath string, req dashapi.PolicyFamilyRequest) error {
	env, cleanup, err := policyFamilyEnvFor(cmd.Context(), configPath)
	if err != nil {
		return err
	}
	defer cleanup()
	res, err := decidePolicyFamily(cmd.Context(), env, req, policyDecidedByOperator)
	if err != nil {
		if errors.Is(err, errPolicyFamilyRequest) {
			return err
		}
		return fmt.Errorf("observer org policy %s: %w", req.Action, err)
	}
	printPolicyFamilyResult(cmd.OutOrStdout(), req, res)
	return nil
}

// printPolicyFamilyResult says what a decide did and when it takes effect.
func printPolicyFamilyResult(out io.Writer, req dashapi.PolicyFamilyRequest, res dashapi.PolicyFamilyResult) {
	switch {
	case req.Published && req.Action == "accept":
		fmt.Fprintln(out, "Recorded: accept every family your organization publishes (now and later), with enforcement for the families your grant's authority governs.")
	case req.Published && req.RemoveAutoAccepted:
		fmt.Fprintln(out, "Recorded: accept nothing automatically, and remove the families accepted automatically for this enrolment.")
	case req.Published:
		fmt.Fprintln(out, "Recorded: accept nothing automatically. Families already accepted stay accepted.")
		if fams := res.Status.AutoAccepted; len(fams) > 0 {
			fmt.Fprintf(out, "Accepted automatically and still accepted: %s. To remove them too:\n", strings.Join(fams, ", "))
			fmt.Fprintln(out, "  observer org policy decline --published --remove-accepted")
		}
	}
	if len(res.Released) > 0 {
		fmt.Fprintf(out, "Removed %s: the enrolment that accepted them automatically has ended.\n", strings.Join(res.Released, ", "))
	}
	if res.Changed {
		fmt.Fprintf(out, "Updated [org_client.policy] in %s for: %s\n", res.Status.ConfigPath, strings.Join(res.Families, ", "))
		if res.AppliesLive {
			fmt.Fprintln(out, "The running daemon re-reads these lists within a few seconds and fetches the policy again; no restart is needed.")
		} else {
			fmt.Fprintln(out, "No daemon is running on this machine's database; this applies when you run `observer start`.")
		}
	} else if !req.Published {
		fmt.Fprintf(out, "%s already says this; nothing changed.\n", res.Status.ConfigPath)
	}
	fmt.Fprintln(out)
	printPolicyFamiliesStatus(out, res.Status)
}

// policyClassLines words the node's class (a closed table; one row per
// policyaccept.NodeClass).
var policyClassLines = map[policyaccept.NodeClass]string{
	policyaccept.ClassUnenrolled: "Not enrolled: no organization publishes policy to this machine. These lists are yours alone.",
	policyaccept.ClassIndividual: "Individual enrolment: nothing is accepted automatically; these lists are yours alone.",
	policyaccept.ClassManagedNoConsent: "This machine has not accepted your organization's governance grant, so nothing is accepted automatically. " +
		"Re-run `observer enroll` to accept it, or decide per family below.",
	policyaccept.ClassOwner: "Your own organization (you are its only admin and developer, as its signed grant states): every family it " +
		"publishes is accepted here automatically, with enforcement for the families your grant's authority governs. " +
		"`observer org policy decline <family>` opts one out; `decline --published` turns this off.",
	policyaccept.ClassTeam: "Team organization: you decide what this machine accepts.",
}

// policyTeamLines words a team node's one-time answer.
var policyTeamLines = map[policyaccept.TeamChoice]string{
	policyaccept.TeamUndecided: "Not answered yet: `observer org policy accept --published` accepts, with enforcement, every family your " +
		"organization publishes (now and later); `observer org policy decline --published` accepts none automatically.",
	policyaccept.TeamAcceptPublished: "You answered: accept, with enforcement, every family your organization publishes.",
	policyaccept.TeamDeclined:        "You answered: accept nothing automatically (per-family decisions below still apply).",
}

// policyOwnerDisclosureLines is the one-time disclosure for an owner node
// that was never told (an enrolment surface that did not say so, or a
// machine raised to the owner class after an upgrade). Nothing is accepted
// until it is answered.
var policyOwnerDisclosureLines = []string{
	"New: your organization's signed grant says it is your own (you are its only admin and developer).",
	"This machine can accept every policy family it publishes automatically, with enforcement for the",
	"families your grant's authority governs. Nothing is accepted until you answer:",
	"  observer org policy accept --published    (turn it on)",
	"  observer org policy decline --published   (keep deciding per family)",
}

// policyRecordErrorLines words an unreadable decision record.
func policyRecordErrorLines(st dashapi.PolicyFamiliesStatus) []string {
	if st.RecordError == "" {
		return nil
	}
	return []string{
		"The policy family record cannot be read, so nothing is accepted automatically and no decision can be recorded:",
		"  " + st.RecordError,
		"  Run `" + st.RepairCommand + "` to set it aside (the declines it held must be made again).",
	}
}

// policyStateWords words policyaccept.State.
var policyStateWords = map[string]string{
	string(policyaccept.StateEnforced):    "accepted, enforce allowed",
	string(policyaccept.StateAccepted):    "accepted (enforce-mode policy installs inert)",
	string(policyaccept.StateDeclined):    "declined",
	string(policyaccept.StateNotAccepted): "not accepted",
}

// policyPendingWords words policyaccept.Action for a status row.
var policyPendingWords = map[string]string{
	string(policyaccept.ActionAcceptEnforce): "accepted at the next delivery",
	string(policyaccept.ActionAccept):        "accepted at the next delivery (enforce not authorized by your grant)",
	string(policyaccept.ActionAsk):           "waiting for your answer",
}

// printPolicyFamiliesStatus renders the status for the CLI.
func printPolicyFamiliesStatus(out io.Writer, st dashapi.PolicyFamiliesStatus) {
	if st.OrgName != "" {
		fmt.Fprintf(out, "Policy families for %s\n", st.OrgName)
	} else {
		fmt.Fprintln(out, "Policy families")
	}
	fmt.Fprintln(out, "  "+policyClassLines[policyaccept.NodeClass(st.Class)])
	if st.Class == string(policyaccept.ClassTeam) {
		fmt.Fprintln(out, "  "+policyTeamLines[policyaccept.TeamChoice(st.TeamChoice)])
	}
	if st.Class == string(policyaccept.ClassOwner) && st.TeamChoice == string(policyaccept.TeamDeclined) {
		fmt.Fprintln(out, "  "+policyTeamLines[policyaccept.TeamDeclined])
	}
	if st.OwnerDisclosure {
		for _, l := range policyOwnerDisclosureLines {
			fmt.Fprintln(out, "  "+l)
		}
	}
	for _, l := range policyRecordErrorLines(st) {
		fmt.Fprintln(out, "  "+l)
	}
	if !st.PublishedKnown && st.Class != string(policyaccept.ClassUnenrolled) {
		fmt.Fprintln(out, "  What your organization publishes is recorded by the running daemon at its next policy poll.")
	}
	fmt.Fprintf(out, "\n  %-26s %-10s %-46s %s\n", "FAMILY", "PUBLISHED", "ON THIS MACHINE", "DECIDED BY")
	for _, r := range st.Families {
		pub := "-"
		if r.Published {
			pub = "yes"
			if r.PublishedVersion > 0 {
				pub = fmt.Sprintf("v%d", r.PublishedVersion)
			}
		}
		state := policyStateWords[r.State]
		if w := policyPendingWords[r.Pending]; w != "" {
			state += "; " + w
		}
		by := r.DecidedBy
		if by == "" {
			by = "-"
		}
		fmt.Fprintf(out, "  %-26s %-10s %-46s %s\n", r.Family, pub, state, by)
	}
	if lines := policyFamilyRemedyLines(st); len(lines) > 0 {
		fmt.Fprintln(out)
		for _, l := range lines {
			fmt.Fprintln(out, l)
		}
	}
}

// policyFamilyRemedyLines is the exact remedy for each published family this
// machine has not accepted and has not declined: the command, or the two
// config lines to add.
func policyFamilyRemedyLines(st dashapi.PolicyFamiliesStatus) []string {
	var out []string
	for _, r := range st.Families {
		if !r.Published || (r.State != string(policyaccept.StateNotAccepted) && r.State != string(policyaccept.StateAccepted)) {
			continue
		}
		if r.Pending == string(policyaccept.ActionAcceptEnforce) || r.Pending == string(policyaccept.ActionAccept) {
			continue
		}
		if len(out) == 0 {
			out = append(out, "  To run what your organization publishes:")
		}
		out = append(out,
			fmt.Sprintf("    observer org policy accept %s --enforce", r.Family),
			fmt.Sprintf("      (or in %s, under [org_client.policy], add %q to %s and to %s)", st.ConfigPath, r.Family, r.AcceptKey, r.PreauthKey))
	}
	return out
}

// orgStatusPolicyLines is the short `observer org status` disclosure: the
// node's class and, for each published family not running here, the one
// command that fixes it. Empty for an unenrolled node.
func orgStatusPolicyLines(st dashapi.PolicyFamiliesStatus) []string {
	if st.Class == string(policyaccept.ClassUnenrolled) {
		return nil
	}
	out := []string{"Policy families:  " + policyClassLines[policyaccept.NodeClass(st.Class)]}
	if st.Class == string(policyaccept.ClassTeam) {
		out = append(out, "                  "+policyTeamLines[policyaccept.TeamChoice(st.TeamChoice)])
	}
	// The one-time owner disclosure (review nit 8): shown until answered.
	if st.OwnerDisclosure {
		for _, l := range policyOwnerDisclosureLines {
			out = append(out, "                  "+l)
		}
	}
	for _, l := range policyRecordErrorLines(st) {
		out = append(out, "                  "+l)
	}
	var accepted []string
	for _, r := range st.Families {
		if r.State == string(policyaccept.StateEnforced) || r.State == string(policyaccept.StateAccepted) {
			accepted = append(accepted, r.Family)
		}
	}
	if len(accepted) > 0 {
		out = append(out, "                  accepted here: "+strings.Join(accepted, ", "))
	}
	for _, l := range policyFamilyRemedyLines(st) {
		out = append(out, "                "+l)
	}
	out = append(out, "                  `observer org policy list` shows every family.")
	return out
}

// askPolicyFamiliesAtEnrol is the team organization's one question at
// enrolment, asked right after an accepted managed grant, the way the grant
// itself is asked: a TTY gets y/N, --accept-policy-families answers yes for a
// script, and with neither nothing is recorded (the question stays open in
// `observer org status`, never silently answered). An organization of one is
// not asked: its policy is accepted automatically, and the line says so.
func askPolicyFamiliesAtEnrol(cmd *cobra.Command, env policyFamilyEnv, gOut grantOutcome, acceptFlag bool) {
	if !gOut.Accepted || !gOut.Managed {
		return
	}
	out := cmd.OutOrStdout()
	node, err := loadPolicyFamilyNode(cmd.Context(), env.Store, env.now())
	if err != nil || !node.HasIdentity {
		return
	}
	switch node.Class {
	case policyaccept.ClassOwner:
		fmt.Fprintln(out, "\nThis is your own organization (its signed grant says so): the policies it publishes are accepted on this")
		fmt.Fprintln(out, "  machine automatically, with enforcement for the families your grant's authority governs.")
		fmt.Fprintln(out, "  `observer org policy list` shows them; `observer org policy decline <family>` opts one out.")
		// Printed here, so it is not shown again as the one-time disclosure.
		if err := recordOwnerDisclosure(cmd.Context(), env); err != nil {
			fmt.Fprintf(out, "Warn: could not record that you were told (%v); `observer org status` will ask once.\n", err)
		}
		return
	case policyaccept.ClassTeam:
	default:
		return
	}
	fmt.Fprintln(out, "\nYour organization may also publish signed policy for families your grant does not cover")
	fmt.Fprintln(out, "  (for example input admission). This machine installs a family only if you accept it.")
	answer := false
	switch {
	case acceptFlag:
		answer = true
		fmt.Fprintln(out, "Accepted via --accept-policy-families.")
	case isInteractiveTerminal(cmd):
		ok, perr := promptYesNo(cmd, "Accept, with enforcement, every policy family your organization publishes? [y/N]: ")
		if perr != nil {
			return
		}
		answer = ok
	default:
		fmt.Fprintln(out, "Not answered: this is not an interactive terminal and --accept-policy-families was not passed.")
		fmt.Fprintln(out, "  Answer later with `observer org policy accept --published` or `observer org policy decline --published`.")
		return
	}
	action := "decline"
	if answer {
		action = "accept"
	}
	if _, err := decidePolicyFamily(cmd.Context(), env, dashapi.PolicyFamilyRequest{Action: action, Published: true}, policyDecidedByEnrolment); err != nil {
		fmt.Fprintf(out, "Warn: could not record your answer: %v\n", err)
		return
	}
	if answer {
		fmt.Fprintln(out, "Recorded. Families it publishes are accepted as they arrive; `observer org policy list` shows them.")
	} else {
		fmt.Fprintln(out, "Recorded: nothing is accepted automatically. `observer org policy accept <family>` accepts one.")
	}
}
