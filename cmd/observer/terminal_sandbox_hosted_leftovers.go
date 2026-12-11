//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/integration"
	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/termsvc"
	"github.com/marmutapp/superbased-observer/internal/workspace"
)

// terminal_sandbox_hosted_leftovers.go holds the user actions of the hosted
// rows (lane SBX-P7): consent (agree, revoke), credentials (connect,
// disconnect), the leftover-box list and its delete, E2B re-adoption, and
// the dashboard routes the Hosted sandboxes panel calls. Each vendor call
// here follows an explicit user action (a command, or a Local dashboard
// action with the confirm token), never a page view (invariant I6).

func init() { sandboxSubcommands = append(sandboxSubcommands, newSandboxHostedCmd) }

// hostedCLIConfig loads the effective [terminal.sandbox] block.
func hostedCLIConfig(ctx context.Context, cfgPath string) (config.TerminalSandboxConfig, error) {
	cfg, gov, err := config.LoadGovernance(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		return config.TerminalSandboxConfig{}, fmt.Errorf("load config: %w", err)
	}
	return cliEffectiveSandboxConfig(ctx, cfg, gov.PinsInForce), nil
}

// hostedObserverDir is the observer directory.
func hostedObserverDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".observer")
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	return dir, nil
}

// hostedActive reports whether a hosted driver's component is selected on
// this node (a variable so tests set it). While none is, the hosted routes
// answer 404 and the `observer sandbox hosted` verbs refuse (the SBX-P7
// merge's audit finding 5).
var hostedActive = func(_ context.Context, cfgPath string) bool {
	cfg, _, err := config.LoadGovernance(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		return false
	}
	return hostedAnyActive(cfg)
}

// hostedAnyActive reports whether any registered hosted driver's component
// is selected under cfg (the opt-in rule, sandboxDriverSelected).
func hostedAnyActive(cfg config.Config) bool {
	snap := componentSnapshotForConfig(cfg)
	for _, reg := range hostedVendorRegs {
		if reg.component != "" && sandboxDriverSelected(snap, reg.component) {
			return true
		}
	}
	return false
}

// errHostedNotActive is the verbs' refusal while no hosted driver is active.
func errHostedNotActive() error {
	comps := make([]string, 0, len(hostedVendorRegs))
	for _, reg := range hostedVendorRegs {
		if reg.component != "" {
			comps = append(comps, reg.component)
		}
	}
	sort.Strings(comps)
	return fmt.Errorf("hosted sandboxes are not active on this node: select %s in Settings > Components (or [components] add) to use these commands", strings.Join(comps, ", "))
}

// hostedVendorArg resolves a provider argument.
func hostedVendorArg(id string) (sandboxremote.Vendor, error) {
	v, ok := sandboxremote.VendorFor(id)
	if !ok {
		return v, fmt.Errorf("unknown provider %q (one of %s)", id, strings.Join(sandboxremote.VendorIDs(), ", "))
	}
	if _, ok := hostedVendorRegs[id]; !ok {
		return v, fmt.Errorf("the %s driver is not in this build", id)
	}
	return v, nil
}

// errHostedMinted refuses a stored-credential verb for a vendor whose every
// call carries a token minted per run (Vendor.MintedCredential, lane G4 fix
// round 1, A7): there is nothing to connect, disconnect or adopt.
func errHostedMinted(v sandboxremote.Vendor) error {
	return fmt.Errorf("%s has no stored credential and no reattach: every call carries a short-lived token your organization mints for the run; sign in with `observer sandbox org-shell login`", v.Name)
}

// hostedStoredVendorArg is hostedVendorArg for the verbs that store,
// remove or use a stored credential.
func hostedStoredVendorArg(id string) (sandboxremote.Vendor, error) {
	v, err := hostedVendorArg(id)
	if err == nil && v.MintedCredential {
		return v, errHostedMinted(v)
	}
	if reg, ok := hostedVendorRegs[id]; err == nil && ok && reg.credential != nil {
		// A row that keeps its own sign-in (SandHold) is connected and
		// disconnected by its own commands, never through the shared store.
		return v, fmt.Errorf("%s keeps its own sign-in: %s; `observer sandbox disconnect` revokes it", v.Name, hostedConnectHow(v))
	}
	return v, err
}

// hostedVendorDailyQuota is the registered vendor's own per-member daily
// quota (hostedVendorReg.dailyQuota), 0 when the vendor publishes none or
// its driver is not in this build.
func hostedVendorDailyQuota(id string, c config.TerminalSandboxHostedConfig) int {
	if reg, ok := hostedVendorRegs[id]; ok && reg.dailyQuota != nil {
		return reg.dailyQuota(c)
	}
	return 0
}

// hostedApplyOrgQuota adds the organization's own daily quota under the
// machine's spend cap, for a row whose endpoint only an organization
// publishes (the vendor capability OrgEndpoint), in the one wording the
// org's approve page uses (sandboxvocab.OrgDailyBoxMinutesPhrase), so the
// two screens name the same quantity the same way. A body that names no
// quota adds nothing. The line is shown, not bound: the org enforces it.
func hostedApplyOrgQuota(scr *sandboxremote.ConsentScreen, v sandboxremote.Vendor, perMember int) {
	if !v.OrgEndpoint || perMember <= 0 {
		return
	}
	line := sandboxremote.ConsentLine{Label: "Organization quota", Value: vocab.OrgDailyBoxMinutesPhrase(perMember) + "; it applies as well as this machine's cap"}
	for i := range scr.Lines {
		if scr.Lines[i].Label == "Spend cap" {
			scr.Lines = slices.Insert(scr.Lines, i+1, line)
			return
		}
	}
	scr.Lines = append(scr.Lines, line)
}

// hostedConsentFor computes the consent facts and screen for provider over
// a workspace root under cfg. A cloneURL (a clone-remote launch) scopes the
// consent to that box-side clone instead of the root's upload, through the
// launch's own delivery check and scope key, so the recorded consent is
// exactly the one the launch asks for (FX3 item 3, F-L6P4-1).
//
// cloneWhere is the launch's own clone location ("" takes the config;
// decision SBXD-5): the agreement is for the place the launch's own
// decision picks (a box-side clone, or a clone made here and uploaded),
// and the screen says which and why.
func hostedConsentFor(ctx context.Context, cfg config.TerminalSandboxConfig, observerDir string, v sandboxremote.Vendor, root, cloneURL, cloneWhere string) (sandboxremote.ConsentScreen, error) {
	pc := hostedVendorConfig(cfg.Hosted, v.ID)
	region, endpoint, ok := hostedResolve(v, pc)
	if !ok {
		return sandboxremote.ConsentScreen{}, fmt.Errorf("%s: %s", verdictHostedRegionUnknown, hostedResolveRefusal(v, pc))
	}
	prof, err := sandbox.ResolveEgress(cfg.Egress)
	if err != nil {
		return sandboxremote.ConsentScreen{}, err
	}
	tier := vocab.Tier(prof.Mode)
	if !hostedRow(v.ID).OffersTier(tier) {
		return sandboxremote.ConsentScreen{}, fmt.Errorf("%s has no %s tier; set [terminal.sandbox].egress to internet, proxy_only or none", v.Name, tier)
	}
	d := &hostedDriver{cfg: cfg.Hosted, vendor: v, r: &sandboxRuntime{cfg: cfg, observerDir: observerDir}, reg: hostedVendorRegs[v.ID], now: time.Now}
	var m sandboxremote.Manifest
	var del hostedDelivery
	if cloneURL != "" {
		del, err = hostedSourceDelivery(ctx, v, termsvc.PrepareRequest{WorkspaceSource: string(workspace.SourceCloneRemote), WorkspaceRemote: cloneURL, WorkspaceCloneWhere: cloneWhere, ProjectRoot: root}, tier, cfg)
		if err != nil {
			return sandboxremote.ConsentScreen{}, err
		}
		if del.Delivery != workspace.DeliveryRemoteClone && !del.HomeClone {
			return sandboxremote.ConsentScreen{}, fmt.Errorf("%s has no clone of a remote URL", v.Name)
		}
		m = sandboxremote.Manifest{Root: root, ScopeKey: hostedCloneScope(del)}
	} else if m, err = d.manifest(ctx, root); err != nil {
		return sandboxremote.ConsentScreen{}, err
	}
	capture := hostedConsentCapture(v.ID, tier, vocab.KeyCustody(cfg.Hosted.KeyCustody))
	f := sandboxremote.ConsentFacts{
		Provider: v.ID, Endpoint: endpoint, Region: region, Custody: hostedConsentCustody(cfg.Hosted),
		Tier: string(tier), Capture: capture, ScopeKey: m.ScopeKey, BoxBinary: hostedBoxBinaryLabel(pc),
		MemoryImages:  cfg.Hosted.MemoryImages,
		PrivateRanges: hostedPrivateRangesFact(v, cfg.Hosted, tier),
	}
	caps := d.spendCaps()
	hostedApplyCapFacts(&f, caps)
	f.InBoxKeys, f.ToolKeys, f.LoginSeed = hostedConsentKeyFactsNow(ctx, cfg.Hosted, hostedRowRefusesInBox(hostedRow(v.ID)))
	scr := sandboxremote.BuildConsentScreen(v, f, m, v.EstimateCost(caps.LifeMinutes))
	hostedApplyOrgQuota(&scr, v, hostedVendorDailyQuota(v.ID, cfg.Hosted))
	hostedApplyHookConsent(&scr, cfg.Hosted)
	if cloneURL != "" {
		hostedApplyCloneWhere(&scr, v, del)
	}
	hostedApplyCredConsent(ctx, &scr, v.Name, capture)
	return scr, nil
}

func newSandboxHostedCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hosted",
		Short: "Hosted sandboxes (E2B, Modal, Vercel; beta): consent, credentials, leftover boxes",
		PersistentPreRunE: func(c *cobra.Command, _ []string) error {
			// cobra runs this instead of root's pre-run, so the crossmount
			// isolation step runs here too (LEFT2 audit S5).
			applyCrossmountIsolation(c)
			// The bare group only prints its help, whatever components are
			// active (WINFIX4 audit, TestEveryCommandGroupRejectsUnknownSubcommand
			// on Windows: it refused as not active instead).
			if c.Name() == "hosted" && c.HasSubCommands() {
				return nil
			}
			cfgPath := ""
			if f := c.Flags().Lookup("config"); f != nil {
				cfgPath = f.Value.String()
			}
			if !hostedActive(c.Context(), cfgPath) {
				return errHostedNotActive()
			}
			return nil
		},
	}
	cmd.AddCommand(newHostedConsentCmd(), newHostedConnectCmd(), newHostedDisconnectCmd(), newHostedLeftoversCmd(), newHostedDeleteCmd(), newHostedAdoptCmd(), newHostedStatusCmd(), newHostedRouteCmd())
	return cmd
}

// newHostedStatusCmd is `observer sandbox hosted status`: the runs still
// on record and every kept line saying why a run's staged diff did not come
// home (the record that held it is removed once the box is confirmed gone,
// P-094 residual).
func newHostedStatusCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the hosted runs still on record and why any run's changes were not saved home",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			obs, err := hostedObserverDir()
			if err != nil {
				return err
			}
			renderHostedStatus(cmd.OutOrStdout(), hostedLoadRecords(obs), hostedLoadDiffErrors(obs))
			renderHostedRelayLogs(cmd.OutOrStdout(), hostedKeptRelayLogs(obs))
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "config file")
	return cmd
}

// newHostedRouteCmd is `observer sandbox hosted route`: the model route a
// launch of a tool on a row takes, and why the gateway route is or is not
// available (SandHold phase 3). --ask-org asks the organization's server
// for its answer over the enrolment (no box, no key).
func newHostedRouteCmd() *cobra.Command {
	var cfgPath, provider, tool string
	var askOrg, asJSON bool
	cmd := &cobra.Command{
		Use:   "route",
		Short: "Show a hosted launch's model route (relay, direct or gateway) and why the gateway route is unavailable",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := hostedCLIConfig(cmd.Context(), cfgPath)
			if err != nil {
				return err
			}
			obs, err := hostedObserverDir()
			if err != nil {
				return err
			}
			v, err := hostedVendorArg(provider)
			if err != nil {
				return err
			}
			if _, ok := integration.For(tool); !ok {
				return fmt.Errorf("unknown tool %q", tool)
			}
			view := hostedRouteFor(cmd.Context(), cfg, obs, v, tool, askOrg)
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(view)
			}
			renderHostedRoute(cmd.OutOrStdout(), view)
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "config file")
	cmd.Flags().StringVar(&provider, "provider", sandboxremote.VendorSandHold, "hosted row")
	cmd.Flags().StringVar(&tool, "tool", "claude-code", "agent tool")
	cmd.Flags().BoolVar(&askOrg, "ask-org", false, "ask your organization's server whether the gateway route is on for you")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// renderHostedStatus prints the records still held and the kept diff
// errors, newest last.
func renderHostedStatus(out io.Writer, recs []sandboxremote.Record, diffErrs []sandboxremote.DiffErrorLine) {
	if len(recs) == 0 {
		fmt.Fprintln(out, "Hosted runs on record: none")
	} else {
		fmt.Fprintf(out, "Hosted runs on record: %d (see `observer sandbox hosted leftovers`)\n", len(recs))
		for _, r := range recs {
			if r.DiffError != "" {
				fmt.Fprintf(out, "  %s (%s): changes not saved home: %s\n", r.RunID, r.Provider, r.DiffError)
			}
			if route := r.Extra[hostedRecordModelRoute]; route != "" {
				fmt.Fprintf(out, "  %s (%s): model route %s (gateway key %s, revoked when the run ends)\n", r.RunID, r.Provider, route, r.Extra[hostedRecordGatewayKey])
			}
		}
	}
	if len(diffErrs) == 0 {
		return
	}
	fmt.Fprintln(out, "Runs whose changes were not saved home (kept after the box was deleted):")
	for _, l := range diffErrs {
		fmt.Fprintf(out, "  %s %s (%s): %s\n", l.At.Format(time.RFC3339), l.RunID, l.Provider, l.Error)
	}
}

// renderHostedRelayLogs lists the kept relay logs, newest first (lane
// SBX-UPD, finding H1): why each relay stream closed, kept after the box is
// deleted.
func renderHostedRelayLogs(out io.Writer, logs []keptHostedRelayLog) {
	if len(logs) == 0 {
		return
	}
	fmt.Fprintln(out, "Kept relay logs (why each relay stream closed; kept after the box is deleted):")
	for i, l := range logs {
		if i == 5 {
			fmt.Fprintf(out, "  and %d older\n", len(logs)-5)
			break
		}
		fmt.Fprintf(out, "  %s %s: %s\n", l.At.UTC().Format(time.RFC3339), l.RunID, l.Path)
	}
}

func newHostedConsentCmd() *cobra.Command {
	var (
		cfgPath, workspace, cloneURL, cloneWhere string
		yes, revoke                              bool
	)
	cmd := &cobra.Command{
		Use:   "consent <provider>",
		Short: "Show what leaves this machine for a provider and record your agreement",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := hostedVendorArg(args[0])
			if err != nil {
				return err
			}
			obs, err := hostedObserverDir()
			if err != nil {
				return err
			}
			if revoke {
				if err := hostedRevokeConsent(obs, v.ID); err != nil {
					return err
				}
				hostedConsentTellDaemon(cmd.Context(), cmd.OutOrStdout(), cfgPath, v.ID)
				return nil
			}
			cfg, err := hostedCLIConfig(cmd.Context(), cfgPath)
			if err != nil {
				return err
			}
			if workspace == "" {
				workspace, _ = os.Getwd()
			}
			if abs, err := filepath.Abs(workspace); err == nil {
				workspace = abs
			}
			scr, err := hostedConsentFor(cmd.Context(), cfg, obs, v, workspace, cloneURL, cloneWhere)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			for _, l := range scr.Lines {
				fmt.Fprintf(out, "%-20s %s\n", l.Label+":", l.Value)
			}
			if len(scr.Uploaded) > 0 {
				fmt.Fprintln(out, "Sent to the box:")
				for _, p := range scr.Uploaded {
					fmt.Fprintf(out, "  %s\n", p)
				}
				if scr.UploadedMore > 0 {
					fmt.Fprintf(out, "  and %d more\n", scr.UploadedMore)
				}
			}
			if len(scr.Excluded) > 0 {
				fmt.Fprintln(out, "Kept on this machine:")
				for _, e := range scr.Excluded {
					fmt.Fprintf(out, "  %s (%s)\n", e.Path, e.Reason)
				}
			}
			if !yes {
				fmt.Fprint(out, "Type yes to agree: ")
				line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				if strings.TrimSpace(line) != "yes" {
					return errors.New("not agreed; nothing recorded")
				}
			}
			if err := hostedSaveConsent(obs, sandboxremote.NewConsent(scr.Facts, time.Now().UTC().Format(time.RFC3339))); err != nil {
				return err
			}
			fmt.Fprintf(out, "Agreed for %s in %s.\n", v.Name, workspace)
			hostedConsentTellDaemon(cmd.Context(), out, cfgPath, v.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "config file")
	cmd.Flags().StringVar(&workspace, "workspace", "", "the workspace root to upload (default: the current directory)")
	cmd.Flags().StringVar(&cloneURL, "clone-url", "", "record the consent for a clone-remote launch of this repository URL, exactly as the launch passes it (the box clones it, or this machine clones it and uploads its tracked files, as --clone-where and [terminal.sandbox.hosted].clone_where decide)")
	cmd.Flags().StringVar(&cloneWhere, "clone-where", "", "with --clone-url: where the launch clones (auto, box or home; default: [terminal.sandbox.hosted].clone_where)")
	cmd.Flags().BoolVar(&yes, "yes", false, "agree without the prompt (after reading the screen)")
	cmd.Flags().BoolVar(&revoke, "revoke", false, "remove the recorded agreement")
	return cmd
}

// hostedConsentTellDaemon asks the running daemon to read the consent
// record again now (the setup apply route drops its cached probe), so New
// Terminal offers the row at once instead of after the probe's TTL (the
// fresh-machine run 2026-12-02). It says something only when the daemon did
// not confirm.
func hostedConsentTellDaemon(ctx context.Context, out io.Writer, cfgPath, provider string) {
	if note := sandboxLiveApplyNotes[hostedConsentApply(cfgPath)(ctx, provider)]; note != "" {
		fmt.Fprintln(out, note)
	}
}

// hostedConsentApply is the daemon apply a CLI consent uses (a seam for tests).
var hostedConsentApply = func(cfgPath string) func(ctx context.Context, backend string) string {
	return sandboxLiveApplyFor("cli", cfgPath)
}

func newHostedConnectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "connect <provider>",
		Short: "Store a provider credential in the OS keychain, bound to the configured region's endpoint (read from stdin)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := hostedStoredVendorArg(args[0])
			if err != nil {
				return err
			}
			cfg, err := hostedCLIConfig(cmd.Context(), "")
			if err != nil {
				return err
			}
			pc := hostedVendorConfig(cfg.Hosted, v.ID)
			_, endpoint, ok := hostedResolve(v, pc)
			if !ok {
				return errors.New("the configured region is unknown")
			}
			obs, err := hostedObserverDir()
			if err != nil {
				return err
			}
			fields := map[string]string{}
			r := bufio.NewReader(cmd.InOrStdin())
			for _, n := range v.EnvCredential {
				fmt.Fprintf(cmd.ErrOrStderr(), "%s: ", n)
				line, _ := r.ReadString('\n')
				fields[n] = strings.TrimSpace(line)
			}
			// Bound to the endpoint and, for a pinned one, its server key
			// (SBX-GOV-4).
			if err := hostedConnectCredential(obs, v, fields, endpoint, pc.EndpointSPKISHA256); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s credential stored, bound to %s\n", v.Name, endpoint)
			return nil
		},
	}
}

func newHostedDisconnectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "disconnect <provider>",
		Short: "Remove a stored provider credential",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			v, err := hostedStoredVendorArg(args[0])
			if err != nil {
				return err
			}
			obs, err := hostedObserverDir()
			if err != nil {
				return err
			}
			return hostedDisconnectCredential(obs, v)
		},
	}
}

func newHostedLeftoversCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "leftovers",
		Short: "List hosted boxes from earlier runs that may still be running (no provider is called)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			obs, err := hostedObserverDir()
			if err != nil {
				return err
			}
			recs := hostedLoadRecords(obs)
			list := sandboxremote.Leftovers(recs, hostedLiveRuns(obs, recs), time.Now())
			if len(list) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "no leftover hosted boxes")
				return nil
			}
			for _, l := range list {
				fmt.Fprintf(cmd.OutOrStdout(), "%s  %s  %s  box %s  age %s  stops by itself in %s  (%s)\n", l.RunID, l.Provider, l.State,
					orText(l.VendorID, "-"), time.Duration(l.AgeSeconds)*time.Second, time.Duration(l.ExpiresInSeconds)*time.Second, l.Action)
				if l.Adoptable {
					fmt.Fprintf(cmd.OutOrStdout(), "    the box still holds its agent: re-attach with `observer sandbox hosted adopt %s`\n", l.RunID)
				}
			}
			return nil
		},
	}
}

func newHostedDeleteCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "delete <run id>",
		Short: "Delete a leftover hosted box (calls the provider) and confirm it is gone",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			obs, err := hostedObserverDir()
			if err != nil {
				return err
			}
			return hostedDeleteRun(cmd.Context(), obs, args[0], force, cmd.OutOrStdout())
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "also delete a run that is still live in its terminal: stops its helper (which ends the agent in the box), then deletes the box")
	return cmd
}

// hostedFindRecord returns one run's teardown record.
func hostedFindRecord(observerDir, runID string) (sandboxremote.Record, error) {
	for _, r := range hostedLoadRecords(observerDir) {
		if r.RunID == runID {
			return r, nil
		}
	}
	return sandboxremote.Record{}, fmt.Errorf("no hosted box record for run %s", runID)
}

// hostedClientFor builds the vendor client for a record, its credential
// bound to the record's endpoint. Only user actions reach it.
func hostedClientFor(observerDir string, rec sandboxremote.Record) (sandboxremote.Client, sandboxremote.Credential, error) {
	v, err := hostedVendorArg(rec.Provider)
	if err != nil {
		return nil, sandboxremote.Credential{}, err
	}
	cred, err := hostedResolveCredential(observerDir, v)
	if err != nil {
		return nil, cred, err
	}
	if err := sandboxremote.CheckBinding(cred, v, rec.Endpoint); err != nil {
		return nil, cred, err
	}
	c, err := hostedVendorRegs[rec.Provider].newClient(cred, rec.Endpoint)
	return c, cred, err
}

// hostedHelperPIDKey is the record's Extra key for the helper's local pid.
const hostedHelperPIDKey = "helper_pid"

// hostedRunLiveChecks are the other owners of hosted records, each saying
// whether one of its records is live (the SDK sandbox facility: an app's
// box whose daemon still runs). A live record is not a leftover.
var hostedRunLiveChecks []func(observerDir string, rec sandboxremote.Record) bool

// hostedOwnerLive reports whether another owner holds rec live.
func hostedOwnerLive(observerDir string, rec sandboxremote.Record) bool {
	for _, live := range hostedRunLiveChecks {
		if live(observerDir, rec) {
			return true
		}
	}
	return false
}

// hostedLiveRuns are the runs whose helper still runs on this machine (live
// in a terminal) or whose other owner holds them live: not leftovers.
func hostedLiveRuns(observerDir string, recs []sandboxremote.Record) map[string]bool {
	live := map[string]bool{}
	for _, r := range recs {
		if hostedHelperAlive(r.Extra[hostedHelperPIDKey]) || hostedOwnerLive(observerDir, r) {
			live[r.RunID] = true
		}
	}
	return live
}

// hostedLeftoverList is the leftover list the panel and the CLI show.
func hostedLeftoverList(observerDir string) []sandboxremote.Leftover {
	recs := hostedLoadRecords(observerDir)
	return sandboxremote.Leftovers(recs, hostedLiveRuns(observerDir, recs), time.Now())
}

// errHostedRunLive refuses a delete or adopt of a run still live in its
// terminal.
func errHostedRunLive(runID string) error {
	return fmt.Errorf("run %s is still live in its terminal on this machine; end it there (its teardown deletes the box)", runID)
}

// hostedDeleteLeftover deletes a leftover box (finding a lost create by its
// label first) and removes the record once the vendor confirms. A run whose
// helper still runs is refused (the dashboard's delete never forces).
func hostedDeleteLeftover(ctx context.Context, observerDir, runID string) error {
	return hostedDeleteRun(ctx, observerDir, runID, false, io.Discard)
}

// hostedDeleteRun is the delete with the CLI's --force: a run still live in
// its terminal is refused unless forced, and a forced delete says what it
// stops (the helper, so the agent in the box) before it stops it.
func hostedDeleteRun(ctx context.Context, observerDir, runID string, force bool, out io.Writer) error {
	rec, err := hostedFindRecord(observerDir, runID)
	if err != nil {
		return err
	}
	if pid := rec.Extra[hostedHelperPIDKey]; hostedHelperAlive(pid) {
		if !force {
			return fmt.Errorf("%w; `observer sandbox hosted delete --force %s` stops its helper (which ends the agent in the box) and deletes the box", errHostedRunLive(runID), runID)
		}
		fmt.Fprintf(out, "--force: stopping the live helper of run %s (pid %s): this ends the agent in its %s box; the helper's teardown pulls the transcripts, saves the diff and deletes the box\n", runID, pid, rec.Provider)
		if serr := hostedStopHelper(pid); serr != nil {
			fmt.Fprintf(out, "the helper did not stop cleanly (%v); deleting the box from here\n", serr)
		}
		if rec, err = hostedFindRecord(observerDir, runID); err != nil {
			fmt.Fprintf(out, "run %s: the helper's teardown deleted the box\n", runID)
			return nil
		}
	} else if hostedOwnerLive(observerDir, rec) {
		if !force {
			return fmt.Errorf("run %s is an AI app's box the running Observer daemon still holds; it is deleted when the app stops it, when it expires or when the app's token is revoked, and `observer sandbox hosted delete --force %s` deletes it now (the app's next call to it fails)", runID, runID)
		}
		fmt.Fprintf(out, "--force: deleting run %s, an AI app's box the running daemon still holds; the app's next call to it fails\n", runID)
	}
	if v, _ := sandboxremote.VendorFor(rec.Provider); v.MintedCredential {
		// The box is the organization's (held, or collected and deleted by
		// its worker): this machine only hands its record over, never
		// deletes (fix round 1, A5).
		return hostedHandOverRecord(observerDir, rec, out)
	}
	c, cred, err := hostedClientFor(observerDir, rec)
	if err != nil {
		return err
	}
	ids := []string{rec.VendorID}
	if rec.VendorID == "" {
		list, err := c.ListByLabel(ctx, sandboxremote.LabelKey, runID)
		if err != nil {
			return errors.New(sandboxremote.Redact(err.Error(), cred.Secrets()))
		}
		ids = ids[:0]
		for _, b := range list {
			ids = append(ids, b.ID)
		}
	}
	for _, id := range ids {
		if err := hostedDeleteConfirmed(ctx, c, id); err != nil {
			return errors.New(sandboxremote.Redact(err.Error(), cred.Secrets()))
		}
	}
	settled := hostedSettleLeftover(observerDir, rec, time.Now())
	rec.State = sandboxremote.StateGone
	if err := hostedRemoveRecord(observerDir, rec); err != nil {
		return err
	}
	// A gateway-route run's key goes with its box (SandHold phase 3).
	hostedGatewayRevokeLeftover(ctx, rec, out)
	what := "no box carried the run's label"
	if len(ids) > 0 {
		what = fmt.Sprintf("deleted the %s box %s (confirmed by the provider)", rec.Provider, strings.Join(ids, ", "))
	}
	fmt.Fprintf(out, "run %s: %s; %s\n", runID, what, settled)
	return nil
}

// hostedHandOverRecord ends this machine's record of a MintedCredential
// vendor's run without a vendor call: the ledger settles, the record goes,
// and the organization holds, or collects and deletes, the box.
func hostedHandOverRecord(observerDir string, rec sandboxremote.Record, out io.Writer) error {
	settled := hostedSettleLeftover(observerDir, rec, time.Now())
	rec.State, rec.LastError = sandboxremote.StateGone, "handed to the organization"
	if err := hostedRemoveRecord(observerDir, rec); err != nil {
		return err
	}
	fmt.Fprintf(out, "run %s: this machine's record was handed to your organization (its box is held, or collected and deleted by the organization; nothing was deleted from here); %s\n", rec.RunID, settled)
	return nil
}

// hostedSettleLeftoverNote is the ledger note of a leftover settled at its
// planned minutes.
const hostedSettleLeftoverNote = "deleted as a leftover; the box's start is not recorded, so the planned minutes stay charged"

// hostedSettleLeftover settles a deleted leftover's reservation (live run
// 2, finding F-B: it stayed charged at the whole timeout, unsettled): the
// minutes from the launch's recorded intent to now, at most the vendor
// timeout, or, when the record has no start, the planned charge with a
// note. It returns what it did, in words.
func hostedSettleLeftover(observerDir string, rec sandboxremote.Record, now time.Time) string {
	msg := "the spend ledger held no open reservation for the run"
	_ = hostedUpdateLedger(observerDir, now, func(l *sandboxremote.Ledger) error {
		if rec.CreatedAt.IsZero() {
			if m, ok := l.SettlePlanned(rec.RunID, hostedSettleLeftoverNote); ok {
				msg = fmt.Sprintf("settled at the planned %d box-minutes (the box's start is not recorded)", m)
			}
			return nil
		}
		end := now
		if !rec.Deadline.IsZero() && rec.Deadline.Before(end) {
			end = rec.Deadline
		}
		if m, ok := l.Settle(rec.RunID, end.Sub(rec.CreatedAt)); ok {
			msg = fmt.Sprintf("settled %d box-minutes (from the launch to the delete, at most the vendor timeout)", m)
		}
		return nil
	})
	return msg
}

func newHostedAdoptCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "adopt <run id>",
		Short: "Re-attach this terminal to a running hosted box from an earlier run whose helper is gone (the scrollback before it is not replayed)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			obs, err := hostedObserverDir()
			if err != nil {
				return err
			}
			return hostedAdopt(cmd.Context(), obs, args[0], cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
}

// hostedAdoptReopen re-opens and re-keys a re-adopted run's capture relay
// (terminal_sandbox_hosted_adopt_linux.go; off Linux, where no hosted run
// starts, nothing is re-opened). stop closes it; note says what happened.
var hostedAdoptReopen = func(context.Context, string, sandboxremote.Record, sandboxremote.Vendor, sandboxremote.Client, sandboxremote.Credential, io.Writer) (func(), string) {
	return func() {}, "the capture relay is not re-opened on this OS, so checked actions in the box stay blocked"
}

// hostedGuestReattachOn is the one read of a row's GuestReattach flag (a
// variable so the dark path's tests can turn it on; every row holds it false
// until REM-13 is checked live, SBX-UPD audit finding 2).
var hostedGuestReattachOn = func(v sandboxremote.Vendor) bool { return v.GuestReattach }

// hostedAdoptNotice is the line a re-adopted terminal starts with: the
// scrollback is empty (the ring of the dead helper is gone), and what the
// relay re-open did (sandbox plan v2 section 5.5).
func hostedAdoptNotice(runID, vendor, relayNote string) string {
	return fmt.Sprintf("[observer: re-adopted run %s on %s; the terminal's scrollback before now is empty (output from before is not replayed); %s]\r\n", runID, vendor, relayNote)
}

// hostedAdopt re-attaches to a live run's agent whose helper is gone, on a
// row that can: by the agent's recorded pid on a row with native reattach
// (E2B), or through the guest keeper's kept PTY (Modal and Vercel, lane
// SBX-UPD; SandHold's detached keeper, KeeperByExec). The capture relay is
// re-opened with new keys first, the terminal is bridged to the agent while
// the box is kept alive, and the box is torn down, transcripts and staged
// diff first, when the agent ends (hostedAdoptAndEnd). Before any provider
// call the settings in force now are judged (hostedAdoptGate) and the run is
// claimed for this process (hostedClaimAdopt), so a second adopt, and a
// delete without --force, is refused while this one runs.
func hostedAdopt(ctx context.Context, observerDir, runID string, in io.Reader, out io.Writer) error {
	rec, v, guest, err := hostedAdoptable(observerDir, runID)
	if err != nil {
		return err
	}
	limits, err := hostedAdoptGate(ctx, observerDir, rec, v)
	if err != nil {
		return fmt.Errorf("run %s is not re-adopted: %w; it stays listed, and `observer sandbox hosted delete %s` ends it", runID, err, runID)
	}
	rec, release, err := hostedClaimAdopt(observerDir, runID, os.Getpid())
	if err != nil {
		return err
	}
	defer release()
	pid := rec.Extra["pty_pid"]
	c, cred, err := hostedClientFor(observerDir, rec)
	if err != nil {
		return err
	}
	// The run's credential record is extended before the relay re-opens:
	// the re-opened services mint the relay token into that record, which a
	// later extension would overwrite.
	if f := hostedAdoptCredPrepare; f != nil {
		f(observerDir, rec, limits)
	}
	stopRelay, relayNote := hostedAdoptReopen(ctx, observerDir, rec, v, c, cred, out)
	defer stopRelay()
	return hostedAdoptAndEnd(ctx, hostedAdoptment{
		observerDir: observerDir, rec: rec, v: v, c: c, cred: cred, in: in, out: out,
		guest: guest, pid: pid, relayNote: relayNote, stopRelay: stopRelay, limits: limits,
	})
}

// hostedAdoptCredPrepare extends a re-adopted run's credential record for
// its kept plan under the limits in force (nil where no credential lane is
// built).
var hostedAdoptCredPrepare func(observerDir string, rec sandboxremote.Record, limits hostedAdoptLimits)

// hostedAdoptable is the one check of whether run runID can be re-adopted
// now, before any provider call: its record, a helper that is gone, a row
// this machine holds the key of, and a way back to the agent (the guest
// keeper the record says holds it, on a row whose guest reattach is on, or
// the agent's pid on a row with native reattach). guest says which. The
// dashboard's "Re-attach in a terminal" asks it before it opens a terminal.
func hostedAdoptable(observerDir, runID string) (sandboxremote.Record, sandboxremote.Vendor, bool, error) {
	rec, err := hostedFindRecord(observerDir, runID)
	if err != nil {
		return rec, sandboxremote.Vendor{}, false, err
	}
	if hostedHelperAlive(rec.Extra[hostedHelperPIDKey]) || hostedOwnerLive(observerDir, rec) {
		return rec, sandboxremote.Vendor{}, false, errHostedRunLive(runID)
	}
	v, _ := sandboxremote.VendorFor(rec.Provider)
	if v.MintedCredential {
		return rec, v, false, errHostedMinted(v)
	}
	guest := hostedGuestReattachOn(v) && rec.Extra[sandboxremote.ExtraGuestAttach] == "1"
	native := v.Reattach && rec.Extra["pty_pid"] != ""
	if rec.VendorID == "" || (!guest && !native) {
		return rec, v, false, fmt.Errorf("run %s cannot be re-adopted (%s offers no reattach for it, or the run never started its agent); delete it instead", runID, v.Name)
	}
	if guest {
		if _, err := hostedReadKeeperKey(observerDir, runID); err != nil {
			return rec, v, false, fmt.Errorf("the run's PTY keeper key: %w (a run started before the keeper key cannot be re-attached; delete it instead)", err)
		}
	}
	return rec, v, guest, nil
}

// hostedAdoptment is one re-adoption, its relay already re-opened.
type hostedAdoptment struct {
	observerDir string
	rec         sandboxremote.Record
	v           sandboxremote.Vendor
	c           sandboxremote.Client
	cred        sandboxremote.Credential
	in          io.Reader
	out         io.Writer
	// guest: through the guest keeper's attach verb; else by the agent's
	// pid (a row with native reattach).
	guest     bool
	pid       string
	relayNote string
	stopRelay func()
	// limits are the limits in force at the re-adoption (hostedAdoptGate),
	// applied over the kept plan's.
	limits hostedAdoptLimits
}

// hostedAdoptAndEnd attaches the terminal and, once the agent's status
// came back, ends the run. On Linux it is the run's own end
// (terminal_sandbox_hosted_kept_linux.go: the keep-alive while attached,
// then the transcripts and the staged diff before the delete); elsewhere
// only the delete, as before.
var hostedAdoptAndEnd = func(ctx context.Context, a hostedAdoptment) error {
	if a.guest {
		return errors.New("re-attaching a guest PTY needs Linux")
	}
	p, err := a.c.Reattach(ctx, a.rec.VendorID, a.pid)
	if err != nil {
		return errors.New(sandboxremote.Redact(err.Error(), a.cred.Secrets()))
	}
	fmt.Fprint(a.out, hostedAdoptNotice(a.rec.RunID, a.v.Name, a.relayNote))
	go func() { _, _ = io.Copy(p, a.in) }()
	_, _ = io.Copy(a.out, p)
	_, _ = p.Wait(ctx)
	a.stopRelay()
	if err := hostedDeleteConfirmed(context.WithoutCancel(ctx), a.c, a.rec.VendorID); err != nil {
		return errors.New(sandboxremote.Redact(err.Error(), a.cred.Secrets()))
	}
	rec := a.rec
	rec.State = sandboxremote.StateGone
	return hostedRemoveRecord(a.observerDir, rec)
}

// ---- dashboard routes --------------------------------------------------------

// The confirm double-submit names the dashboard uses (manage_core.go).
const (
	hostedConfirmCookie = "sb_remote_confirm"
	hostedConfirmHeader = "X-Observer-Confirm" //nolint:gosec // G101: a header name
)

// hostedConfirmToken reads or mints the double-submit token.
func hostedConfirmToken(w http.ResponseWriter, r *http.Request) string {
	if ck, err := r.Cookie(hostedConfirmCookie); err == nil {
		if v := strings.TrimSpace(ck.Value); len(v) == 64 {
			if _, err := hex.DecodeString(v); err == nil {
				return v
			}
		}
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{Name: hostedConfirmCookie, Value: tok, Path: "/", Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode}) //nolint:gosec // G124: a double-submit token the page reads
	return tok
}

// hostedConfirmed checks the double-submit token and a JSON body.
func hostedConfirmed(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
		return false
	}
	h := strings.TrimSpace(r.Header.Get(hostedConfirmHeader))
	ck, err := r.Cookie(hostedConfirmCookie)
	if h == "" || err != nil || subtle.ConstantTimeCompare([]byte(h), []byte(strings.TrimSpace(ck.Value))) != 1 {
		http.Error(w, "forbidden: missing or mismatched confirm token - reload the panel", http.StatusForbidden)
		return false
	}
	return true
}

// hostedProviderView is one provider on the panel.
type hostedProviderView struct {
	ID             string                       `json:"id"`
	Name           string                       `json:"name"`
	Credential     string                       `json:"credential"`
	CredentialEnv  []string                     `json:"credential_env"`
	Consent        *sandboxremote.ConsentRecord `json:"consent,omitempty"`
	Screen         *sandboxremote.ConsentScreen `json:"screen,omitempty"`
	ScreenError    string                       `json:"screen_error,omitempty"`
	ConsentVerdict string                       `json:"consent_verdict,omitempty"`
	Unverified     []string                     `json:"unverified"`
	EndpointDocs   []sandboxremote.EndpointDoc  `json:"endpoint_docs"`
	// CloneRepositories are the repositories a clone-remote launch on this
	// row may name (the picker of the clone consent, FX3 item 3).
	CloneRepositories []string `json:"clone_repositories,omitempty"`
	// ModelRoute is the route a launch of the asked tool takes on this row
	// and why the gateway route is or is not available, from this machine's
	// facts (SandHold phase 3; the organization's answer is read at the
	// run's start). Only with ?tool=.
	ModelRoute *hostedRouteView `json:"model_route,omitempty"`
}

// hostedDashboardRoutes are the Hosted sandboxes panel's routes. Every one
// is Local: the read previews a workspace (it runs git in the path the
// request names and lists its files and excluded credential-shaped paths),
// so a paired remote viewer must not reach it; and every one answers 404
// while no hosted driver is active (the SBX-P7 merge's audit finding 5).
//
// caller resolves who sent a request (the launch hold's attribution; nil in
// a test or a build without it): the consent POST refuses one an AI agent's
// process sent, since agreeing to what leaves this machine is the person's
// decision (the guard's R-165 row refuses the same request before it is sent).
func hostedDashboardRoutes(configPath string, caller hostedCaller) []dashapi.ExtraRoute {
	load := func(ctx context.Context) (config.TerminalSandboxConfig, error) {
		return hostedCLIConfig(ctx, configPath)
	}
	gate := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !hostedActive(r.Context(), configPath) {
				http.NotFound(w, r)
				return
			}
			h(w, r)
		}
	}
	routes := []dashapi.ExtraRoute{
		{Pattern: "GET /api/terminal/sandbox/hosted", Capability: dashapi.CapabilityLocal, Handler: gate(func(w http.ResponseWriter, r *http.Request) {
			hostedGetHandler(w, r, load)
		})},
		{Pattern: "POST /api/terminal/sandbox/hosted/consent", Capability: dashapi.CapabilityLocal, Handler: gate(func(w http.ResponseWriter, r *http.Request) {
			if hostedConsentAgentRefused(w, r, caller) {
				return
			}
			hostedConsentHandler(w, r, load)
		})},
		{Pattern: "POST /api/terminal/sandbox/hosted/leftovers/delete", Capability: dashapi.CapabilityLocal, Handler: gate(hostedLeftoverDeleteHandler)},
		// The Connect form (dashboard CLI parity item B-G2, ruling R5 of the
		// sandbox installation lifecycle plan): one connect route for the
		// Hosted sandboxes panel and the setup step
		// (terminal_sandbox_hosted_connect_route.go), and its disconnect
		// (terminal_sandbox_hosted_connect_routes.go).
		hostedConnectRoute(configPath, gate),
		{Pattern: "POST /api/terminal/sandbox/hosted/disconnect", Capability: dashapi.CapabilityLocal, Handler: gate(hostedDisconnectHandler)},
	}
	// A driver's own owner-local routes (lane G4: the org-hosted row's
	// Settings card and held sessions), registered from its file's init.
	for _, f := range hostedExtraDashboardRoutes {
		routes = append(routes, f(configPath, gate)...)
	}
	return routes
}

// hostedExtraDashboardRoutes are the routes a hosted driver adds; each gets
// the panel's own gate (404 while no hosted driver is active).
var hostedExtraDashboardRoutes []func(configPath string, gate func(http.HandlerFunc) http.HandlerFunc) []dashapi.ExtraRoute

func hostedGetHandler(w http.ResponseWriter, r *http.Request, load func(context.Context) (config.TerminalSandboxConfig, error)) {
	tok := hostedConfirmToken(w, r)
	cfg, err := load(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	obs, err := hostedObserverDir()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	workspace := strings.TrimSpace(r.URL.Query().Get("workspace"))
	repository := strings.TrimSpace(r.URL.Query().Get("repository"))
	// clone_where is the launch's own clone location (SBXD-5) and provider
	// narrows the answer to one row (the New Terminal dialog's inline
	// consent asks for the chosen row only).
	cloneWhere := strings.TrimSpace(r.URL.Query().Get("clone_where"))
	only := strings.TrimSpace(r.URL.Query().Get("provider"))
	ids := make([]string, 0, len(hostedVendorRegs))
	for id := range hostedVendorRegs {
		if only == "" || id == only {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	var providers []hostedProviderView
	for _, id := range ids {
		v, _ := sandboxremote.VendorFor(id)
		pv := hostedProviderView{ID: id, Name: v.Name, Credential: hostedCredentialSource(obs, v), CredentialEnv: v.EnvCredential, Consent: hostedLoadConsent(obs, id), Unverified: v.Unverified, EndpointDocs: v.Docs}
		if reg := hostedVendorRegs[id]; reg.cloneRepositories != nil {
			pv.CloneRepositories = reg.cloneRepositories(cfg.Hosted)
		}
		if tool := strings.TrimSpace(r.URL.Query().Get("tool")); tool != "" {
			if _, ok := integration.For(tool); ok {
				rv := hostedRouteFor(r.Context(), cfg, obs, v, tool, false)
				pv.ModelRoute = &rv
			}
		}
		if workspace != "" && filepath.IsAbs(workspace) {
			if scr, err := hostedConsentFor(r.Context(), cfg, obs, v, workspace, repository, cloneWhere); err != nil {
				// The dialog shows this as is: a refusal's plain sentence,
				// never its code and technical detail.
				pv.ScreenError = dashapi.SandboxRefusalText(err)
			} else {
				pv.Screen = &scr
				pv.ConsentVerdict = sandboxremote.CheckConsent(pv.Consent, scr.Facts)
			}
		}
		providers = append(providers, pv)
	}
	var ledger sandboxremote.Ledger
	if b, err := hostedReadOwned(hostedLedgerPath(obs)); err == nil {
		_ = json.Unmarshal(b, &ledger)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"confirm_token": tok, "providers": providers,
		"leftovers": hostedLeftoverList(obs),
		"spend":     ledger.Totals(),
	})
}

func hostedConsentHandler(w http.ResponseWriter, r *http.Request, load func(context.Context) (config.TerminalSandboxConfig, error)) {
	if !hostedConfirmed(w, r) {
		return
	}
	var body struct {
		Provider  string `json:"provider"`
		Workspace string `json:"workspace"`
		// Repository, when set, records the consent for a clone-remote
		// launch of that URL (FX3 item 3).
		Repository string `json:"repository"`
		Revoke     bool   `json:"revoke"`
		// CloneWhere is the launch's own clone location for a Repository
		// (auto, box or home; "" takes the config; SBXD-5).
		CloneWhere string `json:"clone_where"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	v, err := hostedVendorArg(body.Provider)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	obs, err := hostedObserverDir()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if body.Revoke {
		if err := hostedRevokeConsent(obs, v.ID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		dropSandboxProbeCache()
		return
	}
	cfg, err := load(r.Context())
	if err != nil || !filepath.IsAbs(body.Workspace) {
		http.Error(w, "a loaded config and an absolute workspace are required", http.StatusBadRequest)
		return
	}
	scr, err := hostedConsentFor(r.Context(), cfg, obs, v, body.Workspace, strings.TrimSpace(body.Repository), strings.TrimSpace(body.CloneWhere))
	if err != nil {
		http.Error(w, dashapi.SandboxRefusalText(err), http.StatusBadRequest)
		return
	}
	if err := hostedSaveConsent(obs, sandboxremote.NewConsent(scr.Facts, time.Now().UTC().Format(time.RFC3339))); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The probe reads the record again now, so New Terminal offers the row
	// at once (the fresh-machine run 2026-12-02: a cached probe kept saying
	// consent_required for a minute or two).
	dropSandboxProbeCache()
}

// hostedCaller resolves who sent a dashboard request: the launch hold's
// attribution (dashapi.InitiatorAgent for an AI agent's process).
type hostedCaller func(ctx context.Context, client, server netip.AddrPort) (initiator, parentSession string)

// hostedRequestEnds are a dashboard request's two TCP ends, unmapped.
func hostedRequestEnds(r *http.Request) (client, server netip.AddrPort) {
	client, _ = netip.ParseAddrPort(r.RemoteAddr)
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if tcp, ok := a.(*net.TCPAddr); ok {
			server = tcp.AddrPort()
		} else {
			server, _ = netip.ParseAddrPort(a.String())
		}
	}
	unmap := func(ap netip.AddrPort) netip.AddrPort {
		if !ap.IsValid() {
			return ap
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return unmap(client), unmap(server)
}

// hostedConsentAgentRefused refuses a hosted consent an AI agent's process
// sent: what leaves this machine is the person's call.
func hostedConsentAgentRefused(w http.ResponseWriter, r *http.Request, caller hostedCaller) bool {
	if caller == nil {
		return false
	}
	client, server := hostedRequestEnds(r)
	if who, _ := caller(r.Context(), client, server); who != dashapi.InitiatorAgent {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": "An AI agent asked to agree to what a sandbox sends from this machine. Only a person agrees to that.",
		"fix":   "Press Agree in New Terminal or on Terminals > Sandboxes yourself.",
		"code":  "agent_initiated",
	})
	return true
}

func hostedLeftoverDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if !hostedConfirmed(w, r) {
		return
	}
	var body struct {
		RunID string `json:"run_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil || body.RunID == "" {
		http.Error(w, "run_id required", http.StatusBadRequest)
		return
	}
	obs, err := hostedObserverDir()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := hostedDeleteLeftover(r.Context(), obs, body.RunID); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
	}
}

// hostedDeleteConfirmed deletes a box and confirms with the vendor's own
// get that it is gone.
func hostedDeleteConfirmed(ctx context.Context, c sandboxremote.Client, id string) error {
	if err := c.Delete(ctx, id); err != nil && !errors.Is(err, sandboxremote.ErrNotFound) {
		return err
	}
	for i := 0; i < 10; i++ {
		info, err := c.Get(ctx, id)
		if errors.Is(err, sandboxremote.ErrNotFound) || (err == nil && !info.Running) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("the provider still lists the box after the delete")
}
