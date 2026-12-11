//go:build !sbo_omit_cloud_intelligence

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// cloud_account_verbs.go: the Observer Cloud console's account pages as CLI
// verbs (T10 web/CLI parity, cloudparity_test.go). Each verb names one op of
// the gateway's closed account table (cloudclient.AccountOps) and the service
// answers it with the console route's own handler behind the device
// middleware (internal/cloudserver/api device_account.go): the same account
// scope, owner/admin checks, refusals and audit as the page. A change that
// needs a browser session (the org sign-in policy's passkey sign-in, a WorkOS
// step-up for org deletion) is refused the same way the console would refuse
// a session that lacks it; the refusal body is printed as the service sent it.
//
// Exit codes: 0 ok (JSON on stdout), 1 refused or failed (the service's body
// on stdout, the HTTP status on stderr), 2 usage (a missing argument or flag,
// a change without --yes).

// cloudAccountFlag is one flag of an account verb: a query parameter of a
// read or a JSON body field of a write.
type cloudAccountFlag struct {
	Flag  string
	JSON  string
	Kind  string // "string" (default), "bool"
	Usage string
	// Required: the verb refuses (exit 2) when the flag is not given.
	Required bool
	// File: the flag names a file whose trimmed content is the value (a
	// credential is never typed on a command line).
	File bool
}

// cloudAccountVerb declares one account verb.
type cloudAccountVerb struct {
	// Path is the cobra path under `observer cloud`, e.g. "org deletion show".
	Path  string
	Short string
	Op    cloudgateway.AccountOp
	// IDArg names the positional argument filling the route's {id}; "" for a
	// route without one.
	IDArg string
	// QueryArg names a positional argument sent as that query parameter.
	QueryArg string
	Flags    []cloudAccountFlag
	// Write: the request carries a JSON body built from Flags.
	Write bool
	// Destructive verbs refuse without --yes, as the console asks first.
	Destructive bool
	// Download: the answer is a file (--output writes it).
	Download bool
}

// cloudAccountVerbs is every account verb, one row per console view or action.
var cloudAccountVerbs = []cloudAccountVerb{
	// Devices page.
	{Path: "devices list", Short: "List the machines signed in to the account (console Devices page)", Op: cloudgateway.AccountDevices},
	{Path: "devices sign-out", Short: "Sign a machine out of the account (console Devices page)", Op: cloudgateway.AccountDeviceSignOut, IDArg: "device-id", Destructive: true},
	// Organizations page and one organization.
	{
		Path: "org create", Short: "Create a team organization (console Organizations page)", Op: cloudgateway.AccountOrgCreate, Write: true,
		Flags: []cloudAccountFlag{
			{Flag: "name", JSON: "display_name", Usage: "the team's display name", Required: true},
			{Flag: "slug", JSON: "slug", Usage: "the team's address (slug)", Required: true},
		},
	},
	{Path: "org slug-check", Short: "Check whether a team address is free (console create form)", Op: cloudgateway.AccountOrgSlugCheck, QueryArg: "slug"},
	{Path: "org show", Short: "Show one organization (console organization page)", Op: cloudgateway.AccountOrgShow, IDArg: "org-id"},
	{
		Path: "org rename", Short: "Rename an organization (console organization settings)", Op: cloudgateway.AccountOrgRename, IDArg: "org-id", Write: true,
		Flags: []cloudAccountFlag{{Flag: "name", JSON: "display_name", Usage: "the new display name", Required: true}},
	},
	{Path: "org billing", Short: "Show an organization's billing (console organization billing)", Op: cloudgateway.AccountOrgBilling, IDArg: "org-id"},
	// Organization deletion.
	{Path: "org deletion show", Short: "Show an organization's deletion state (console organization deletion)", Op: cloudgateway.AccountOrgDeletion, IDArg: "org-id"},
	{
		Path: "org deletion request", Short: "Schedule an organization's deletion (console organization deletion)", Op: cloudgateway.AccountOrgDeletionOpen, IDArg: "org-id", Write: true, Destructive: true,
		Flags: []cloudAccountFlag{
			{Flag: "confirm-slug", JSON: "confirm_slug", Usage: "type the team's address to confirm, as the console asks", Required: true},
			{Flag: "broker-token-file", JSON: "broker_token", Usage: "file holding the re-presented sign-in credential (dev sign-in deployments)", File: true},
		},
	},
	{Path: "org deletion cancel", Short: "Cancel an organization's scheduled deletion (console organization deletion)", Op: cloudgateway.AccountOrgDeletionStop, IDArg: "org-id", Destructive: true},
	// Organization sign-in policy.
	{Path: "org signin-policy show", Short: "Show how an organization's members must sign in (console sign-in policy)", Op: cloudgateway.AccountOrgSigninPolicy, IDArg: "org-id"},
	{
		Path: "org signin-policy set", Short: "Require (or stop requiring) a second factor for an organization (console sign-in policy)", Op: cloudgateway.AccountOrgSetSignin, IDArg: "org-id", Write: true, Destructive: true,
		Flags: []cloudAccountFlag{{Flag: "require-second-factor", JSON: "require_second_factor", Kind: "bool", Usage: "true to require a second factor, false to stop", Required: true}},
	},
	// Account pages.
	{Path: "billing", Short: "Show the account's subscription and plan (console Billing page)", Op: cloudgateway.AccountBilling},
	{Path: "account deletion-precheck", Short: "Show what deleting the account would remove or block (console Privacy page)", Op: cloudgateway.AccountDeletionPrecheck},
	// Privacy page: exports.
	{Path: "exports create", Short: "Assemble a portable export of the account's data (console Privacy page)", Op: cloudgateway.AccountExportCreate, Write: true},
	{Path: "exports list", Short: "List the account's live exports (console Privacy page)", Op: cloudgateway.AccountExports},
	{Path: "exports download", Short: "Download an export (console Privacy page)", Op: cloudgateway.AccountExportDownload, IDArg: "export-id", Download: true},
	// Connect page.
	{Path: "machines", Short: "List the machines connected to the account (console Connect page)", Op: cloudgateway.AccountMachines},
}

// cloudAccountCall sends one account request with this machine's device
// credential. Tests replace it.
var cloudAccountCall = func(ctx context.Context, configPath, baseURL, devToken string, req cloudgateway.AccountRequest) ([]byte, error) {
	cfg, _, cleanup, err := loadConfigAndDB(ctx, configPath)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	resolved := resolveCloudBaseURL(baseURL, cfg)
	if err := requireCloudBaseURL(resolved); err != nil {
		return nil, err
	}
	gw, err := openCloudGateway(cfg, resolved, devToken, nil, nil)
	if err != nil {
		return nil, err
	}
	return gw.BootstrapAccount(ctx, req)
}

// installCloudAccountVerbs adds every account verb under cloud, creating the
// intermediate groups. A duplicate name panics (a programming error the
// parity test catches at once).
func installCloudAccountVerbs(cloud *cobra.Command) {
	// A verb that writes (or asks --yes, as the console asks first) changes the
	// account with this machine's device credential: the guard reads those as
	// the person's (R-165; policy.RegisterRemoteVerbs), registered from this
	// table with each built verb's own flags (remoteVerbFlags).
	verbs := make([]policy.RemoteVerb, 0, len(cloudAccountVerbs))
	for _, v := range cloudAccountVerbs {
		parts := strings.Fields(v.Path)
		parent := cloud
		for _, p := range parts[:len(parts)-1] {
			next := dashChild(parent, p)
			if next == nil {
				next = &cobra.Command{Use: p, Short: "Observer Cloud console " + p + " views and actions"}
				parent.AddCommand(next)
			}
			parent = next
		}
		if dashChild(parent, parts[len(parts)-1]) != nil {
			panic("cloud account verb already exists: " + v.Path)
		}
		cmd := newCloudAccountVerbCmd(v)
		parent.AddCommand(cmd)
		value, boolean := remoteVerbFlags(cmd)
		verbs = append(verbs, policy.RemoteVerb{
			Path: append([]string{"cloud"}, parts...), Write: v.Write || v.Destructive,
			ValueFlags: value, BoolFlags: boolean,
		})
	}
	policy.RegisterRemoteVerbs("cloud", verbs)
}

// newCloudAccountVerbCmd builds one account verb.
func newCloudAccountVerbCmd(v cloudAccountVerb) *cobra.Command {
	use := v.Path[strings.LastIndex(v.Path, " ")+1:]
	nargs := 0
	for _, a := range []string{v.IDArg, v.QueryArg} {
		if a != "" {
			use += " <" + a + ">"
			nargs++
		}
	}
	var configPath, baseURL, devToken, outPath string
	var yes bool
	strs := map[string]*string{}
	bools := map[string]*bool{}
	cmd := &cobra.Command{
		Use:   use,
		Short: v.Short,
		Long: v.Short + ".\n\nSent with this machine's device credential to the console route's device twin;\n" +
			"the service applies the page's own checks.\n\n" + dashExitCodesHelp,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != nargs {
				return dashUsageError(cmd, "cloud %s takes %d argument(s), got %d", v.Path, nargs, len(args))
			}
			if v.Destructive && !yes {
				return dashUsageError(cmd, "cloud %s changes the account; pass --yes to confirm (the console asks too)", v.Path)
			}
			req := cloudgateway.AccountRequest{Op: v.Op}
			i := 0
			if v.IDArg != "" {
				req.ID = strings.TrimSpace(args[i])
				i++
				if req.ID == "" {
					return dashUsageError(cmd, "<%s> is empty", v.IDArg)
				}
			}
			if v.QueryArg != "" {
				req.Query = map[string]string{v.QueryArg: strings.TrimSpace(args[i])}
			}
			body := map[string]any{}
			for _, f := range v.Flags {
				if !cmd.Flags().Changed(f.Flag) {
					if f.Required {
						return dashUsageError(cmd, "cloud %s needs --%s", v.Path, f.Flag)
					}
					continue
				}
				switch {
				case f.Kind == "bool":
					body[f.JSON] = *bools[f.Flag]
				case f.File:
					raw, err := os.ReadFile(*strs[f.Flag]) //nolint:gosec // G304: the operator names their own credential file
					if err != nil {
						return dashUsageError(cmd, "--%s: %v", f.Flag, err)
					}
					body[f.JSON] = strings.TrimSpace(string(raw))
				default:
					body[f.JSON] = *strs[f.Flag]
				}
			}
			if v.Write {
				req.Body, _ = json.Marshal(body) //nolint:errchkjson // strings and bools always encode
			}
			raw, err := cloudAccountCall(cmd.Context(), configPath, baseURL, devToken, req)
			if err != nil {
				if status, b, ok := cloudgateway.AccountRefusal(err); ok {
					printCloudAccountJSON(cmd, b)
					fmt.Fprintf(cmd.ErrOrStderr(), "observer: the service answered HTTP %d\n", status)
					return exitErr(dashExitForStatus(status))
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "observer: cloud %s: %v\n", v.Path, err)
				return exitErr(dashErrExit(err))
			}
			if v.Download && outPath != "" {
				if err := os.WriteFile(outPath, raw, 0o600); err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "observer: write %s: %v\n", outPath, err)
					return exitErr(dashExitFailed)
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "wrote %d bytes to %s\n", len(raw), outPath)
				return nil
			}
			printCloudAccountJSON(cmd, raw)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	f.StringVar(&baseURL, "base-url", "", cloudBaseURLFlagUsage("Cloud base URL"))
	f.StringVar(&devToken, "dev-token", "", "Dev access token for local testing (never stored)")
	if v.Destructive {
		f.BoolVar(&yes, "yes", false, "confirm the change")
	}
	if v.Download {
		f.StringVarP(&outPath, "output", "o", "", "write the downloaded file here (else stdout)")
	}
	for _, x := range v.Flags {
		if x.Kind == "bool" {
			bools[x.Flag] = f.Bool(x.Flag, false, x.Usage)
		} else {
			strs[x.Flag] = f.String(x.Flag, "", x.Usage)
		}
	}
	return cmd
}

// printCloudAccountJSON prints a JSON body indented, any other body verbatim.
func printCloudAccountJSON(cmd *cobra.Command, b []byte) {
	out := cmd.OutOrStdout()
	var v any
	if len(bytes.TrimSpace(b)) > 0 && json.Unmarshal(b, &v) == nil {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
		return
	}
	if len(b) > 0 {
		_, _ = out.Write(b)
		if !bytes.HasSuffix(b, []byte("\n")) {
			fmt.Fprintln(out)
		}
	}
}
