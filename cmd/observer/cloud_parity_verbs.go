//go:build !sbo_omit_cloud_intelligence

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// cloud_parity_verbs.go: the Observer Cloud console's Usage and Organizations
// pages as CLI verbs (T10 web/CLI parity, cloudparity_test.go). Each reads
// the device API twin of the portal route (GET /v1/usage, GET /v1/orgs)
// through the consent-gated gateway, with this device's own credential, so
// the account and the permission are the signed-in account's own, and prints
// JSON. Exit codes: dashExitCodesHelp (dashverbs.go): a refusal by the
// service maps its HTTP status, no answer is 5, no live consent grant is 4.

// newCloudUsageCmd is `observer cloud usage`: the plan, allowances and use
// the console's Usage page shows (portal GET /portal/api/usage).
func newCloudUsageCmd() *cobra.Command {
	return newCloudReadCmd("usage", "Show the account's plan, allowances and use (console Usage page)", true,
		func(ctx context.Context, gw *cloudgateway.Gateway) (any, error) {
			var v cloudgateway.UsageView
			err := gw.FeatureFetch(ctx, func(sess cloudgateway.ReadSession) error {
				var ferr error
				v, ferr = sess.Usage(ctx)
				return ferr
			})
			return v, err
		})
}

// newCloudOrgsCmd is `observer cloud orgs`: the organizations the signed-in
// account belongs to (console Organizations page, GET /portal/api/orgs).
func newCloudOrgsCmd() *cobra.Command {
	return newCloudReadCmd("orgs", "List the organizations the signed-in account belongs to (console Organizations page)", false,
		func(ctx context.Context, gw *cloudgateway.Gateway) (any, error) {
			return gw.BootstrapListOrgs(ctx)
		})
}

// newCloudReadCmd builds one JSON read verb over the cloud gateway. grants
// says whether the read rides the consent-gated feature lane (it then needs
// the grant store); a bootstrap read gets none, as `cloud status` does.
func newCloudReadCmd(use, short string, grants bool, read func(context.Context, *cloudgateway.Gateway) (any, error)) *cobra.Command {
	var configPath, baseURL, devToken string
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, database, cleanup, err := loadConfigAndDB(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			resolved := resolveCloudBaseURL(baseURL, cfg)
			if err := requireCloudBaseURL(resolved); err != nil {
				return err
			}
			var gs cloudgateway.GrantStore
			if grants {
				gs = store.New(database)
			}
			gw, err := openCloudGateway(cfg, resolved, devToken, gs, nil)
			if err != nil {
				return err
			}
			v, err := read(cmd.Context(), gw)
			switch {
			case errors.Is(err, cloudgateway.ErrNoLiveGrant):
				fmt.Fprintln(cmd.ErrOrStderr(), "observer: no live consent grant - nothing can be fetched (run `observer cloud consent` first)")
				return exitErr(dashExitRefused)
			case err != nil:
				fmt.Fprintf(cmd.ErrOrStderr(), "observer: cloud %s: %v\n", use, err)
				if status, _, ok := cloudgateway.AccountRefusal(err); ok {
					return exitErr(dashExitForStatus(status))
				}
				return exitErr(dashErrExit(err))
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(v)
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to config.toml (defaults to ~/.observer/config.toml)")
	cmd.Flags().StringVar(&baseURL, "base-url", "", cloudBaseURLFlagUsage("Cloud base URL"))
	cmd.Flags().StringVar(&devToken, "dev-token", "", "Dev access token for local testing (never stored)")
	return cmd
}
