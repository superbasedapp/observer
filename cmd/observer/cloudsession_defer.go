package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/cloudsession"
)

// cloudsession_defer.go is `observer cloud-session defer`: the superbased
// plugin's launcher asks it, before a cloud capture or gate entry, whether a
// repository's committed Rail S hooks already capture this session to the
// plugin's own destination (lane CCP-INT finding B2). The decision has ONE
// owner, cloudsession.Defer over a real parse of the repository's hook file;
// the launcher no longer greps for the owner tag. The flush asks the same
// table itself.

// errCloudSessionNoDeferral is the command's "do not defer" answer (a
// non-zero exit the launcher reads; its message is never shown).
var errCloudSessionNoDeferral = errors.New("cloud-session defer: no deferral")

func newCloudSessionDeferCmd() *cobra.Command {
	var agent, rail, repo, configPath string
	cmd := &cobra.Command{
		Use:   "defer",
		Short: "Report whether the plugin defers to a repository's own Rail S capture (exit 0 = defer)",
		Long: "Run by the superbased Claude Code plugin's launcher before a cloud\n" +
			"capture entry. Exit 0 means a repository's committed cloud-session\n" +
			"hooks capture this session to the plugin's own destination, so the\n" +
			"plugin's entry does nothing; the deferral is recorded in the plugin\n" +
			"rail's coverage. Any other exit means the plugin captures. Outside a\n" +
			"cloud session it never defers.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			deferred, msg, err := runCloudSessionDefer(cmd.Context(), cloudSessionDeferOptions{
				Agent: agent, Rail: cloudsession.Placement(rail), Repo: repo, ConfigPath: configPath, Env: os.LookupEnv,
			})
			if err != nil {
				return err
			}
			if !deferred {
				return errCloudSessionNoDeferral
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "cloud-session defer: "+msg)
			return nil
		},
	}
	cmd.Flags().StringVar(&agent, "agent", "", agentFlagHelp())
	_ = cmd.MarkFlagRequired("agent")
	cmd.Flags().StringVar(&rail, "rail", string(cloudsession.PlacementPlugin), "the capture rail asking (plugin)")
	cmd.Flags().StringVar(&repo, "repo", "", "repository whose committed hooks are read (default: the git repository of the working directory)")
	cmd.Flags().StringVar(&configPath, "config", "", "Path to observer config.toml")
	return cmd
}

// cloudSessionDeferOptions are runCloudSessionDefer's inputs.
type cloudSessionDeferOptions struct {
	Agent      string
	Rail       cloudsession.Placement
	Repo       string
	ConfigPath string
	// RepoInstallDir overrides the repository placement's install
	// directory (tests).
	RepoInstallDir string
	Env            cloudsession.LookupEnv
}

// runCloudSessionDefer decides the deferral and, when it defers, records the
// plugin rail's coverage. Outside the agent's cloud marker it never defers.
func runCloudSessionDefer(ctx context.Context, o cloudSessionDeferOptions) (bool, string, error) {
	agent, err := cloudsession.AgentByID(o.Agent)
	if err != nil {
		return false, "", err
	}
	if o.Env == nil {
		o.Env = func(string) (string, bool) { return "", false }
	}
	placement, err := cloudsession.PlacementFor(o.Rail)
	if err != nil {
		return false, "", err
	}
	det := cloudsession.Detect(agent, o.Env)
	if !det.InCloud {
		return false, "", nil
	}
	dest, _ := resolveCloudSessionFlushDefaults("", "", o.Env)
	skip, reason, ok := cloudsession.Defer(cloudSessionDeferralInput(placement.Placement, cloudSessionRepoRoot(o.Repo), o.RepoInstallDir, agent, dest, "", o.Env))
	if !ok {
		return false, "", nil
	}
	stateDir, _, err := openCloudSessionState(ctx, o.ConfigPath)
	if err == nil {
		res := cloudSessionFlushResult{Agent: agent.ID}
		recordCloudSessionRailCoverage(stateDir, &res, placement.Placement, reason, cloudSessionDestinationHost(dest, "", o.Env), det.VendorRef, cloudsession.TriggerStart)
	}
	return true, skip, nil
}
