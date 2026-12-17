package dashapi

import (
	"context"
	"errors"

	"github.com/marmutapp/superbased-observer/internal/secupgrade"
)

// upgraderesult.go is the dashboard seam of what a person does with a
// finished "Try this upgrade" trial (result lane, 2026-12-15): the state of
// the commit that came back, a branch made from it in the person's own name,
// the change applied to the folder, a pull request opened in a dashboard
// terminal, and the trial's ref deleted. The runner in cmd/observer
// (security_upgrade_result.go) implements it next to UpgradeTrials; the
// decisions are secupgrade.DecideResult. Every write runs hardened git
// (no hooks, no fsmonitor, no system or global config) and never the
// project's own code.

// ErrUpgradeResultRefused wraps a refusal of a result action: the message
// says why, and nothing was changed.
var ErrUpgradeResultRefused = errors.New("refused")

// UpgradeResultState is what the result part of the dialog shows: the
// trial, its ref, the branches made from it, the folder, and what may be
// done now.
type UpgradeResultState struct {
	TrialID     string `json:"trial_id"`
	ProjectRoot string `json:"project_root"`
	Ref         string `json:"ref,omitempty"`
	RefState    string `json:"ref_state"`
	// DefaultBranch is the name offered for a new branch.
	DefaultBranch string `json:"default_branch"`
	// Branches are the branches made from this trial that still exist.
	Branches []string `json:"branches"`
	// GitHubRemote is the remote a pull request pushes to.
	GitHubRemote string `json:"github_remote,omitempty"`
	// Identity is the git name and email a branch's commit is made with
	// ("" when git has none for this folder).
	Identity string `json:"identity,omitempty"`
	secupgrade.ResultActions
}

// UpgradeResultDone is what one action did.
type UpgradeResultDone struct {
	Words  string `json:"words"`
	Branch string `json:"branch,omitempty"`
	Commit string `json:"commit,omitempty"`
	// Applied says the change is in the folder (staged).
	Applied bool `json:"applied,omitempty"`
	// Deleted are the refs deleted.
	Deleted []string `json:"deleted,omitempty"`
}

// UpgradeTrialResults acts on a finished trial. The dashboard reaches it
// through the UpgradeTrials value when that value also implements it.
// PullRequestArgv returns the fixed command a dashboard terminal runs to
// push a branch made from the trial and open a pull request with gh.
type UpgradeTrialResults interface {
	ResultState(ctx context.Context, id string) (UpgradeResultState, error)
	CreateBranch(ctx context.Context, id, name string) (UpgradeResultDone, error)
	ApplyToFolder(ctx context.Context, id string) (UpgradeResultDone, error)
	Forget(ctx context.Context, id string) (UpgradeResultDone, error)
	PullRequestArgv(ctx context.Context, id, branch string) ([]string, error)
}
