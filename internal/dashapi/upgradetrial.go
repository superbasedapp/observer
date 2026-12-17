package dashapi

import (
	"context"
	"errors"

	"github.com/marmutapp/superbased-observer/internal/secupgrade"
)

// upgradetrial.go is the dashboard seam of "Try this upgrade" (security gap
// closure plan section 3 S7): a person-started run that copies a project's
// committed work into a clone-local sandbox workspace, installs, builds and
// tests it, applies a dependency's smallest fixed version with the project's
// own package manager, does it all again and commits, with no agent. The
// dashboard never links the sandbox runtime; cmd/observer injects the runner
// (security_upgrade_trial.go). The pure rules (offer, plan, result words) are
// internal/secupgrade.

// The refusals an UpgradeTrials.StartRun returns, wrapped; the dashboard maps
// each to its status with errors.Is.
var (
	// ErrUpgradeTrialBusy: another trial is running on this machine.
	ErrUpgradeTrialBusy = errors.New("an upgrade trial is already running")
	// ErrUpgradeTrialNotAgreed: the person did not agree that the project's
	// code will run.
	ErrUpgradeTrialNotAgreed = errors.New("the trial runs the project's own install, build and test commands; agree to that first")
	// ErrUpgradeTrialNotOffered: the finding is not one a trial is offered
	// for (the offer's reason is in the message).
	ErrUpgradeTrialNotOffered = errors.New("not offered")
	// ErrUpgradeTrialUnavailable: this machine cannot run a trial (the
	// reason is in the message).
	ErrUpgradeTrialUnavailable = errors.New("an upgrade trial cannot run on this machine")
	// ErrUpgradeTrialNoChoice: the package is pulled in by others and no
	// offered choice was picked (the reason is in the message).
	ErrUpgradeTrialNoChoice = errors.New("choose what to try first")
)

// UpgradeIndirect is the plan's part for a package pulled in by others
// (lane S6): who brings it in, the stored lookup of what to upgrade, and
// the choices a person may try.
type UpgradeIndirect struct {
	// Chains are the first chains from a direct package down to the
	// finding's package (npm and uv from the lock file, Go from the
	// lookup's module graph). Capped says more were not read.
	Chains []secupgrade.Chain `json:"chains"`
	Capped bool               `json:"capped,omitempty"`
	// Direct are the direct packages that bring it in.
	Direct []secupgrade.Pkg `json:"direct"`
	// NeedsLookup says the choices wait for a lookup of the registry
	// (npm, Go); Lookup is the stored one for this lock file (nil before
	// one ran).
	NeedsLookup bool               `json:"needs_lookup"`
	Lookup      *secupgrade.Lookup `json:"lookup,omitempty"`
	// LookupReady says a lookup can run now; LookupNotReady says why not
	// and LookupNotReadyCode is its secupgrade.NotReady* code (the
	// dashboard's link to the fix).
	LookupReady        bool   `json:"lookup_ready"`
	LookupNotReady     string `json:"lookup_not_ready,omitempty"`
	LookupNotReadyCode string `json:"lookup_not_ready_code,omitempty"`
	// Choices are what may be tried; Choice is the one the plan holds.
	Choices []secupgrade.Choice `json:"choices"`
	Choice  string              `json:"choice,omitempty"`
	// Notice is what the lookup does, in one paragraph.
	Notice string `json:"notice"`
}

// UpgradeTrialPlan is what the person sees before the run: whether a trial
// is offered for the finding, the editable plan, the registry hosts the run
// may reach after the machine's and the organization's lists, and whether
// this machine can run it now.
type UpgradeTrialPlan struct {
	Offered bool   `json:"offered"`
	Reason  string `json:"reason,omitempty"`
	// Plan is the default plan (zero when not offered).
	Plan secupgrade.Plan `json:"plan"`
	// Steps is the plan's fixed order with the default commands.
	Steps []secupgrade.Step `json:"steps"`
	// Hosts are the registry hosts the run may reach.
	Hosts []string `json:"hosts"`
	// Ready says this machine can run the trial now; NotReady says why not
	// and NotReadyCode is its secupgrade.NotReady* code (empty for a reason
	// the dialog itself resolves, such as "look up first").
	Ready        bool   `json:"ready"`
	NotReady     string `json:"not_ready,omitempty"`
	NotReadyCode string `json:"not_ready_code,omitempty"`
	// Head is the commit the copy is made from; Uncommitted says the
	// project holds changes that are not committed and so are not copied.
	Head        string `json:"head,omitempty"`
	Uncommitted bool   `json:"uncommitted"`
	// Notice is the one paragraph the person agrees to.
	Notice string `json:"notice"`
	// Indirect is set for a package pulled in by others.
	Indirect *UpgradeIndirect `json:"indirect,omitempty"`
}

// UpgradeTrialRequest starts one trial: the finding, its project, the
// person's commands and their agreement. The runner re-reads the project and
// rebuilds the plan itself; only the three editable commands come from the
// request.
type UpgradeTrialRequest struct {
	FindingID   string             `json:"finding_id"`
	ProjectRoot string             `json:"project_root"`
	Finding     secupgrade.Finding `json:"finding"`
	Install     string             `json:"install"`
	Build       string             `json:"build"`
	Test        string             `json:"test"`
	Agreed      bool               `json:"agreed"`
	// Surface is who started it ("dashboard" or "cli").
	Surface string `json:"surface"`
	// Choice is the offered choice to try, for a package pulled in by
	// others.
	Choice string `json:"choice,omitempty"`
}

// UpgradeTrialStep is one step as it ran: the command, its exit, whether it
// was stopped at the time limit or run a second time, how long it took and
// the end of its output.
type UpgradeTrialStep struct {
	secupgrade.Outcome
	Command string  `json:"command"`
	Seconds float64 `json:"seconds"`
	Output  string  `json:"output,omitempty"`
	// Truncated says Output is only the end of what the step printed.
	Truncated bool `json:"truncated,omitempty"`
}

// UpgradeTrial is one trial's record.
type UpgradeTrial struct {
	ID          string             `json:"id"`
	FindingID   string             `json:"finding_id"`
	ProjectRoot string             `json:"project_root"`
	Finding     secupgrade.Finding `json:"finding"`
	Plan        secupgrade.Plan    `json:"plan"`
	Hosts       []string           `json:"hosts"`
	Surface     string             `json:"surface"`
	// State is "running" or "done".
	State      string             `json:"state"`
	StartedAt  string             `json:"started_at"`
	FinishedAt string             `json:"finished_at,omitempty"`
	Head       string             `json:"head,omitempty"`
	Steps      []UpgradeTrialStep `json:"steps"`
	// Verdict is set when State is done.
	Verdict secupgrade.Verdict `json:"verdict"`
	// Branch is the returned ref in the project's repository, Commit its
	// tip; empty when nothing came back (ReturnNote says why).
	Branch     string `json:"branch,omitempty"`
	Commit     string `json:"commit,omitempty"`
	ReturnNote string `json:"return_note,omitempty"`
	// Diff is the returned branch's change against Head, capped.
	Diff          string `json:"diff,omitempty"`
	DiffTruncated bool   `json:"diff_truncated,omitempty"`
	// FailedOutput is the failing step's output after the upgrade, the text
	// "Fix with an agent" is handed when the verdict is broke.
	FailedOutput string `json:"failed_output,omitempty"`
	// Choice is what was tried for a package pulled in by others.
	Choice *secupgrade.Choice `json:"choice,omitempty"`
	// LockCheck says whether the returned commit's lock file still holds
	// the vulnerable version.
	LockCheck *secupgrade.LockCheck `json:"lock_check,omitempty"`
	// BringsIn is what the upgrade brings in: the package versions new in
	// the returned commit's lock file and the ones the local advisory
	// database knows a vulnerability in.
	BringsIn *secupgrade.BringsIn `json:"brings_in,omitempty"`
	// BranchesMade are the branches a person made from the returned commit
	// (UpgradeTrialResults.CreateBranch); AppliedAt is when its change was
	// applied to the folder; RefDeleted says the person deleted the ref.
	BranchesMade []string `json:"branches_made,omitempty"`
	AppliedAt    string   `json:"applied_at,omitempty"`
	RefDeleted   bool     `json:"ref_deleted,omitempty"`
}

// UpgradeTrials is the "Try this upgrade" seam. Plan reads the project's
// committed files and returns the offer and the plan (with the named
// choice for a package pulled in by others, "" for the first); Lookup
// reads the registry in a sandbox for such a package, stores the answer
// and returns the new plan; StartRun starts one trial (one at a time, and
// not while a lookup runs) and returns its first record at once; Trial and
// Recent read stored records.
type UpgradeTrials interface {
	Plan(ctx context.Context, projectRoot string, f secupgrade.Finding, choice string) (UpgradeTrialPlan, error)
	Lookup(ctx context.Context, projectRoot string, f secupgrade.Finding) (UpgradeTrialPlan, error)
	StartRun(ctx context.Context, req UpgradeTrialRequest) (UpgradeTrial, error)
	Trial(id string) (UpgradeTrial, bool)
	Recent(n int) []UpgradeTrial
}
