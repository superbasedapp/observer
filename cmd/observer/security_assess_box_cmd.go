//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/git"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/secposture"
)

// security_assess_box_cmd.go is `observer security assess box`: the command line of
// the box assessment, with the same plan and the same launch the Code security page
// uses. It hands the work to the running daemon over the dashboard's own routes
// (plan, then launch with the plan's own scope key as the confirmation), because the
// daemon is the process that holds the sandbox connection, the box-minute ledger and
// the single runner slot; it runs nothing itself. The person's consent that a copy
// of the project leaves the machine is the --consent flag, and the command prints the
// plan's consent sentences before it counts. A launch from an agent's shell is held
// for a person by the guard (R-168) and refused with --consent by R-165, like the
// dashboard route is held. The other ticks the steps that run the project's code, scan
// the running app or ask a model need (--run-confirm, --dast-accept, --review-confirm)
// are a person's, the same way. Beside the verb are two subcommands: `profiles` (make
// the saved profiles a run, fetch or review box is made from) and `install-nuclei`
// (put the pinned program of the app scan on this machine from a zip the person
// downloaded); both are a person's action.

const (
	boxCLIKind        = "box_assessment"
	boxCLIPollEvery   = 3 * time.Second
	boxCLIHTTPTimeout = 60 * time.Second
	// boxCLIAnswerMax bounds what the command reads of one daemon answer.
	boxCLIAnswerMax = 16 << 20
)

func init() {
	securityAssessBoxCmd = newSecurityAssessBoxCmd
}

// boxCLIFlags are the verb's flags.
type boxCLIFlags struct {
	configPath, project, subdir, sandbox string
	steps                                []string
	consent, planOnly, wait, asJSON      bool
	timeout                              time.Duration
	// repo and commit name a repository at a pinned commit instead of the folder.
	repo, commit string
	// testCommand is the tests step's command; appStart, appPort and appPath start the
	// app and name where the app scan begins.
	testCommand, appStart, appPath string
	appPort                        int
	// reviewModel names the model of the review step ("provider:model").
	reviewModel string
	// runConfirm, dastAccept and reviewConfirm are the person's ticks for the steps that
	// run the project's code, scan the running app and send files to a model.
	runConfirm, dastAccept, reviewConfirm bool
	// noExtraHosts leaves the extra hosts out of every box of this run.
	noExtraHosts bool
}

func newSecurityAssessBoxCmd() *cobra.Command {
	var f boxCLIFlags
	cmd := &cobra.Command{
		Use:   "box",
		Short: "Assess a project inside a remote sandbox box: scan a copy of it there and read the results back",
		Long: "Copies the project's files (the upload rules: no .git folder, no credential-shaped file, nothing the project's ignore rules exclude)\n" +
			"into a box on a remote sandbox you have connected, scans them there with the pinned scanners (Opengrep, and with --steps also\n" +
			"osv-scanner and Trivy), and runs Observer's own secret detectors over the same files on this machine. The scan box has no network\n" +
			"and your code never runs in it. The box's real network and isolation are read back from the provider before any file goes in; a\n" +
			"box with more than was asked for is deleted and nothing is copied. The results come back to this project's run folder and the\n" +
			"report, and every box is deleted however the run ends.\n\n" +
			"The sandbox is any hosted row that can run a command in a box, write files into it and report the network and isolation it\n" +
			"really gave it (the plan lists the rows and why one is not offered). With one eligible row it is used; with several, name it\n" +
			"with --sandbox. A static scan counts only when the scanner's own self-test and Observer's per-run sample both come back\n" +
			"flagged; otherwise the step reads unknown or not run, never clean.\n\n" +
			"Steps that run the project's own code (--steps tests, dast) use a second box, made from a saved profile, that reaches only the\n" +
			"package hosts; what they print is evidence from code that could have lied, not a result, and each needs your tick\n" +
			"(--run-confirm, and for the app scan --dast-accept). With --repo and --commit a box that reaches only the git hosts fetches a\n" +
			"repository at a pinned commit instead of the folder, and the files go the same way. With --review-model PROVIDER:MODEL a model reads\n" +
			"a bounded selection of the files in a separate box that holds only a placeholder for the model's key; the selected files go to\n" +
			"that provider, which needs --review-confirm, and the review is the model's opinion, kept apart from the scanners' findings.\n" +
			"Beyond the strict host lists, a box may reach proxy.golang.org and sum.golang.org (Go modules for a Go project's tests) and\n" +
			"gitlab.com or bitbucket.org (to fetch from there), each only where it applies; --no-extra-hosts leaves them out for this run and\n" +
			"security.assessments.box_extra_hosts = false for every run. Make the saved profiles with `box profiles --create`.\n\n" +
			"The command prints the plan and the sentences that say what leaves this machine, to whom and when it is deleted. It starts\n" +
			"nothing until you pass --consent, which is your tick on those sentences. Use --plan to stop at the plan. The daemon must be\n" +
			"running (observer start). The box assessment is off until security.assessments.box_enabled is true.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: false,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSecurityAssessBox(cmd.Context(), cmd.OutOrStdout(), f)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.configPath, "config", "", "config file path (default: the usual lookup)")
	fl.StringVar(&f.project, "project", ".", "the project folder (a project Observer knows); a folder inside a project assesses only that folder")
	fl.StringVar(&f.subdir, "subdir", "", "assess only this folder of the project (slash-separated, relative to the project root)")
	fl.StringVar(&f.sandbox, "sandbox", "", "the sandbox row to use (default: the one eligible row; the plan lists them)")
	fl.StringSliceVar(&f.steps, "steps", nil, "steps to run: sast, sca, iac, secrets, tests, dast, review (default: the box_steps setting; --step is the same flag)")
	fl.BoolVar(&f.consent, "consent", false, "your consent that a copy of the project leaves this machine for the sandbox provider the plan names")
	fl.StringVar(&f.repo, "repo", "", "assess a repository (https address) at a pinned commit instead of the folder; needs --commit")
	fl.StringVar(&f.commit, "commit", "", "the full 40-character commit of --repo")
	fl.StringVar(&f.testCommand, "test-command", "", "the command that runs the project's tests (step tests)")
	fl.StringVar(&f.appStart, "app-start", "", "the command that starts the app inside the run box (step dast)")
	fl.IntVar(&f.appPort, "app-port", 0, "the port the app listens on (step dast)")
	fl.StringVar(&f.appPath, "app-path", "", "the path the app scan starts from (default /)")
	fl.StringVar(&f.reviewModel, "review-model", "", "add the model review step with this model, as provider:model (providers: nvidia, mistral, openai, openrouter, zen)")
	fl.BoolVar(&f.runConfirm, "run-confirm", false, "your tick that the project's own code will run in a box (needed for tests and dast)")
	fl.BoolVar(&f.dastAccept, "dast-accept", false, "your tick that an active scan of the app runs inside the box (needed for dast)")
	fl.BoolVar(&f.reviewConfirm, "review-confirm", false, "your tick that the selected files go to the review model's provider (needed for the review)")
	fl.BoolVar(&f.noExtraHosts, "no-extra-hosts", false, "leave the extra hosts (Go modules, GitLab, Bitbucket) out of every box of this run")
	fl.BoolVar(&f.planOnly, "plan", false, "print the plan and stop")
	fl.BoolVar(&f.wait, "wait", false, "wait for the run to end and print its results")
	fl.DurationVar(&f.timeout, "timeout", 60*time.Minute, "with --wait: how long to wait")
	fl.BoolVar(&f.asJSON, "json", false, "print the daemon's answer as JSON")
	// --step is --steps (one step or a comma-separated list, as the fork's command spelt it).
	fl.SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		if name == "step" {
			name = "steps"
		}
		return pflag.NormalizedName(name)
	})
	cmd.AddCommand(newSecurityAssessBoxProfilesCmd(), newSecurityAssessBoxInstallNucleiCmd())
	return cmd
}

// boxCLIClient is the daemon connection of one invocation.
type boxCLIClient struct {
	t     daemonTarget
	http  *http.Client
	token string
}

func newBoxCLIClient(ctx context.Context, configPath string) (*boxCLIClient, error) {
	t := resolveDaemonHandoff(ctx, configPath)
	if !t.Use {
		return nil, errors.New("no daemon is running for this machine's database: start it with `observer start`, then run this again (the box assessment runs inside the daemon)")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &boxCLIClient{t: t, http: &http.Client{Timeout: boxCLIHTTPTimeout}, token: hex.EncodeToString(b)}, nil
}

// do sends one request to the daemon and returns the body and status. The body is
// read up to boxCLIAnswerMax and no further.
func (c *boxCLIClient) do(ctx context.Context, method, p string, q url.Values, body any) ([]byte, int, error) {
	u := c.t.Base + p
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd) //nolint:gosec // G704: this node's own dashboard address from its config
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(setupApplyConfirmHeader, c.token)
	req.AddCookie(&http.Cookie{Name: setupApplyConfirmCookie, Value: c.token}) //nolint:gosec // G124: a request cookie (the double-submit half)
	c.t.setDBIdentity(req)
	resp, err := c.http.Do(req) //nolint:gosec // G704: the request built above
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if isDBIdentityRefusal(resp, c.t.DBIdentity) {
		return nil, resp.StatusCode, errors.New("the daemon at this address serves another database")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, boxCLIAnswerMax))
	return raw, resp.StatusCode, err
}

// boxRootHash resolves the project folder to the root the daemon knows the project
// by (the git root) and its hash, and the folder inside that root the person named:
// sub is "" when the folder is the project's root, else the slash-separated path of
// the folder below it. The assessment uses that folder as its root; results are kept
// under the project's root.
func boxRootHash(dir string) (root, sub, hash string, err error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", "", "", err
	}
	root, ok := git.FindRoot(abs)
	if !ok {
		root = abs
	}
	if rel, rerr := filepath.Rel(root, abs); rerr == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		sub = filepath.ToSlash(rel)
	}
	return root, sub, secposture.ProjectRootHash(root), nil
}

// boxPlanAnswer is the part of the plan the command reads.
type boxPlanAnswer struct {
	RunID  string `json:"run_id"`
	OK     bool   `json:"ok"`
	Rule   string `json:"rule"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
	Box    *struct {
		Enabled   bool   `json:"enabled"`
		Available bool   `json:"available"`
		Provider  string `json:"provider"`
		Scope     string `json:"scope"`
		Minutes   int    `json:"minutes"`
		// DailyMinutes and UsedMinutes are the row's daily box-minute limit and what
		// today has used of it.
		DailyMinutes int  `json:"daily_minutes"`
		UsedMinutes  int  `json:"used_minutes"`
		ScanBox      bool `json:"scan_box"`
		RunBox       bool `json:"run_box"`
		FetchBox     bool `json:"fetch_box"`
		ReviewBox    bool `json:"review_box"`
		// CanOfferProfiles says a saved profile a step needs is missing and the row can
		// make it.
		CanOfferProfiles bool `json:"can_offer_profiles"`
		Review           struct {
			Model     string `json:"model"`
			Host      string `json:"host"`
			Words     string `json:"words"`
			CostWords string `json:"cost_words"`
		} `json:"review"`
		ExtraHosts struct {
			On    bool   `json:"on"`
			Words string `json:"words"`
		} `json:"extra_hosts"`
		Steps []struct {
			ID       string `json:"id"`
			Title    string `json:"title"`
			Where    string `json:"where"`
			Trust    string `json:"trust"`
			Selected bool   `json:"selected"`
			Runs     bool   `json:"runs"`
			Reason   string `json:"reason"`
		} `json:"steps"`
		Rows []struct {
			ID        string `json:"id"`
			Label     string `json:"label"`
			Eligible  bool   `json:"eligible"`
			Reason    string `json:"reason"`
			Connected bool   `json:"connected"`
			Chosen    bool   `json:"chosen"`
		} `json:"rows"`
		Request struct {
			Steps  []string `json:"steps"`
			Subdir string   `json:"subdir"`
		} `json:"request"`
		// RemoteCloneAllowed says the settings let a box clone a repository.
		RemoteCloneAllowed bool `json:"remote_clone_allowed"`
		Upload             struct {
			Files    int   `json:"files"`
			Bytes    int64 `json:"bytes"`
			Excluded int   `json:"excluded"`
		} `json:"upload"`
		Consent []string `json:"consent"`
		Limits  []string `json:"limits"`
	} `json:"box"`
}

// boxQueryFor builds the plan's query from the flags.
func boxQueryFor(hash, sub string, f boxCLIFlags) url.Values {
	q := url.Values{"kind": {boxCLIKind}, "project": {hash}}
	if len(f.steps) > 0 {
		q.Set("steps", strings.Join(f.steps, ","))
	}
	if sub != "" && f.repo == "" {
		q.Set("subdir", sub)
	}
	if f.sandbox != "" {
		q.Set("sandbox", f.sandbox)
	}
	for k, v := range map[string]string{
		"test_command": f.testCommand, "app_start": f.appStart, "app_path": f.appPath, "repo_url": f.repo, "commit": f.commit,
		"review_model": f.reviewModel,
	} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if f.appPort > 0 {
		q.Set("app_port", strconv.Itoa(f.appPort))
	}
	for k, v := range map[string]bool{"run_confirm": f.runConfirm, "dast_accept": f.dastAccept, "review_confirm": f.reviewConfirm, "no_extra_hosts": f.noExtraHosts} {
		if v {
			q.Set(k, "1")
		}
	}
	return q
}

// boxSubdir is the folder inside the project the run uses as its root: --subdir
// when given, else the folder --project names below the project's root.
func boxSubdir(flagSub, folderSub string) string {
	if s := strings.Trim(strings.TrimSpace(filepath.ToSlash(flagSub)), "/"); s != "" {
		return s
	}
	return folderSub
}

func runSecurityAssessBox(ctx context.Context, out io.Writer, f boxCLIFlags) error {
	root, folderSub, hash, err := boxRootHash(f.project)
	if err != nil {
		return err
	}
	sub := boxSubdir(f.subdir, folderSub)
	if f.repo != "" {
		// A repository run has no folder of the project: the files come from the repository.
		sub = ""
	}
	c, err := newBoxCLIClient(ctx, f.configPath)
	if err != nil {
		return err
	}
	raw, status, err := c.do(ctx, http.MethodGet, "/api/security/assessments/plan", boxQueryFor(hash, sub, f), nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("the daemon refused the plan (%d): %s", status, boxRefusedWords(raw))
	}
	var plan boxPlanAnswer
	if err := json.Unmarshal(raw, &plan); err != nil {
		return fmt.Errorf("the daemon's plan is not what was expected: %w", err)
	}
	if !f.asJSON {
		printBoxPlan(out, root, sub, plan)
	}
	if !plan.OK || plan.Box == nil {
		if f.asJSON {
			_, _ = out.Write(append(raw, '\n'))
		}
		return fmt.Errorf("not started (%s): %s%s", plan.Code, plan.Reason, boxCLIRefusalHint(plan.Code))
	}
	if f.planOnly {
		if f.asJSON {
			_, _ = out.Write(append(raw, '\n'))
		}
		return nil
	}
	if !f.consent {
		return errors.New("not started: the box assessment copies the project to the sandbox provider the plan names, and nothing is copied until you agree. Read the sentences above, then run this again with --consent")
	}
	body := map[string]any{
		"assessment": boxCLIKind, "project_root_hash": hash, "run_id": plan.RunID,
		"box": secassess.BoxRequest{
			Steps: plan.Box.Request.Steps, Subdir: plan.Box.Request.Subdir, Sandbox: chosenBoxRow(plan), Consent: true, Confirm: plan.Box.Scope,
			TestCommand: f.testCommand, AppStart: f.appStart, AppPort: f.appPort, AppPath: f.appPath, RunConfirm: f.runConfirm, DASTAccept: f.dastAccept,
			RepoURL: f.repo, Commit: f.commit, ReviewModel: f.reviewModel, ReviewConfirm: f.reviewConfirm, NoExtraHosts: f.noExtraHosts,
		},
	}
	lraw, status, err := c.do(ctx, http.MethodPost, "/api/security/assessments/launch", nil, body)
	if err != nil {
		return err
	}
	if status == http.StatusAccepted {
		// A launch an agent's shell started waits for a person: say how one confirms
		// it and exit with the status the launch verbs use for a held launch.
		fmt.Fprintln(out, boxHeldWords(lraw))
		return exitErr(launchExitPending)
	}
	if status != http.StatusOK {
		return fmt.Errorf("the launch was refused (%d): %s", status, boxRefusedWords(lraw))
	}
	if !f.asJSON {
		fmt.Fprintf(out, "Started run %s. It copies the files into a box and deletes the box when it is done.\n", plan.RunID)
	}
	if !f.wait {
		if f.asJSON {
			_, _ = out.Write(append(lraw, '\n'))
		}
		return nil
	}
	return waitBoxRun(ctx, out, c, plan.RunID, f)
}

// chosenBoxRow is the id of the row the plan chose ("" when it chose none).
func chosenBoxRow(p boxPlanAnswer) string {
	if p.Box == nil {
		return ""
	}
	for _, r := range p.Box.Rows {
		if r.Chosen {
			return r.ID
		}
	}
	return ""
}

func printBoxPlan(out io.Writer, root, sub string, p boxPlanAnswer) {
	if sub != "" {
		fmt.Fprintf(out, "Box assessment of the folder %s inside the project %s\n", filepath.Join(root, filepath.FromSlash(sub)), root)
		fmt.Fprintf(out, "  only that folder is copied and scanned; paths in the report are relative to it; results are kept under %s\n", filepath.Join(root, ".observer", "assessments"))
	} else {
		fmt.Fprintf(out, "Box assessment of %s\n", root)
	}
	b := p.Box
	if b == nil {
		return
	}
	if b.Provider != "" {
		fmt.Fprintf(out, "  sandbox: %s\n", b.Provider)
	}
	if len(b.Rows) > 0 && (b.Provider == "" || !p.OK) {
		for _, r := range b.Rows {
			if r.Eligible {
				fmt.Fprintf(out, "  sandbox row %s (%s): can run the assessment\n", r.ID, r.Label)
			} else {
				fmt.Fprintf(out, "  sandbox row %s (%s): not offered. %s\n", r.ID, r.Label, r.Reason)
			}
		}
	}
	if b.ScanBox || b.RunBox || !p.OK {
		fmt.Fprintf(out, "  upload: %d files, %d bytes, %d kept out\n", b.Upload.Files, b.Upload.Bytes, b.Upload.Excluded)
	} else {
		// No step of this plan puts the project's files in a scan or run box (the secrets
		// step reads them on this machine, and the model review sends its own bounded
		// selection): the folder's size is only what the steps will look at.
		fmt.Fprintf(out, "  files in scope: %d files, %d bytes, %d kept out; no file is copied into a scan or run box by these steps\n", b.Upload.Files, b.Upload.Bytes, b.Upload.Excluded)
	}
	for _, s := range b.Steps {
		switch {
		case s.Runs:
			fmt.Fprintf(out, "  [x] %s (%s)\n", s.Title, boxWhereWords(s.Where))
		case s.Selected:
			fmt.Fprintf(out, "  [ ] %s: %s\n", s.Title, s.Reason)
		}
	}
	if b.ReviewBox || b.Review.Model != "" {
		fmt.Fprintf(out, "  model review (the model's opinion, kept apart from the scanners' findings): %s\n", b.Review.Model)
		for _, w := range []string{b.Review.Words, b.Review.CostWords} {
			if w != "" {
				fmt.Fprintf(out, "    %s\n", w)
			}
		}
	}
	if w := b.ExtraHosts.Words; w != "" {
		fmt.Fprintf(out, "  extra hosts: %s\n", w)
		if b.ExtraHosts.On {
			fmt.Fprintln(out, "    (--no-extra-hosts leaves them out of this run; security.assessments.box_extra_hosts = false leaves them out of every run)")
		}
	}
	if b.CanOfferProfiles {
		fmt.Fprintln(out, "  a saved profile this plan needs is missing (or lacks an extra host): make it with `observer security assess box profiles --create`")
	}
	if b.Minutes > 0 {
		if b.DailyMinutes > 0 {
			fmt.Fprintf(out, "  box minutes at most: %d (today %d of %d used)\n", b.Minutes, b.UsedMinutes, b.DailyMinutes)
		} else {
			fmt.Fprintf(out, "  box lifetime at most: %d minutes\n", b.Minutes)
		}
	}
	for _, line := range b.Consent {
		fmt.Fprintf(out, "  %s\n", line)
	}
}

// boxWhereWords says where a step runs.
func boxWhereWords(where string) string {
	if where == string(secassess.BoxOnDaemon) {
		return "on this machine"
	}
	return "in the box"
}

// boxRunsAnswer is the part of the run list the wait reads.
type boxRunsAnswer struct {
	Runs []struct {
		ID  string `json:"id"`
		Box *struct {
			Live      bool           `json:"live"`
			StopWhy   string         `json:"stop_why"`
			StopWords string         `json:"stop_words"`
			BoxesGone bool           `json:"boxes_gone"`
			Leftover  bool           `json:"box_leftover"`
			Files     int            `json:"files"`
			Scanned   int            `json:"scanned"`
			Findings  int            `json:"findings"`
			Results   []boxResultRow `json:"results"`
			EndedAt   *time.Time     `json:"ended_at"`
		} `json:"box"`
	} `json:"runs"`
}

// boxResultRow is one step's row of the run list.
type boxResultRow struct {
	Step     string `json:"step"`
	Status   string `json:"status"`
	Reason   string `json:"reason"`
	Findings int    `json:"findings"`
	Ignored  int    `json:"ignored"`
	Engine   string `json:"engine"`
	Version  string `json:"version"`
	Files    int    `json:"files"`
	// FilesGiven is how many files the step was given (0 when it did not say).
	FilesGiven int `json:"files_given"`
	// Copied is how many of the project's files were copied into the box for the step (0 when it
	// did not say).
	Copied int `json:"copied"`
	// Model, Comments, CostWords and HostWords are the review step's: the model, how many of
	// its comments were kept (never counted as findings), what the call cost and what the
	// model's host said when it refused.
	Model     string `json:"model"`
	Comments  int    `json:"comments"`
	CostWords string `json:"cost_words"`
	HostWords string `json:"host_words"`
}

// boxFileCounts are the two true counts of a run's files: how many were copied into a box
// and how many the steps read (a step that runs on this machine copies nothing).
type boxFileCounts struct {
	Copied, Scanned int
}

// waitBoxRun polls the run until it ends and prints what it found.
func waitBoxRun(ctx context.Context, out io.Writer, c *boxCLIClient, runID string, f boxCLIFlags) error {
	deadline := time.Now().Add(f.timeout)
	for {
		raw, status, err := c.do(ctx, http.MethodGet, "/api/security/assessments", nil, nil)
		if err == nil && status == http.StatusOK {
			var l boxRunsAnswer
			if json.Unmarshal(raw, &l) == nil {
				for _, r := range l.Runs {
					if r.ID != runID || r.Box == nil || r.Box.Live || r.Box.EndedAt == nil {
						continue
					}
					return printBoxResult(out, runID, r.Box.Results, r.Box.StopWords, boxFileCounts{Copied: r.Box.Files, Scanned: r.Box.Scanned}, r.Box.Findings, r.Box.BoxesGone, r.Box.Leftover, f.asJSON, raw)
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("run %s is still going after %s; it keeps running in the daemon (see the Code security page)", runID, f.timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(boxCLIPollEvery):
		}
	}
}

// boxCLIRefusalHint is what a command line adds to a refusal whose words speak of the
// dashboard's plan: the plan's Sandbox field is the --sandbox flag here.
func boxCLIRefusalHint(code string) string {
	if code == secassess.BoxRefusalSeveralRows {
		return " (on the command line, name it with --sandbox)"
	}
	return ""
}

// boxEndLine is the first line printed when a run has ended. It says what happened to the
// files as it was: a run whose steps all ran on this machine copied none into a box and
// still read the project's files, and "0 files were copied" alone would read as "nothing
// was looked at".
func boxEndLine(runID string, n boxFileCounts, findings int, gone bool) string {
	var files string
	switch {
	case n.Copied > 0 && n.Scanned > 0 && n.Scanned != n.Copied:
		files = fmt.Sprintf("%d files were copied into a box (the steps read up to %d)", n.Copied, n.Scanned)
	case n.Copied > 0:
		files = fmt.Sprintf("%d files were copied into a box", n.Copied)
	case n.Scanned > 0:
		files = fmt.Sprintf("%d files were read on this machine and none was copied into a box", n.Scanned)
	default:
		files = "no file was copied into a box and no step read the files"
	}
	return fmt.Sprintf("Run %s ended; %s; %d findings in all; boxes deleted: %v.", runID, files, findings, gone)
}

// boxStepWords is the status sentence of one step of the run list: the review's counts
// its comments (a model's opinion, never findings), every other step its findings and
// the files it read.
func boxStepWords(r boxResultRow) string {
	st := secassess.BoxStatus(r.Status)
	if r.Step == string(secassess.BoxReview) {
		return secassess.BoxStatusWordsCount(st, r.Reason, r.Comments)
	}
	return secassess.BoxStatusWordsCopied(st, r.Reason, r.Findings, r.Files, r.FilesGiven, r.Copied)
}

func printBoxResult(out io.Writer, runID string, results []boxResultRow, stopWords string, n boxFileCounts, findings int, gone, leftover, asJSON bool, rawList []byte) error {
	if asJSON {
		_, _ = out.Write(append(rawList, '\n'))
	} else {
		fmt.Fprintln(out, boxEndLine(runID, n, findings, gone))
		if stopWords != "" {
			fmt.Fprintf(out, "  stopped: %s\n", stopWords)
		}
		for _, r := range results {
			fmt.Fprintf(out, "  %-8s %s", r.Step, boxStepWords(r))
			if r.Engine != "" {
				fmt.Fprintf(out, " [%s %s]", r.Engine, r.Version)
			}
			if r.Ignored > 0 {
				fmt.Fprintf(out, " (%d ignored by the project's own rules)", r.Ignored)
			}
			if adv := secassess.BoxStatusAdvice(secassess.BoxStatus(r.Status), r.Reason); adv != "" {
				fmt.Fprintf(out, ". %s", adv)
			}
			fmt.Fprintln(out)
			if r.Step == string(secassess.BoxReview) {
				if r.Model != "" {
					fmt.Fprintf(out, "           model: %s (the model's opinion, kept apart from the scanners' findings)\n", r.Model)
				}
				for _, w := range []string{r.HostWords, r.CostWords} {
					if w != "" {
						fmt.Fprintf(out, "           %s\n", w)
					}
				}
			}
		}
		fmt.Fprintln(out, "\nThe report and the SARIF file are in the run folder and on the Code security page.")
	}
	if leftover || !gone {
		return errors.New("the sandbox did not report a box deleted: see `observer sandbox hosted leftovers`")
	}
	return nil
}

// boxHeldWords reads the held launch's answer and says how a person confirms it.
func boxHeldWords(raw []byte) string {
	var h struct {
		Pending struct {
			ID        string `json:"id"`
			ExpiresAt string `json:"expires_at"`
		} `json:"pending"`
	}
	if json.Unmarshal(raw, &h) != nil || h.Pending.ID == "" {
		return "the launch was held for a person to confirm (it was started from an agent's shell): " + strings.TrimSpace(string(raw))
	}
	w := "The launch was held for a person to confirm, because it was started from an agent's shell. Nothing started and no box was made. A person confirms it on the Terminals page, or runs: observer terminals confirm " + h.Pending.ID
	if h.Pending.ExpiresAt != "" {
		w += " (it waits until " + h.Pending.ExpiresAt + ")"
	}
	return w + "."
}

// boxRefusedWords reads a refusal's own sentence out of the daemon's answer.
func boxRefusedWords(raw []byte) string {
	var r struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if json.Unmarshal(raw, &r) == nil {
		for _, s := range []string{r.Reason, r.Error, r.Message} {
			if s != "" {
				return s
			}
		}
	}
	return strings.TrimSpace(string(raw))
}

// boxProfileLines is what creating the profiles did, one plain line each.
func boxProfileLines(res []dashapi.BoxProfileResult) []string {
	out := make([]string, 0, len(res))
	for _, r := range res {
		switch {
		case r.Problem != "":
			out = append(out, r.Name+": could not be made. "+r.Problem)
		case r.Created && len(r.Left) > 0:
			out = append(out, r.Name+": created without "+strings.Join(r.Left, ", ")+", which your organization's network list does not allow. A box from it reaches only the other hosts; the plan shows them.")
		case r.Created:
			out = append(out, r.Name+": created.")
		case r.Updated && len(r.Left) > 0:
			out = append(out, r.Name+": was already there; added "+boxAddedWhy(r.Added)+". Left out "+strings.Join(r.Left, ", ")+", which your organization's network list does not allow.")
		case r.Updated:
			out = append(out, r.Name+": was already there; added "+boxAddedWhy(r.Added)+". A run uses each only where it applies, and you can switch them off.")
		case len(r.Left) > 0:
			out = append(out, r.Name+": was already there; it does not reach "+strings.Join(r.Left, ", ")+", which your organization's network list does not allow.")
		default:
			out = append(out, r.Name+": was already there.")
		}
	}
	return out
}

// boxAddedWhy names extra hosts added to a profile with why: "proxy.golang.org,
// sum.golang.org (Go modules for your tests)".
func boxAddedWhy(hosts []string) string {
	var es []secassess.BoxExtraHost
	for _, h := range hosts {
		if e, ok := secassess.BoxExtraHostOf(h); ok {
			es = append(es, e)
		}
	}
	return strings.TrimPrefix(secassess.BoxExtraHostsWords(es), "Allowed: ")
}

// newSecurityAssessBoxProfilesCmd is `box profiles`: it lists the saved profiles the
// box assessment makes its run, fetch and review boxes from, and with --create asks the
// daemon to make the ones the node lacks. Creating them is a person's action (R-165):
// a review profile links a model key as a secret.
func newSecurityAssessBoxProfilesCmd() *cobra.Command {
	var configPath, review, sandbox string
	var create bool
	cmd := &cobra.Command{
		Use:   "profiles",
		Short: "Show, or with --create make, the saved sandbox profiles the box assessment uses",
		Long: "A box that runs the project's code, fetches a repository or asks a model is made from a saved profile on your sandbox: \"" + secassess.BoxProfileRun + "\"\n" +
			"(reaches only the package hosts, with git, make, python, node and go) and \"" + secassess.BoxProfileFetch + "\" (reaches only the git hosts; it\n" +
			"fetches one repository commit). The scan box needs none. A box made from a profile gets the network the sandbox derives for it\n" +
			"(the profile's hosts plus any bound secret's hosts), and the plan refuses a run or fetch profile that links a secret, because those\n" +
			"boxes carry none. Creating the profiles is a person's action: this asks the daemon to make the ones that are missing. While the extra hosts\n" +
			"are on (Settings, Code security), it also adds to a profile that is already there the extra hosts it lacks (proxy.golang.org and\n" +
			"sum.golang.org to the run profile, gitlab.com and bitbucket.org to the fetch profile), where your organization's network list allows\n" +
			"them, and changes nothing else.\n\n" +
			"With --review PROVIDER it makes that provider's review profile instead (\"" + secassess.BoxReviewProfilePrefix + "PROVIDER\": reaches only the provider's host, links the\n" +
			"provider's key, such as NVIDIA_API_KEY). The key must already be a secret bound to the provider's host on the sandbox, so a box sees only a\n" +
			"placeholder. Linking a key is a person's action. The box assessment must be on (security.assessments.box_enabled).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			if !create {
				for _, s := range secassess.BoxProfileOffers() {
					fmt.Fprintf(out, "%s: %s (network %s, %s memory)\n", s.Name, s.About, s.Network, s.Memory)
				}
				for _, p := range secassess.BoxReviewProviders() {
					if spec, ok := secassess.BoxReviewProfileSpec(p); ok {
						fmt.Fprintf(out, "%s: %s (--review %s)\n", spec.Name, spec.About, p.ID)
					}
				}
				fmt.Fprintln(out, "Run with --create to make the ones missing on your sandbox.")
				return nil
			}
			c, err := newBoxCLIClient(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			offer := map[string]any{}
			if review != "" {
				offer["review"] = review
			}
			if sandbox != "" {
				offer["row"] = sandbox
			}
			raw, status, err := c.do(cmd.Context(), http.MethodPost, "/api/security/assessments/box-profiles", nil, offer)
			if err != nil {
				return err
			}
			if status != http.StatusOK {
				return fmt.Errorf("the daemon refused (%d): %s", status, boxRefusedWords(raw))
			}
			var res struct {
				Profiles []dashapi.BoxProfileResult `json:"profiles"`
			}
			if err := json.Unmarshal(raw, &res); err != nil {
				return fmt.Errorf("the daemon's answer could not be read: %w", err)
			}
			for _, l := range boxProfileLines(res.Profiles) {
				fmt.Fprintln(out, l)
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&configPath, "config", "", "config file path (default: the usual lookup)")
	fl.BoolVar(&create, "create", false, "create the missing profiles on the sandbox")
	fl.StringVar(&review, "review", "", "with --create: make this provider's review profile (nvidia, mistral, openai, openrouter, zen)")
	fl.StringVar(&sandbox, "sandbox", "", "the sandbox row to make them on (default: the one that makes boxes from a saved profile)")
	return cmd
}

// newSecurityAssessBoxInstallNucleiCmd is `box install-nuclei`: it puts the pinned
// nuclei release on this machine, downloaded through sandbox setup's egress lane, or
// from a zip the person names with --zip. Either way the zip is checked against the
// pinned size and sha256 before anything is unpacked, and the program is checked
// again, and again inside the box, before every app scan. An organization's machine
// takes only --zip (its scanners come from the org mirror).
func newSecurityAssessBoxInstallNucleiCmd() *cobra.Command {
	var zipPath, configPath string
	cmd := &cobra.Command{
		Use:   "install-nuclei",
		Short: "Put the pinned nuclei release on this machine, for the app scan step",
		Long: "The app scan step uses nuclei " + secengine.NucleiVersion + ", pinned to one release. With no flag this downloads\n" +
			secengine.NucleiURL() + "\n(HTTPS to github.com and its release-asset hosts only, capped at the pin's size); with --zip it uses a zip you\n" +
			"downloaded. The zip is checked against the pinned size and sha256 and only then unpacked (the one program). The program\n" +
			"is checked again, and again inside the box, before every scan. An organization's machine takes only --zip.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			var dst string
			var err error
			if zipPath != "" {
				dst, err = installNuclei(zipPath)
			} else {
				if why := boxNucleiBlockedFor(cmd.Context(), configPath); why != "" {
					return errors.New(why)
				}
				fmt.Fprintln(out, nucleiConsentText())
				dst, err = downloadNuclei(cmd.Context())
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "nuclei %s installed at %s\n", secengine.NucleiVersion, dst)
			return nil
		},
	}
	cmd.Flags().StringVar(&zipPath, "zip", "", "use this downloaded "+secengine.NucleiAsset+" instead of downloading it")
	cmd.Flags().StringVar(&configPath, "config", "", "config file path (default: the usual lookup)")
	return cmd
}
