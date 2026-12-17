//go:build !sbo_omit_security && !sbo_omit_security_cloud

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	extrunhost "github.com/marmutapp/superbased-observer/internal/extrun/host"
	"github.com/marmutapp/superbased-observer/internal/integration"
	"github.com/marmutapp/superbased-observer/internal/seccloud"
	"github.com/marmutapp/superbased-observer/internal/seccloudapi"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secsubject"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_cloud.go is `observer security cloud` (component security.cloud,
// security gap closure plan lane C2): cloud posture checks with the
// person's own Prowler. An account is registered once with an accept that
// names it; a scan finds prowler on PATH, checks its version, lists the
// checks it would run and runs it through the shared hardened runner with
// the argument list seccloud builds and checks, then reads its OCSF
// results. Prowler's results from CI can be imported for a registered
// account instead. Results about another account are refused whole. A
// cloud account is a subject (lane T0): its findings live under
// "cloud:<provider>:<account>", and a check that ran closes the account's
// older findings of that check only. A person starts every scan and every
// registration (guard rule R-165).

// cloudScanTimeout is a scan's default wall-time cap (a large account takes
// a while); --timeout changes it.
const cloudScanTimeout = 60 * time.Minute

// cloudOutputCap bounds Prowler's stdout and stderr (its progress and
// summary; the results go to a file).
const cloudOutputCap = 16 << 20

// cloudErrTail is how much of Prowler's error output is shown.
const cloudErrTail = 4 << 10

// prowlerSpec finds the person's prowler on PATH.
var prowlerSpec = integration.BinaryResolveSpec{
	Names:      integration.BinaryNames{Unix: []string{"prowler"}, Windows: []string{"prowler.exe"}},
	NoNpmProbe: true,
}

// cloudPostureEnv is an open store for the cloud verbs.
type cloudPostureEnv struct {
	st      *store.Store
	cleanup func()
}

func openCloudPostureEnv(ctx context.Context, configPath string) (*cloudPostureEnv, error) {
	if !securitySelected(componentSnapshotFor(configPath), seccloud.ComponentID) {
		return nil, errCloudNotSelected
	}
	_, database, cleanup, err := loadConfigAndDB(ctx, configPath)
	if err != nil {
		return nil, err
	}
	return &cloudPostureEnv{st: store.New(database), cleanup: cleanup}, nil
}

var errCloudNotSelected = fmt.Errorf("%s is not selected: add it under [components] in your config (observer components status)", seccloud.ComponentID)

// cloudRootHash is the findings hash of an account subject id.
func cloudRootHash(subjectID string) string {
	return secposture.ProjectRootHash(secsubject.Subject{Kind: secsubject.KindCloud, ID: subjectID}.Key())
}

// accounts returns the registered accounts (and withdrawn ones, with a zero
// AcceptedAt), with their stored rows.
func (e *cloudPostureEnv) accounts(ctx context.Context) ([]seccloud.Account, []store.SecSubject, error) {
	rows, err := e.st.SecSubjects(ctx, []string{string(secsubject.KindCloud)})
	if err != nil {
		return nil, nil, err
	}
	var accts []seccloud.Account
	var kept []store.SecSubject
	for _, r := range rows {
		if a, ok := seccloud.FromSettings(r.Label, r.Settings); ok {
			accts = append(accts, a)
			kept = append(kept, r)
		}
	}
	return accts, kept, nil
}

// account returns the registered account of a subject id ("aws:1234...").
func (e *cloudPostureEnv) account(ctx context.Context, subjectID string) (seccloud.Account, store.SecSubject, error) {
	row, ok, err := e.st.SecSubject(ctx, cloudRootHash(subjectID))
	if err != nil {
		return seccloud.Account{}, row, err
	}
	if !ok {
		return seccloud.Account{}, row, seccloud.ErrNotRegistered
	}
	a, ok := seccloud.FromSettings(row.Label, row.Settings)
	if !ok || !a.Registered() || a.SubjectID() != subjectID {
		return seccloud.Account{}, row, seccloud.ErrNotRegistered
	}
	return a, row, nil
}

// register records an account. accept must repeat the account id; without
// it nothing is recorded and the sentence to accept is returned.
func (e *cloudPostureEnv) register(ctx context.Context, a seccloud.Account, accept string) (seccloud.Account, error) {
	if err := a.Validate(); err != nil {
		return a, err
	}
	// A cloud id is the same id in any case (an Azure subscription id pasted
	// in capitals), and it names the account's findings: one spelling.
	a.ID = strings.ToLower(a.ID)
	if strings.ToLower(accept) != a.ID {
		return a, &cloudAcceptError{text: seccloud.AcceptText(a)}
	}
	now := time.Now().UTC().Truncate(time.Second)
	a.AcceptedAt = now
	sub := a.Subject()
	if err := sub.Validate(); err != nil {
		return a, err
	}
	return a, e.st.UpsertSecSubject(ctx, store.SecSubject{
		RootHash: cloudRootHash(sub.ID), Kind: string(sub.Kind), ID: sub.ID,
		Label: secsubject.CleanLabel(sub.Kind, sub.Label), Settings: sub.Settings,
	}, time.Time{}, now)
}

// remove withdraws an account's registration: scans and imports refuse it
// until it is registered again. Its findings stay.
func (e *cloudPostureEnv) remove(ctx context.Context, subjectID string) error {
	a, row, err := e.account(ctx, subjectID)
	if err != nil {
		return err
	}
	a.AcceptedAt = time.Time{}
	return e.st.UpsertSecSubject(ctx, store.SecSubject{
		RootHash: row.RootHash, Kind: row.Kind, ID: row.ID, Label: row.Label, Settings: a.Settings(),
	}, time.Time{}, time.Now())
}

// cloudAcceptError carries the sentence a registration needs accepted.
type cloudAcceptError struct{ text string }

func (e *cloudAcceptError) Error() string {
	return "registration needs your accept, which names the account"
}

// cloudScanReport is one finished scan or import.
type cloudScanReport struct {
	SubjectID    string           `json:"subject_id"`
	RootHash     string           `json:"root_hash"`
	Label        string           `json:"label"`
	Imported     bool             `json:"imported"`
	Engine       string           `json:"engine,omitempty"`
	Prowler      string           `json:"prowler_version,omitempty"`
	Results      seccloud.Results `json:"-"`
	New          int              `json:"new"`
	Closed       int              `json:"closed"`
	ProwlerError string           `json:"prowler_error,omitempty"`
	Result       secscan.Result   `json:"result"`
}

// Reasons a scan ends with before any result.
const (
	cloudReasonNotInstalled = "not_installed"
	cloudReasonUntested     = "prowler_version_untested"
	cloudReasonFailed       = "prowler_failed"
	cloudReasonNoFile       = "no_results_file"
	cloudReasonListNotRun   = "check_list_unknown_not_run"
)

// cloudReasonWords are the reasons in words.
var cloudReasonWords = map[string]string{
	cloudReasonNotInstalled: "Prowler is not installed on this machine (install the tested version with observer security cloud install-prowler, or Install Prowler on the Cloud card)",
	cloudReasonUntested:     "this Prowler version's results were not checked (Observer was checked with Prowler " + seccloud.TestedVersion + ")",
	cloudReasonFailed:       "Prowler stopped with an error before it finished",
	cloudReasonNoFile:       "Prowler wrote no results file",
	// Read runs not checked in full.
	seccloud.ReasonProwlerErrors:    "Prowler reported errors, so a region or a service may not have been read",
	seccloud.ReasonCheckListUnknown: "Prowler's list of checks could not be read",
	seccloud.ReasonNoResults:        "Prowler returned no result for any check",
	seccloud.ReasonPartlyChecked:    "some checks returned no result and are not checked",
	cloudReasonListNotRun:           "Prowler's list of checks could not be read, so a newer check that reads secrets could not be left out; the scan did not start (with Prowler " + seccloud.TestedVersion + " it runs)",
	// Observer's own checks (Hetzner Cloud, Scaleway, OVHcloud).
	seccloudapi.ReasonNoKey:        "no key for this account was found in your own command line config, so nothing was checked",
	seccloudapi.ReasonSignIn:       "the provider refused the key, so what it did not read is not checked",
	seccloudapi.ReasonUnreachable:  "the provider's API could not be reached or answered with an error, so nothing was checked",
	seccloudapi.ReasonWrongAccount: "the key signs in to another account or project than the one registered, so nothing was read",
	seccloudapi.ReasonNothingRead:  "the provider did not let the key read what the checks need (it may lack a read permission, or belong to another account or project), so nothing was checked",
}

func cloudReasonText(r string) string { return cloudReasonWords[r] }

// prowler is the found Prowler: its path and version.
type prowler struct {
	path    string
	version string
	tested  bool
	digest  string
	// managed: Observer's own install.
	managed bool
}

// findProwler finds the Prowler a scan runs: a tested Prowler on PATH,
// else Observer's own install (security_cloud_prowler_install.go), else an
// untested Prowler on PATH (its results then read not checked).
func findProwler(ctx context.Context) (prowler, bool) {
	onPath, ok := askProwler(ctx, extrun.Program{Spec: &prowlerSpec, AllowSymlink: true})
	if ok && onPath.tested {
		return onPath, true
	}
	if prog, found := managedProwlerProgram(); found {
		if m, mok := askProwler(ctx, extrun.Program{Path: prog}); mok && m.tested {
			m.managed = true
			return m, true
		}
	}
	return onPath, ok
}

// askProwler asks one Prowler its version.
func askProwler(ctx context.Context, prog extrun.Program) (prowler, bool) {
	r := extrunhost.NewRunner(extrunhost.Options{})
	run := r.Run(ctx, extrun.Request{
		Component: seccloud.ComponentID, Program: prog,
		Args: seccloud.VersionArgs, Env: extrun.EnvSpec{Inherit: seccloud.EnvInherit("")},
		Limits: extrun.Limits{Wall: 2 * time.Minute, StdoutBytes: 64 << 10, StderrBytes: 64 << 10},
	})
	if run.Path == "" || run.Outcome != extrun.OutcomeOK {
		return prowler{}, false
	}
	v, tested := seccloud.ParseVersion(string(run.Stdout))
	if v == "" {
		return prowler{}, false
	}
	return prowler{path: run.Path, version: v, tested: tested, digest: run.Digests.Binary}, true
}

// prowlerPath is the PATH a scan gives Prowler: its own directory (a pipx
// or virtualenv install keeps its Python there), the directories of the
// person's own cloud CLIs (Prowler's Azure login runs az), and the system
// directories.
func prowlerPath(p prowler) []string {
	dirs := []string{filepath.Dir(p.path)}
	for _, tool := range []string{"az", "gcloud"} {
		if lp, err := exec.LookPath(tool); err == nil {
			if abs, err := filepath.Abs(lp); err == nil {
				dirs = append(dirs, filepath.Dir(abs))
			}
		}
	}
	if runtime.GOOS != "windows" {
		dirs = append(dirs, "/usr/local/bin", "/usr/bin", "/bin")
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range dirs {
		if st, err := os.Stat(d); err == nil && st.IsDir() && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// cloudRunDir is a new run directory outside ~/.observer.
func cloudRunDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no user cache directory: %w", err)
	}
	root := filepath.Join(base, "superbased-observer", "scanners", "cloud", "runs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	dir := filepath.Join(root, hex.EncodeToString(b[:]))
	return dir, os.Mkdir(dir, 0o700)
}

// scan runs Prowler against a registered account and records the result.
func (e *cloudPostureEnv) scan(ctx context.Context, subjectID string, services []string, timeout time.Duration) (cloudScanReport, error) {
	a, row, err := e.account(ctx, subjectID)
	if err != nil {
		return cloudScanReport{SubjectID: subjectID}, err
	}
	rep := cloudScanReport{SubjectID: subjectID, Label: row.Label}
	started := time.Now()
	if info, _ := seccloud.Info(a.Provider); info.Engine == seccloud.EngineObserver {
		// A cloud Prowler does not cover: Observer's own read-only checks.
		return e.scanAPI(ctx, a, rep, started)
	}
	plan := seccloud.ScanPlan{OutputName: "observer-cloud", Services: services}
	// The argument list is built and checked before anything runs.
	early := plan
	early.OutputDir = "run"
	if _, err := seccloud.Args(a, early); err != nil {
		return rep, err
	}
	p, found := findProwler(ctx)
	switch {
	case !found:
		return e.record(ctx, a, rep, notScannedCloud(cloudReasonNotInstalled, ""), started)
	case !p.tested:
		rep.Prowler = p.version
		return e.record(ctx, a, rep, notScannedCloud(cloudReasonUntested, p.version), started)
	}
	rep.Prowler = p.version
	dir, err := cloudRunDir()
	if err != nil {
		return rep, fmt.Errorf("security cloud scan: run directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	plan.OutputDir = dir
	env := extrun.EnvSpec{Inherit: seccloud.EnvInherit(a.Provider), Set: seccloud.EnvSet(a), PathDirs: prowlerPath(p)}
	prog := extrun.Program{Path: p.path, AllowSymlink: true}
	expect := &extrun.Digests{Binary: p.digest}
	r := extrunhost.NewRunner(extrunhost.Options{})
	// Prowler's own list names the checks the run is to run, and any newer
	// check of the secret-reading family, which the run leaves out.
	in := seccloud.ReadInput{PlanUnknown: true}
	if largs, err := seccloud.ListArgs(a, plan); err == nil {
		lrun := r.Run(ctx, extrun.Request{
			Component: seccloud.ComponentID, Program: prog, Expect: expect, Args: largs, Env: env, Dir: dir,
			Limits: extrun.Limits{Wall: 2 * time.Minute, StdoutBytes: 4 << 20, StderrBytes: 1 << 20},
		})
		if lrun.Outcome == extrun.OutcomeOK && !lrun.StdoutTruncated {
			if l, err := seccloud.ListedChecks(lrun.Stdout, a.Provider); err == nil {
				in.Planned, in.PlanUnknown, plan.Exclude = l.Planned, false, l.Excluded
			}
		}
	}
	// Without the list only the fixed exclusions (Prowler 5.55.0's) are
	// known, so another version's run could hold a check that reads
	// secrets: it does not run.
	if in.PlanUnknown && p.version != seccloud.TestedVersion {
		return e.record(ctx, a, rep, notScannedCloud(cloudReasonListNotRun, p.version), started)
	}
	args, err := seccloud.Args(a, plan)
	if err != nil {
		return rep, err
	}
	if timeout <= 0 {
		timeout = cloudScanTimeout
	}
	run := r.Run(ctx, extrun.Request{
		Component: seccloud.ComponentID, Program: prog, Expect: expect, Args: args, Env: env, Dir: dir,
		Limits: extrun.Limits{Wall: timeout, StdoutBytes: cloudOutputCap, StderrBytes: cloudOutputCap},
	})
	if run.Outcome != extrun.OutcomeOK {
		rep.ProwlerError = tailString(run.Stderr, cloudErrTail)
		if rep.ProwlerError == "" {
			rep.ProwlerError = tailString(run.Stdout, cloudErrTail)
		}
		if run.Detail != "" && rep.ProwlerError == "" {
			rep.ProwlerError = run.Detail
		}
		return e.record(ctx, a, rep, failedCloud(cloudReasonFailed, p.version), started)
	}
	f, err := os.Open(plan.OutputFile(filepath.Join))
	if err != nil {
		return e.record(ctx, a, rep, failedCloud(cloudReasonNoFile, p.version), started)
	}
	defer func() { _ = f.Close() }()
	in.Errors = seccloud.CountLogErrors(run.Stdout, run.Stderr, run.StdoutTruncated || run.StderrTruncated)
	return e.readAndRecord(ctx, a, rep, f, in, p.version, started)
}

// importFile reads Prowler OCSF results from a file for a registered
// account and records them.
func (e *cloudPostureEnv) importFile(ctx context.Context, subjectID, path string) (cloudScanReport, error) {
	a, row, err := e.account(ctx, subjectID)
	if err != nil {
		return cloudScanReport{SubjectID: subjectID}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return cloudScanReport{SubjectID: subjectID}, err
	}
	defer func() { _ = f.Close() }()
	rep := cloudScanReport{SubjectID: subjectID, Label: row.Label, Imported: true}
	return e.readAndRecord(ctx, a, rep, f, seccloud.ReadInput{Imported: true}, "", time.Now())
}

func (e *cloudPostureEnv) readAndRecord(ctx context.Context, a seccloud.Account, rep cloudScanReport, r io.Reader, in seccloud.ReadInput, version string, started time.Time) (cloudScanReport, error) {
	in.Account = a
	in.RootHash = cloudRootHash(a.SubjectID())
	res, err := seccloud.Read(r, in)
	if err != nil {
		return rep, err
	}
	if version == "" {
		version = res.Version
	}
	rep.Prowler = version
	rep.Results = res
	return e.recordPart(ctx, a, rep, secscan.Result{Findings: res.Findings, Coverage: res.Coverage, Engine: secscan.EngineIdentity{Name: seccloud.Driver, Version: version}}, started, secsvc.PartOf{Of: res.PartOf()})
}

// record records a run that read no results file (it closes nothing).
func (e *cloudPostureEnv) record(ctx context.Context, a seccloud.Account, rep cloudScanReport, res secscan.Result, started time.Time) (cloudScanReport, error) {
	return e.recordPart(ctx, a, rep, res, started, secsvc.PartOf{Of: seccloud.CheckOf})
}

// recordPart records a run; partOf is the part of an older finding the run
// may close (seccloud.Results.PartOf).
func (e *cloudPostureEnv) recordPart(ctx context.Context, a seccloud.Account, rep cloudScanReport, res secscan.Result, started time.Time, partOf secsvc.PartOf) (cloudScanReport, error) {
	out, err := secsvc.RecordSubjectRun(ctx, e.st, a.Subject(), res, started, time.Since(started), securityRT.notify, partOf)
	if err != nil {
		return rep, err
	}
	rep.RootHash, rep.New, rep.Closed, rep.Result = out.RootHash, out.New, out.Closed, res
	return rep, nil
}

func notScannedCloud(reason, version string) secscan.Result {
	return secscan.Result{Coverage: secscan.Coverage{Outcome: secscan.OutcomeNotScanned, Reason: reason}, Engine: secscan.EngineIdentity{Name: seccloud.Driver, Version: version}}
}

func failedCloud(reason, version string) secscan.Result {
	return secscan.Result{Coverage: secscan.Coverage{Outcome: secscan.OutcomeFailed, Reason: reason}, Engine: secscan.EngineIdentity{Name: seccloud.Driver, Version: version}}
}

func tailString(b []byte, n int) string {
	b = bytes.TrimSpace(b)
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}

// securityCloudSubcommands is `observer security cloud`.
func securityCloudSubcommands() []*cobra.Command {
	c := &cobra.Command{
		Use:   "cloud",
		Short: "Check your own cloud accounts' settings with your own Prowler (beta; component security.cloud)",
		Long: "Cloud posture checks with Prowler (Observer's own install from `install-prowler`, or one you installed), signed in with your\n" +
			"own login and a basic read-only role. Register each account once (`register`, with an accept that names the\n" +
			"account), then `scan` it, or `import` Prowler's OCSF results from CI. Observer passes Prowler only a profile\n" +
			"name or an account id, never a key, and never passes its fix, upload or secret-checking options. Results\n" +
			"about another account are refused. A check that returned nothing is not checked, never clean.\n\n" +
			seccloud.BetaNote,
	}
	c.AddCommand(newCloudRegisterCmd(), newCloudAccountsCmd(), newCloudScanCmd(), newCloudImportCmd(), newCloudRemoveCmd(), newCloudInstallProwlerCmd())
	return []*cobra.Command{c}
}

func newCloudRegisterCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "register <aws|azure|gcp|oraclecloud|hetzner|scaleway|ovh> <account id>",
		Short: "Register a cloud account (once; --accept repeats the account id)",
		Long: "Registers an AWS account (with --profile, the name of a profile in your own AWS config), an Azure\n" +
			"subscription (your own az login), a Google Cloud project (your own application default login), an\n" +
			"Oracle Cloud tenancy (its tenancy OCID, with --profile naming an API-key profile in ~/.oci/config), a\n" +
			"Hetzner Cloud project (its number, --profile an hcloud context), a Scaleway project (its id, --profile\n" +
			"an scw profile) or an OVHcloud account (its NIC handle, --profile an ovhcloud profile). Oracle Cloud is\n" +
			"read by Prowler; Hetzner Cloud, Scaleway and OVHcloud by Observer's own read-only checks through the\n" +
			"provider's API, with the key read from your own command line config at each check and never kept.\n" +
			"Run it without --accept to read what you accept; run it again with --accept <account id> to register.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			configPath, _ := cmd.Flags().GetString("config")
			profile, _ := cmd.Flags().GetString("profile")
			endpoint, _ := cmd.Flags().GetString("endpoint")
			label, _ := cmd.Flags().GetString("label")
			accept, _ := cmd.Flags().GetString("accept")
			e, err := openCloudPostureEnv(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer e.cleanup()
			a := seccloud.Account{Provider: seccloud.Provider(args[0]), ID: args[1], Profile: profile, Endpoint: endpoint, Label: label}
			a, err = e.register(cmd.Context(), a, accept)
			var ae *cloudAcceptError
			if errors.As(err, &ae) {
				w := cmd.OutOrStdout()
				fmt.Fprintln(w, ae.text)
				fmt.Fprintf(w, "\nTo register, run this again with --accept %s\n", args[1])
				return errors.New("not registered: the accept was not given")
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "registered %s (%s); scan it with: observer security cloud scan %s\n", a.SubjectID(), a.Subject().Label, a.SubjectID())
			return nil
		},
	}
	c.Flags().String("profile", "", "the name of a profile in your own command line config (AWS, Oracle Cloud: required; Hetzner, Scaleway, OVHcloud: the active one when empty)")
	c.Flags().String("endpoint", "", "AWS, Hetzner, Scaleway, OVHcloud: an endpoint on this machine (a local stand-in of the API)")
	c.Flags().String("label", "", "a name for the account")
	c.Flags().String("accept", "", "the account id again: you accept the check of this account (Prowler, or for Hetzner Cloud, Scaleway and OVHcloud Observer's own read-only checks)")
	return c
}

func newCloudAccountsCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "accounts",
		Short: "List the registered cloud accounts and the Prowler found",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			configPath, _ := cmd.Flags().GetString("config")
			asJSON, _ := cmd.Flags().GetBool("json")
			e, err := openCloudPostureEnv(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer e.cleanup()
			accts, rows, err := e.accounts(cmd.Context())
			if err != nil {
				return err
			}
			p, found := findProwler(cmd.Context())
			if asJSON {
				return writeSecurityJSON(cmd.OutOrStdout(), cloudStateOf(true, true, p, found, accts, rows))
			}
			w := cmd.OutOrStdout()
			switch {
			case !found:
				fmt.Fprintln(w, "Prowler: not found on PATH ("+cloudReasonWords[cloudReasonNotInstalled]+")")
			case !p.tested:
				fmt.Fprintf(w, "Prowler: %s at %s (not checked: Observer was checked with %s)\n", p.version, p.path, seccloud.TestedVersion)
			default:
				fmt.Fprintf(w, "Prowler: %s at %s\n", p.version, p.path)
			}
			if len(accts) == 0 {
				fmt.Fprintln(w, "No cloud account is registered.")
			}
			for i, a := range accts {
				state := "registered " + a.AcceptedAt.Format(time.RFC3339)
				if !a.Registered() {
					state = "registration withdrawn"
				}
				last := "never scanned"
				if !rows[i].LastRunAt.IsZero() {
					last = "last run " + rows[i].LastRunAt.Format(time.RFC3339)
				}
				fmt.Fprintf(w, "  %-28s %s, %s, %s\n", a.SubjectID(), rows[i].Label, state, last)
			}
			return nil
		},
	}
	c.Flags().Bool("json", false, "print as JSON")
	return c
}

func newCloudScanCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "scan <provider:account>",
		Short: "Scan a registered cloud account (Prowler, or Observer's own read-only checks)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			configPath, _ := cmd.Flags().GetString("config")
			services, _ := cmd.Flags().GetStringSlice("service")
			timeout, _ := cmd.Flags().GetDuration("timeout")
			asJSON, _ := cmd.Flags().GetBool("json")
			e, err := openCloudPostureEnv(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer e.cleanup()
			a, _, err := e.account(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if info, ok := seccloud.Info(a.Provider); ok && info.Engine == seccloud.EngineObserver {
				fmt.Fprintf(cmd.ErrOrStderr(), "reading %s's settings (read-only)...\n", info.Name)
			} else {
				fmt.Fprintln(cmd.ErrOrStderr(), "running Prowler; a whole account can take many minutes...")
			}
			rep, err := e.scan(cmd.Context(), args[0], services, timeout)
			if err != nil {
				return err
			}
			return writeCloudReport(cmd.OutOrStdout(), rep, asJSON)
		},
	}
	c.Flags().StringSlice("service", nil, "only these Prowler services (for example s3,iam)")
	c.Flags().Duration("timeout", cloudScanTimeout, "stop Prowler after this long")
	c.Flags().Bool("json", false, "print the result as JSON")
	return c
}

func newCloudImportCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "import <provider:account> <results.ocsf.json>",
		Short: "Import Prowler's OCSF results (for example from CI) for a registered account",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			configPath, _ := cmd.Flags().GetString("config")
			asJSON, _ := cmd.Flags().GetBool("json")
			e, err := openCloudPostureEnv(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer e.cleanup()
			rep, err := e.importFile(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			return writeCloudReport(cmd.OutOrStdout(), rep, asJSON)
		},
	}
	c.Flags().Bool("json", false, "print the result as JSON")
	return c
}

func newCloudRemoveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <provider:account>",
		Short: "Withdraw a cloud account's registration (its findings stay)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			configPath, _ := cmd.Flags().GetString("config")
			e, err := openCloudPostureEnv(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer e.cleanup()
			if err := e.remove(cmd.Context(), args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "withdrew the registration of %s; scans and imports refuse it until it is registered again\n", args[0])
			return nil
		},
	}
}

func writeCloudReport(w io.Writer, rep cloudScanReport, asJSON bool) error {
	if asJSON {
		return writeSecurityJSON(w, cloudScanResultOf(rep))
	}
	r := rep.Results
	how := "scan"
	if rep.Imported {
		how = "import"
	}
	fmt.Fprintf(w, "%s %s (%s)", how, rep.SubjectID, rep.Label)
	if rep.Prowler != "" {
		fmt.Fprintf(w, ", Prowler %s", rep.Prowler)
	}
	fmt.Fprintln(w)
	cov := rep.Result.Coverage
	fmt.Fprintf(w, "  outcome: %s", cov.Outcome)
	if t := cloudReasonText(cov.Reason); t != "" {
		fmt.Fprintf(w, " (%s)", t)
	}
	fmt.Fprintln(w)
	if rep.Engine == string(seccloud.EngineObserver) {
		fmt.Fprintf(w, "  checks run: %d (passed %d, failed %d); not checked: %d; findings: %d new, %d closed\n", r.Checks, r.Passed, r.Failed, len(r.NotChecked), rep.New, rep.Closed)
		for _, f := range rep.Result.Findings {
			fmt.Fprintf(w, "  %-8s %s\n", f.Severity, f.Message)
		}
	} else if cov.Outcome == secscan.OutcomeFindings || cov.Outcome == secscan.OutcomeClean || cov.Outcome == secscan.OutcomeUnknown {
		fmt.Fprintf(w, "  checks with a result: %d; results passed %d, failed %d, muted %d; not checked: %d; Prowler errors: %d\n", r.Checks, r.Passed, r.Failed, r.Muted, len(r.NotChecked), r.Errors)
		fmt.Fprintf(w, "  findings: %d new, %d closed\n", rep.New, rep.Closed)
		for _, f := range rep.Result.Findings {
			fmt.Fprintf(w, "  %-8s %s\n", f.Severity, f.Message)
		}
	}
	for _, n := range cov.Notes {
		fmt.Fprintf(w, "  note: %s\n", n)
	}
	if rep.ProwlerError != "" {
		fmt.Fprintf(w, "  Prowler said:\n%s\n", indentLines(rep.ProwlerError, "    "))
	}
	return nil
}

func indentLines(s, pre string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = pre + lines[i]
	}
	return strings.Join(lines, "\n")
}
