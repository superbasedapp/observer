//go:build !sbo_omit_security && !sbo_omit_security_cloud

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/prowlerget"
	"github.com/marmutapp/superbased-observer/internal/prowlerinstall"
	"github.com/marmutapp/superbased-observer/internal/seccloud"
)

// security_cloud_prowler_install.go is Observer's own Prowler install (the
// "no dead ends" lane): the Cloud card's Install Prowler and `observer
// security cloud install-prowler`. It installs the tested Prowler into
// Observer's scanners folder with internal/prowlerinstall's plan, after the
// person's accept of the sentence that names what is downloaded, from where
// and how much space it takes; guard rule R-165 keeps an agent off the verb
// and the route. A Prowler on PATH is never touched: findProwler prefers a
// tested Prowler on PATH, then this install.

// prowlerInstallDir is Observer's folder for its own Prowler.
func prowlerInstallDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no user cache directory: %w", err)
	}
	return filepath.Join(base, "superbased-observer", "scanners", "prowler"), nil
}

// managedProwlerProgram is the installed tested Prowler, when its record
// says the install finished.
func managedProwlerProgram() (string, bool) {
	base, err := prowlerInstallDir()
	if err != nil {
		return "", false
	}
	l := prowlerinstall.LayoutAt(base)
	b, err := os.ReadFile(l.Record) //nolint:gosec // G304: a fixed name under the user's own cache
	if err != nil {
		return "", false
	}
	var rec prowlerinstall.Record
	if json.Unmarshal(b, &rec) != nil || rec.Version != prowlerinstall.Version {
		return "", false
	}
	prog := l.Prowler(runtime.GOOS)
	if fi, err := os.Lstat(prog); err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	return prog, true
}

// pythonCandidates are the names of this machine's own Python.
func pythonCandidates() []string {
	if runtime.GOOS == "windows" {
		return []string{"python3", "python", "py"}
	}
	return []string{"python3"}
}

// prowlerPythonChoice picks the Python the install uses: this machine's
// python3 when it is one the tested Prowler supports, else the pinned
// standalone Python.
func prowlerPythonChoice(ctx context.Context) prowlerinstall.Choice {
	for _, name := range pythonCandidates() {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		out, _ := exec.CommandContext(cctx, path, "--version").CombinedOutput() //nolint:gosec // G204: the person's own python on PATH, fixed argv
		cancel()
		return prowlerinstall.Choose(path, string(out), runtime.GOOS, runtime.GOARCH)
	}
	return prowlerinstall.Choose("", "", runtime.GOOS, runtime.GOARCH)
}

// prowlerJob is the daemon's one install.
var prowlerJob struct {
	mu    sync.Mutex
	state string
	step  string
	log   []string
	err   string
}

// prowlerLogLines is how much of the install's output the card shows.
const prowlerLogLines = 30

func prowlerJobLog(line string) {
	prowlerJob.mu.Lock()
	defer prowlerJob.mu.Unlock()
	prowlerJob.log = append(prowlerJob.log, line)
	if len(prowlerJob.log) > prowlerLogLines {
		prowlerJob.log = prowlerJob.log[len(prowlerJob.log)-prowlerLogLines:]
	}
}

func prowlerJobStep(step string) {
	prowlerJob.mu.Lock()
	prowlerJob.step = step
	prowlerJob.mu.Unlock()
	prowlerJobLog("== " + step)
}

// prowlerInstallState is the card's view of the install.
func prowlerInstallState(ctx context.Context) dashapi.ProwlerInstallState {
	c := prowlerPythonChoice(ctx)
	st := dashapi.ProwlerInstallState{State: "idle", Version: prowlerinstall.Version, Python: c.Words}
	if c.Unavailable != "" {
		st.Python = c.Unavailable
	}
	if base, err := prowlerInstallDir(); err == nil {
		st.AcceptText = prowlerinstall.AcceptText(c, prowlerinstall.LayoutAt(base).Dir)
	}
	if prog, ok := managedProwlerProgram(); ok {
		st.Installed, st.Path = true, prog
	}
	prowlerJob.mu.Lock()
	defer prowlerJob.mu.Unlock()
	if prowlerJob.state != "" {
		st.State, st.Step, st.Error = prowlerJob.state, prowlerJob.step, prowlerJob.err
		st.Log = append([]string(nil), prowlerJob.log...)
	}
	return st
}

// prowlerInstallFailed reports that the last install in this daemon failed.
func prowlerInstallFailed() bool {
	prowlerJob.mu.Lock()
	defer prowlerJob.mu.Unlock()
	return prowlerJob.state == "failed"
}

// errProwlerManaged refuses the install on a managed machine, the rule
// nuclei and its templates follow (errSurfaceTemplatesManaged): scanners
// come there only from the organization's mirror.
var errProwlerManaged = errors.New("your organization manages this machine and installs scanners only from its own mirror, which does not carry Prowler; a Prowler already on PATH is still used")

// startProwlerInstall starts the install in the background (one at a time).
func startProwlerInstall(ctx context.Context, configPath string, accept bool) (dashapi.ProwlerInstallState, error) {
	if orgManagesScanners(configPath) {
		return dashapi.ProwlerInstallState{}, fmt.Errorf("%w: %w", dashapi.ErrCloudBadRequest, errProwlerManaged)
	}
	st := prowlerInstallState(ctx)
	if !accept {
		return st, &dashapi.CloudAcceptNeeded{AcceptText: st.AcceptText}
	}
	prowlerJob.mu.Lock()
	if prowlerJob.state == "running" {
		prowlerJob.mu.Unlock()
		return st, fmt.Errorf("%w: Prowler is being installed", dashapi.ErrCloudBusy)
	}
	prowlerJob.state, prowlerJob.step, prowlerJob.log, prowlerJob.err = "running", "Starting", nil, ""
	prowlerJob.mu.Unlock()
	// The install outlives the request that started it: keep its values,
	// drop its cancel.
	bg := context.WithoutCancel(ctx)
	go func() {
		err := runProwlerInstall(bg, prowlerJobStep, prowlerJobLog)
		prowlerJob.mu.Lock()
		defer prowlerJob.mu.Unlock()
		if err != nil {
			prowlerJob.state, prowlerJob.err = "failed", err.Error()
			return
		}
		prowlerJob.state, prowlerJob.step = "done", "Installed"
	}()
	return prowlerInstallState(ctx), nil
}

// prowlerGet is the download lane (a var so a test can point it at a
// local server).
var prowlerGet = func() *prowlerget.Client { return prowlerget.New(prowlerget.Options{}) }

// runProwlerInstall installs the tested Prowler into Observer's folder:
// step names its steps, logf receives each line of output.
func runProwlerInstall(ctx context.Context, step func(string), logf func(string)) (retErr error) {
	base, err := prowlerInstallDir()
	if err != nil {
		return err
	}
	l := prowlerinstall.LayoutAt(base)
	choice := prowlerPythonChoice(ctx)
	if choice.Unavailable != "" {
		return errors.New(choice.Unavailable)
	}
	// A fresh folder: whatever an earlier install left is Observer's own.
	if err := os.RemoveAll(l.Dir); err != nil {
		return fmt.Errorf("could not clear %s: %w", l.Dir, err)
	}
	if err := os.MkdirAll(l.Downloads, 0o700); err != nil {
		return err
	}
	logFile, err := os.OpenFile(l.Log, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // G304: a fixed name under Observer's folder
	if err != nil {
		return err
	}
	defer func() { _ = logFile.Close() }()
	log := func(s string) {
		logf(s)
		_, _ = fmt.Fprintln(logFile, s)
	}
	defer func() {
		if retErr != nil {
			log("failed: " + retErr.Error())
		}
	}()
	get := prowlerGet()
	step("Downloading pip " + strings.TrimPrefix(strings.TrimSuffix(prowlerinstall.PipWheel.Name, "-py3-none-any.whl"), "pip-"))
	if err := prowlerDownload(ctx, get, prowlerinstall.PipWheel, filepath.Join(l.Downloads, prowlerinstall.PipWheel.Name)); err != nil {
		return err
	}
	python := choice.SystemPath
	if !choice.System {
		step("Downloading Python " + prowlerinstall.PythonVersion)
		archive := filepath.Join(l.Downloads, choice.Standalone.Name)
		if err := prowlerDownload(ctx, get, choice.Standalone, archive); err != nil {
			return err
		}
		step("Unpacking Python " + prowlerinstall.PythonVersion)
		f, err := os.Open(archive) //nolint:gosec // G304: the download just checked against its pin
		if err != nil {
			return err
		}
		err = prowlerinstall.Extract(f, l.Python)
		_ = f.Close()
		if err != nil {
			return err
		}
		python = l.StandalonePython(runtime.GOOS)
	}
	log("Python: " + choice.Words)
	for name, body := range map[string][]byte{prowlerinstall.LockName: prowlerinstall.Lock, prowlerinstall.BootstrapName: prowlerinstall.BootstrapLock} {
		if err := os.WriteFile(filepath.Join(l.Downloads, name), body, 0o600); err != nil {
			return err
		}
	}
	step("Creating Prowler's own Python environment")
	if err := prowlerRun(ctx, 5*time.Minute, log, python, "-E", "-s", "-m", "venv", "--without-pip", l.Venv); err != nil {
		return fmt.Errorf("creating the environment failed: %w", err)
	}
	venvPy := l.VenvPython(runtime.GOOS)
	step("Installing the build tools (setuptools, wheel)")
	if err := prowlerRun(ctx, 10*time.Minute, log, venvPy, append([]string{"-E", "-s"}, l.PipArgs(true)...)...); err != nil {
		return fmt.Errorf("installing the build tools failed: %w", err)
	}
	step(fmt.Sprintf("Installing Prowler %s and its %d packages", prowlerinstall.Version, prowlerinstall.Packages()))
	if err := prowlerRun(ctx, 40*time.Minute, log, venvPy, append([]string{"-E", "-s"}, l.PipArgs(false)...)...); err != nil {
		return fmt.Errorf("installing Prowler failed: %w", err)
	}
	step("Checking the installed Prowler")
	var out bytes.Buffer
	if err := prowlerRun(ctx, 3*time.Minute, func(s string) { out.WriteString(s + "\n"); log(s) }, l.Prowler(runtime.GOOS), seccloud.VersionArgs...); err != nil {
		return fmt.Errorf("the installed Prowler did not start: %w", err)
	}
	if v, tested := seccloud.ParseVersion(out.String()); !tested {
		return fmt.Errorf("the installed Prowler says %q, not %s", v, prowlerinstall.Version)
	}
	sum := sha256.Sum256(prowlerinstall.Lock)
	rec, _ := json.MarshalIndent(prowlerinstall.Record{
		Version: prowlerinstall.Version, Python: choice.Words, LockSHA256: hex.EncodeToString(sum[:]),
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
	}, "", "  ")
	if err := os.WriteFile(l.Record, rec, 0o600); err != nil {
		return err
	}
	_ = os.RemoveAll(l.Downloads)
	log("Prowler " + prowlerinstall.Version + " is installed at " + l.Prowler(runtime.GOOS))
	return nil
}

// prowlerDownload fetches one pinned file to dest and checks its sha256.
func prowlerDownload(ctx context.Context, get *prowlerget.Client, f prowlerinstall.File, dest string) error {
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // G304: a fixed name under Observer's folder
	if err != nil {
		return err
	}
	_, sum, err := get.Download(ctx, f.URL, f.Max, out)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("downloading %s failed: %w", f.Name, err)
	}
	if sum != f.SHA256 {
		_ = os.Remove(dest)
		return fmt.Errorf("%s does not match its pinned sha256 (got %s), so it was not used", f.Name, sum)
	}
	return nil
}

// prowlerChildEnv is the environment of the install's processes: this
// machine's own, without the variables that would point Python or pip
// somewhere else.
func prowlerChildEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		ku := strings.ToUpper(k)
		if strings.HasPrefix(ku, "PYTHON") || strings.HasPrefix(ku, "PIP_") || ku == "VIRTUAL_ENV" {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// prowlerRun runs one of the install's processes, each output line to log.
func prowlerRun(ctx context.Context, timeout time.Duration, log func(string), prog string, args ...string) error {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, prog, args...) //nolint:gosec // G204: fixed argv from the install plan
	cmd.Env = prowlerChildEnv()
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			log(sc.Text())
		}
		_, _ = io.Copy(io.Discard, pr)
	}()
	err := cmd.Run()
	_ = pw.Close()
	<-done
	if cctx.Err() != nil {
		return fmt.Errorf("stopped after %s", timeout)
	}
	return err
}

// newCloudInstallProwlerCmd is `observer security cloud install-prowler`.
func newCloudInstallProwlerCmd() *cobra.Command {
	var yes bool
	c := &cobra.Command{
		Use:   "install-prowler",
		Short: "Install the tested Prowler into Observer's own folder (asks first)",
		Long: "Installs Prowler " + prowlerinstall.Version + " into Observer's own folder, in its own Python environment, every package checked " +
			"against the sha256 in Observer's lock. It uses this machine's Python when it is 3.10 to 3.13, otherwise a pinned standalone Python. " +
			"It prints what it downloads and asks first (no answer is a no); --yes accepts. A Prowler already on PATH is not touched.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			configPath, _ := cmd.Flags().GetString("config")
			if !securitySelected(componentSnapshotFor(configPath), seccloud.ComponentID) {
				return errCloudNotSelected
			}
			if orgManagesScanners(configPath) {
				return errProwlerManaged
			}
			st := prowlerInstallState(cmd.Context())
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintln(out, st.AcceptText)
			if !yes {
				ok, err := promptYesNo(cmd, "Accept and install? [y/N] ")
				if err != nil || !ok {
					_, _ = fmt.Fprintln(out, "Nothing was downloaded.")
					return err
				}
			}
			return runProwlerInstall(cmd.Context(), func(s string) { _, _ = fmt.Fprintln(out, "== "+s) }, func(s string) { _, _ = fmt.Fprintln(out, s) })
		},
	}
	c.Flags().BoolVar(&yes, "yes", false, "accept what the install downloads and install")
	return c
}
