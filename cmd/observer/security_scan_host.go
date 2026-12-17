//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_security_scan_scalibr && !sbo_omit_security_scan_os && !sbo_omit_security_scan_host

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/sechost"
	"github.com/marmutapp/superbased-observer/internal/secimage"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/depdriver"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvdb"
	"github.com/marmutapp/superbased-observer/internal/secsubject"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
)

// security_scan_host.go is `observer security scan host` (component
// security.scan.host, security gap closure plan lane C1): the OS packages
// of this machine, of a server reached with the person's own ssh, or of
// files collected from a host into a folder, matched against the host's
// release database in the same scan child the image scan uses.
//
// Nothing is installed on a server. Over SSH the scan runs one fixed
// read-only command (sechost.RemoteCommand) that prints the running kernel
// and the machine id, then a tar of only the allow-listed package database
// files; the files land in a run directory outside ~/.observer and are read
// like an image root. A host is a subject (lane T0): its findings live under
// "host:<id>", where the id is a digest of the machine id (or of how it was
// reached when it has none), so a rescan of the same host updates and
// closes the same findings. Unlike an image, the running kernel's packages
// are checked (a server runs its own kernel); other installed kernels are
// named as not checked. A person starts every scan (guard rule R-165).

// hostComponent is the host scan's component.
const hostComponent = "security.scan.host"

// hostScanTimeout bounds one host scan, the ssh transfer included.
const hostScanTimeout = 10 * time.Minute

// hostSSHStderrCap bounds what is kept of ssh's own error output.
const hostSSHStderrCap = 4 << 10

// hostSSHProgram is the ssh client the scan runs (a test swaps it).
var hostSSHProgram = "ssh"

// hostTrailerCap is how much output after the tar a scan reads and drops.
const hostTrailerCap = 1 << 20

// Host target kinds.
const (
	hostTargetLocal  = "local"
	hostTargetSSH    = "ssh"
	hostTargetFolder = "folder"
)

// hostTarget is the host a person asked to scan.
type hostTarget struct {
	Kind   string
	SSH    string
	Folder string
	// Batch: ssh may not prompt (the dashboard has no terminal).
	Batch bool
}

// hostScanReport is one finished host scan.
type hostScanReport struct {
	Host      string `json:"host"`
	Target    string `json:"target"`
	RootHash  string `json:"root_hash"`
	Release   string `json:"release,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
	Component string `json:"component"`
	New       int    `json:"new"`
	Closed    int    `json:"closed"`
	// SSHError is the end of ssh's own error output when it failed; shown
	// to the person, never recorded.
	SSHError string `json:"ssh_error,omitempty"`
	// Database names the release database the host needed and what to do
	// about it, when that database is why it was not scanned.
	Database *osDBHelp      `json:"database,omitempty"`
	Result   secscan.Result `json:"result"`
}

// newSecurityScanHostCmd is `observer security scan host`.
func newSecurityScanHostCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "host [folder]",
		Short: "Scan a host's OS packages for known vulnerabilities (component security.scan.host)",
		Long: "With no argument, scans this machine. With --ssh <alias>, scans a server through your own ssh\n" +
			"client and ssh config: the server runs one fixed read-only command that sends back only its package\n" +
			"database files, and nothing is installed there. With a folder, scans files collected from a host that\n" +
			"has no SSH access: run the command `observer security scan host --print-command` shows on the host,\n" +
			"copy the observer-host folder it writes here, and name that folder.\n\n" +
			"Debian, Ubuntu, Alpine, Red Hat Enterprise Linux and Rocky Linux are matched against their release\n" +
			"databases; any other system reads \"not scanned\", never clean. The running kernel's packages are\n" +
			"checked; other installed kernels are named as not checked.\n\n" + OSVAttribution,
		Args: cobra.MaximumNArgs(1),
		RunE: runSecurityScanHostCmd,
	}
	c.Flags().String("ssh", "", "scan the server this ssh alias (or user@host) reaches, with your own ssh client")
	c.Flags().Bool("print-command", false, "print the read-only command to run on a host without SSH access, and exit")
	c.Flags().Bool("json", false, "print the result as JSON")
	return c
}

func runSecurityScanHostCmd(cmd *cobra.Command, args []string) error {
	configPath, _ := cmd.Flags().GetString("config")
	alias, _ := cmd.Flags().GetString("ssh")
	printCmd, _ := cmd.Flags().GetBool("print-command")
	asJSON, _ := cmd.Flags().GetBool("json")
	w := cmd.OutOrStdout()
	if printCmd {
		fmt.Fprintln(w, sechost.FolderCommand)
		return nil
	}
	tgt := hostTarget{Kind: hostTargetLocal}
	switch {
	case alias != "" && len(args) > 0:
		return errors.New("name either --ssh or a folder, not both")
	case alias != "":
		if err := sechost.CheckAlias(alias); err != nil {
			return err
		}
		tgt = hostTarget{Kind: hostTargetSSH, SSH: alias}
	case len(args) > 0:
		abs, err := filepath.Abs(args[0])
		if err != nil {
			return err
		}
		if _, err := os.Stat(abs); err != nil {
			return fmt.Errorf("%s: %w", args[0], err)
		}
		tgt = hostTarget{Kind: hostTargetFolder, Folder: abs}
	}
	ctx := cmd.Context()
	e, err := openDepsScanEnv(ctx, configPath)
	if err != nil {
		return err
	}
	defer e.cleanup()
	if err := requireHostScanSelected(e); err != nil {
		return err
	}
	rep, err := e.scanHost(ctx, tgt, true, func() {
		fmt.Fprintln(cmd.ErrOrStderr(), "waiting for another dependency scan (the daemon's or another command's) to finish...")
	})
	if err != nil {
		return err
	}
	if asJSON {
		return writeSecurityJSON(w, map[string]any{"results": []hostScanReport{rep}, "attribution": OSVAttribution})
	}
	writeHostScanReport(w, rep)
	fmt.Fprintf(w, "\n%s\n", OSVAttribution)
	return nil
}

// requireHostScanSelected refuses the verb when security.scan.host, or what
// it needs, is not selected.
func requireHostScanSelected(e *depsScanEnv) error {
	snap := componentSnapshotForConfig(e.cfg)
	for _, id := range []string{hostComponent, imageComponent, depscan.ScalibrComponent, securityDepsComponent} {
		if !securitySelected(snap, id) {
			return fmt.Errorf("%s is not selected: add %s (with %s, %s and %s) under [components] in your config",
				id, hostComponent, imageComponent, depscan.ScalibrComponent, securityDepsComponent)
		}
	}
	return nil
}

// hostRead is what reading a host produced.
type hostRead struct {
	img       secimage.Result
	header    sechost.Header
	label     string
	reachedAs string
	settings  map[string]string
	sshErr    string
}

// scanHost runs one host scan and records it (file comment). wait: wait
// for another scan to finish rather than refuse (errDepsScanBusy).
func (e *depsScanEnv) scanHost(ctx context.Context, tgt hostTarget, wait bool, onWait func()) (hostScanReport, error) {
	rep := hostScanReport{Target: tgt.Kind, Component: hostComponent}
	if tgt.Kind == hostTargetSSH {
		if err := sechost.CheckAlias(tgt.SSH); err != nil {
			return rep, err
		}
	}
	release, err := e.acquireDepsScan(ctx, wait, onWait)
	if err != nil {
		return rep, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, hostScanTimeout)
	defer cancel()
	started := time.Now()
	run, err := newImageRun()
	if err != nil {
		return rep, fmt.Errorf("security scan host: run directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(run.dir) }()
	hr, rerr := readHost(ctx, tgt, run)
	rep.Host, rep.Kernel, rep.SSHError = hr.label, hr.header.Kernel, hr.sshErr
	sub := secsubject.Subject{Kind: secsubject.KindHost, ID: sechost.ID(hr.header.MachineID, hr.reachedAs), Label: hr.label, Settings: hr.settings}
	t := secscan.Target{Scope: policy.FindingScopeManual, ProjectRoot: sub.Key()}
	engine := secscan.EngineIdentity{Name: depscan.ScalibrID, Version: depscan.SCALIBRVersion}
	notScanned := func(eco, reason string, failed bool, notes []string) secscan.Result {
		resp := depscan.ChildResponse{}
		if eco != "" {
			resp.Ecosystems = []depscan.EcoResult{{Ecosystem: eco, Outcome: depscan.EcoNotScanned, Reason: reason}}
		}
		return depdriver.Result(depdriver.Input{DriverID: depscan.ScalibrID, Target: t, Engine: engine, Response: resp, RunReason: reason, Failed: failed, Notes: notes})
	}
	var res secscan.Result
	r, why := releaseForImage(hr.img.OSRelease)
	switch {
	case rerr != nil:
		res = notScanned("", hostReadReason(rerr), false, nil)
	case why != "":
		res = notScanned("", why, false, nil)
	default:
		label := releaseLabel(r)
		rep.Release = r.Name()
		notes := depscan.OSReleaseNotes(r.FixedOnly, r.KnownGap)
		epoch, reason := osReleaseEnsure(ctx, e, r)
		if reason != "" {
			res = notScanned(label, reason, false, notes)
			rep.Database = e.osDatabaseHelp(r, reason)
			break
		}
		if err := e.db.LinkOSInto(run.db, r); err != nil {
			res = notScanned(label, depscan.ReasonDatabaseLinkFailed, true, notes)
			break
		}
		res, _ = e.runImageChild(ctx, run, r, label, epoch, hr.img, imageLocation{}, t, engine, notes, childKernel{host: true, running: hr.header.Kernel})
	}
	if res.Engine.Name == "" {
		res.Engine.Name = depscan.ScalibrID
	}
	out, err := secsvc.RecordSubjectRun(ctx, e.st, sub, res, started, time.Since(started), securityRT.notify, secsvc.PartOf{Of: depscan.EcosystemOfFinding, Evidence: true})
	if err != nil {
		return rep, err
	}
	rep.RootHash, rep.New, rep.Closed = out.RootHash, out.New, out.Closed
	rep.Result = res
	return rep, nil
}

// Host reasons a read can end with, beside the image reader's own.
const (
	// reasonHostUnreachable: ssh did not reach the host or the command did
	// not run there.
	reasonHostUnreachable = "host_unreachable"
	// reasonHostAnswer: the host's answer was not the scan command's
	// output (a login banner on stdout, a different shell).
	reasonHostAnswer = "host_answer_unreadable"
	// reasonHostNoTar: the host has no tar command to send its files with.
	reasonHostNoTar = "host_no_tar"
	// reasonHostNoSSH: this machine has no ssh command.
	reasonHostNoSSH = "host_no_ssh_client"
)

// hostReasonWords are the host reasons in words; anything else reads as
// the image scan words it.
var hostReasonWords = map[string]string{
	reasonHostUnreachable:     "the host could not be reached over ssh",
	reasonHostAnswer:          "the host's answer was not the scan command's output",
	reasonHostNoTar:           "the host has no tar command, so its package files could not be sent",
	reasonHostNoSSH:           "there is no ssh command on this machine",
	depscan.ReasonNoOSRelease: "the host has no readable os-release",
	// The run-level reasons a host reads past to the inner one (the
	// release's own reason); these are the words when there is none.
	"no_ecosystem_scanned":       "no package database could be checked",
	"partial_coverage":           "partly checked",
	depscan.ReasonSelfTestFailed: "the release database failed its self-test",
}

// hostReasonActions is what can fix a host that was not scanned, or was
// partly checked, for the reasons a person can act on.
var hostReasonActions = map[string]string{
	depscan.ReasonSelfTestFailed:    hostDownloadAgain,
	depscan.ReasonRecordsDropped:    hostDownloadAgain,
	depscan.ReasonUnreadableRecords: hostDownloadAgain,
}

const hostDownloadAgain = "Download the release database again (Download again, or observer security scan db refresh --again). If it still fails, update Observer."

// fixCounts splits findings into those with a fixed version to move to and
// those no advisory names one for yet (secfinding.NoFixHint).
func fixCounts(fs []secfinding.Finding) (fixNow, noFix int) {
	for _, f := range fs {
		if f.HasNoFix() {
			noFix++
		} else {
			fixNow++
		}
	}
	return fixNow, noFix
}

// hostReasonAction is the action for a reason, "" when nothing the person
// can do here fixes it.
func hostReasonAction(reason string) string { return hostReasonActions[reason] }

func hostReasonText(reason string) string {
	if w, ok := hostReasonWords[reason]; ok {
		return w
	}
	return depscan.ReasonWords(reason)
}

// errHostUnreachable and errHostAnswer carry the two host reasons.
var (
	errHostUnreachable = errors.New(reasonHostUnreachable)
	errHostAnswer      = errors.New(reasonHostAnswer)
	errHostNoTar       = errors.New(reasonHostNoTar)
	errHostNoSSH       = errors.New(reasonHostNoSSH)
)

func hostReadReason(err error) string {
	switch {
	case errors.Is(err, errHostUnreachable):
		return reasonHostUnreachable
	case errors.Is(err, errHostAnswer), errors.Is(err, sechost.ErrNotHostOutput):
		return reasonHostAnswer
	case errors.Is(err, errHostNoTar):
		return reasonHostNoTar
	case errors.Is(err, errHostNoSSH):
		return reasonHostNoSSH
	}
	return secimage.ReasonOf(err)
}

// readHost reads the host's allow-listed files into run.root.
func readHost(ctx context.Context, tgt hostTarget, run imageRun) (hostRead, error) {
	switch tgt.Kind {
	case hostTargetSSH:
		return readHostSSH(ctx, tgt, run)
	case hostTargetFolder:
		return readHostFolder(tgt.Folder, run)
	}
	return readHostLocal(run)
}

// readHostLocal reads this machine's root.
func readHostLocal(run imageRun) (hostRead, error) {
	name, _ := os.Hostname()
	hr := hostRead{label: name, reachedAs: "local:" + name, settings: map[string]string{"local": "1"}}
	hr.header.Kernel = localKernelRelease()
	hr.header.MachineID = localMachineID()
	img, err := readHostRoot("/", run)
	hr.img = img
	return hr, err
}

// readHostFolder reads collected files: the scan command's output file
// (the folder holding it, or the file itself), or else a copy of a host's
// root filesystem, whose running kernel is then unknown.
func readHostFolder(folder string, run imageRun) (hostRead, error) {
	hr := hostRead{label: filepath.Base(folder), reachedAs: "folder:" + folder, settings: map[string]string{"folder": folder}}
	stream := folder
	if fi, err := os.Stat(folder); err == nil && fi.IsDir() { //nolint:gosec // G703: the folder the person named
		stream = filepath.Join(folder, sechost.HeaderFile)
		if _, err := os.Stat(stream); err != nil { //nolint:gosec // G703: inside the folder the person named
			img, err := readHostRoot(folder, run)
			hr.img = img
			return hr, err
		}
	}
	f, err := os.Open(stream) //nolint:gosec // G703: the collected file the person named; only read
	if err != nil {
		return hr, err
	}
	defer f.Close()
	return readHostStream(bufio.NewReader(f), hr, run)
}

// readHostSSH runs the fixed read-only command on the host through the
// person's own ssh and reads its answer.
func readHostSSH(ctx context.Context, tgt hostTarget, run imageRun) (hostRead, error) {
	hr := hostRead{label: tgt.SSH, reachedAs: "ssh:" + tgt.SSH, settings: map[string]string{"ssh": tgt.SSH}}
	args, err := sechost.SSHArgs(tgt.SSH, tgt.Batch)
	if err != nil {
		return hr, err
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := exec.CommandContext(cctx, hostSSHProgram, args...) //nolint:gosec // G204: fixed argv, alias checked by sechost.CheckAlias
	stderr := &tailBuffer{cap: hostSSHStderrCap}
	c.Stderr = stderr
	stdout, err := c.StdoutPipe()
	if err != nil {
		return hr, err
	}
	if err := c.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return hr, fmt.Errorf("%w: %w", errHostNoSSH, err)
		}
		return hr, fmt.Errorf("%w: %w", errHostUnreachable, err)
	}
	lim := secimage.DefaultLimits()
	maxStream := lim.MaxOutputBytes*2 + 1<<20
	hr, rerr := readHostStream(bufio.NewReader(io.LimitReader(stdout, maxStream)), hr, run)
	if rerr != nil {
		cancel()
	}
	// What follows the tar is its zero padding; a host that keeps sending
	// past a small allowance is cut off rather than read to the timeout.
	if n, _ := io.CopyN(io.Discard, stdout, hostTrailerCap); n == hostTrailerCap {
		cancel()
		if rerr == nil {
			rerr = fmt.Errorf("%w: the host kept sending after the files", errHostAnswer)
		}
	}
	werr := c.Wait()
	var exit *exec.ExitError
	switch {
	case werr != nil && errors.As(werr, &exit) && exit.ExitCode() == sechost.ExitNoTar && hr.header.Kernel != "":
		rerr = errHostNoTar
	case rerr == nil && werr != nil:
		rerr = fmt.Errorf("%w: %w", errHostUnreachable, werr)
	}
	if rerr != nil {
		hr.sshErr = strings.TrimSpace(stderr.String())
		if errors.Is(rerr, sechost.ErrNotHostOutput) && hr.header.Kernel == "" && werr != nil {
			// Nothing came back at all: ssh never reached the host.
			rerr = fmt.Errorf("%w: %w", errHostUnreachable, werr)
		}
	}
	return hr, rerr
}

// readHostStream reads the scan command's answer: its header, then the tar
// of allow-listed files, staged and read like an image root.
func readHostStream(br *bufio.Reader, hr hostRead, run imageRun) (hostRead, error) {
	h, err := sechost.ReadHeader(br)
	if err != nil {
		return hr, err
	}
	hr.header = h
	stage := filepath.Join(run.dir, "stage")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return hr, err
	}
	sink, err := secimage.NewDirSink(stage)
	if err != nil {
		return hr, err
	}
	_, terr := sechost.ReadTar(br, sink, secimage.DefaultLimits())
	_ = sink.Close()
	if terr != nil {
		return hr, fmt.Errorf("%w: %w", errHostAnswer, terr)
	}
	img, err := readHostRoot(stage, run)
	hr.img = img
	return hr, err
}

// readHostRoot reads the allow-listed files of a root directory into
// run.root.
func readHostRoot(dir string, run imageRun) (secimage.Result, error) {
	sink, err := secimage.NewDirSink(run.root)
	if err != nil {
		return secimage.Result{}, err
	}
	defer sink.Close()
	r, err := os.OpenRoot(dir)
	if err != nil {
		return secimage.Result{}, err
	}
	defer r.Close()
	return secimage.ReadRoot(r.FS(), sink, secimage.DefaultLimits())
}

// localKernelRelease is this machine's running kernel release, or "" when
// it cannot be read (not Linux).
func localKernelRelease() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return sechost.CleanKernel(string(b))
}

// localMachineID is this machine's /etc/machine-id, or "".
func localMachineID() string {
	b, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return ""
	}
	return sechost.CleanMachineID(string(b))
}

// tailBuffer keeps the last cap bytes written to it.
type tailBuffer struct {
	cap int
	b   bytes.Buffer
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	t.b.Write(p)
	if over := t.b.Len() - t.cap; over > 0 {
		t.b.Next(over)
	}
	return n, nil
}

func (t *tailBuffer) String() string { return t.b.String() }

// hostDistributions are the releases a host can be matched against, one
// entry per system in the table's order ("Debian 11, 12 and 13"). Only a
// release with a self-test canary is listed: one without reads "not
// scanned" (no_canary).
func hostDistributions() []string {
	var order []string
	versions := map[string][]string{}
	lts := map[string]bool{}
	for _, r := range osvdb.OSReleases {
		if _, ok := depscan.OSCanaryFor(r.Label()); !ok {
			continue
		}
		if _, seen := versions[r.Distro]; !seen {
			order = append(order, r.Distro)
		}
		versions[r.Distro] = append(versions[r.Distro], r.Version)
		lts[r.Distro] = strings.HasSuffix(r.Ecosystem, ":LTS")
	}
	out := make([]string, 0, len(order))
	for _, d := range order {
		v := versions[d]
		s := v[len(v)-1]
		if len(v) > 1 {
			s = strings.Join(v[:len(v)-1], ", ") + " and " + s
		}
		s = osDistroName(d) + " " + s
		if lts[d] {
			s += " LTS"
		}
		out = append(out, s)
	}
	return out
}

func writeHostScanReport(w io.Writer, r hostScanReport) {
	label := "host " + r.Host
	if r.Release != "" {
		label += " (" + r.Release + ")"
	}
	cov := r.Result.Coverage
	fmt.Fprintf(w, "%s: %s", label, depsOutcomeWords(cov.Outcome))
	if cov.Reason != "" {
		fmt.Fprintf(w, " (%s)", hostReasonText(cov.Reason))
	}
	fixNow, noFix := fixCounts(r.Result.Findings)
	fmt.Fprintf(w, ", %d finding(s), %d new, %d closed\n", len(r.Result.Findings), r.New, r.Closed)
	if noFix > 0 {
		fmt.Fprintf(w, "  %d you can fix now, %d with no fix yet\n", fixNow, noFix)
	}
	if r.Kernel != "" {
		fmt.Fprintf(w, "  running kernel: %s\n", r.Kernel)
	}
	if r.SSHError != "" {
		fmt.Fprintf(w, "  ssh said: %s\n", r.SSHError)
	}
	if r.Database != nil {
		fmt.Fprintf(w, "  %s\n", r.Database.Help)
	}
	for _, s := range cov.Skipped {
		what := strings.TrimPrefix(s.Path, depscan.EcosystemSkipPrefix)
		if s.Reason == depscan.ReasonUnreadableRecords {
			fmt.Fprintf(w, "  %s: %s\n", what, hostReasonText(s.Reason))
		} else {
			fmt.Fprintf(w, "  not scanned: %s: %s\n", what, hostReasonText(s.Reason))
		}
		if a := hostReasonAction(s.Reason); a != "" {
			fmt.Fprintf(w, "  to fix: %s\n", a)
		}
	}
	for _, f := range r.Result.Findings {
		fmt.Fprintf(w, "  %-8s %s  %s\n", f.Severity, f.Rule.ID, f.EvidenceRedacted)
	}
	if r.Result.Engine.DatabaseEpoch != "" {
		fmt.Fprintf(w, "  database: %s\n", r.Result.Engine.DatabaseEpoch)
	}
	for _, n := range cov.Notes {
		fmt.Fprintf(w, "  note: %s\n", n)
	}
}
