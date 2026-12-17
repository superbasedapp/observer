//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_security_scan_osv

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/dlprogress"
	"github.com/marmutapp/superbased-observer/internal/extrun"
	extrunhost "github.com/marmutapp/superbased-observer/internal/extrun/host"
	"github.com/marmutapp/superbased-observer/internal/filehash"
	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvscanner"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/toolresolve"
)

// security_scan_osv.go wires the osv-scanner subprocess driver
// (security.scan.osv): the canary project it scans beside the real one, the
// vendor install offer, and the guided install of the pinned release.

// depsOSVDriver returns the driver; the canary project and Observer's empty
// osv-scanner config are written under canaryDir first.
func depsOSVDriver(runner *extrun.Runner, dbDir string, epochs map[string]string, unreadable map[string]int, canaryDir string, sink func(root, driver string, pkgs []depscan.Package)) secscan.Driver {
	// A canary that could not be written fails every ecosystem's
	// self-test: "not scanned", never clean, so the error needs no path of
	// its own.
	_ = writeOSVCanary(canaryDir)
	return osvscanner.New(osvscanner.Env{
		Runner: runner, DBDir: dbDir, Epochs: epochs, Unreadable: unreadable, CanaryDir: canaryDir,
		HomeDir: filepath.Join(filepath.Dir(canaryDir), "osv-scanner-home"),
		GOOS:    runtime.GOOS, GOARCH: runtime.GOARCH, InventorySink: sink, Installed: osvInstalledPath(),
	})
}

// writeOSVCanary writes depscan.CanaryFiles and the empty config.
func writeOSVCanary(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files := depscan.CanaryFiles()
	files[osvscanner.ConfigFile] = "# Observer's own osv-scanner config: empty, so a repository's osv-scanner.toml is never read.\n"
	for name, body := range files {
		p := filepath.Join(dir, name)
		if b, err := os.ReadFile(p); err == nil && string(b) == body {
			continue
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// osvInstallOffer is the vendor install offer: the vendor's own channels, shown for
// the user to run; Observer runs none of them. One owner (dashapi.OSVScannerInstall):
// the dashboard's Scanners card shows the same ways under the osv-scanner row's "How
// to install", and `install-osv-scanner --how` prints them.
func osvInstallOffer() dashapi.OSVScannerInstall {
	return dashapi.NewOSVScannerInstall(depscan.OSVScannerMinVersion, depscan.OSVScannerLinuxAMD64)
}

// The guided install of the pinned osv-scanner release (v1.49.2: D-766 lifted by
// the operator). It downloads the pinned asset of this platform
// (depscan.OSVScannerAssetFor; linux amd64 today, the build a box runs) through
// sandbox setup's egress lane (sandbox.setup.net: HTTPS to github.com and its two
// release-asset hosts only, the body capped, no cookie, nothing about a project or
// the person sent), checks its sha256 before anything is written, and puts the one
// program where the driver looks first (osvscanner.Env.Installed). It runs only on
// a person's action: the Scanners card's or the box assessment dialog's Install (a
// confirm-token POST echoing the pin) or `observer security scan install-osv-scanner`.
// A machine an organization manages never downloads it.

// osvFetchFunc downloads url into w, at most limit bytes, and returns the count and
// the sha256 of what it wrote. A build without the sandbox module has none
// (security_scan_osv_nonet.go).
type osvFetchFunc func(ctx context.Context, url string, limit int64, w io.Writer) (int64, string, error)

// osvInstalledPath is where the guided install puts osv-scanner: the per-user
// scanner cache beside the other scanners' guided installs, outside ~/.observer.
func osvInstalledPath() string {
	base, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	name := "osv-scanner"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(base, "superbased-observer", "scanners", "osv-scanner", "bin", name)
}

// osvBlocked is why this machine may not download osv-scanner ("" when it may).
func osvBlocked(managed bool, goos, goarch string) string {
	why, _ := osvBlockedReason(managed, goos, goarch)
	return why
}

// osvNoDownloadLane is a build with no download lane for osv-scanner (the
// sandbox module is not in it), beside the engine family's codes.
const osvNoDownloadLane = "no_download_lane"

// osvBlockedReason is osvBlocked with its reason code (the engine family's
// codes the page's table of fixes keys on): managed_node_uses_org_mirror,
// pin_owed or no_download_lane.
func osvBlockedReason(managed bool, goos, goarch string) (string, string) {
	switch {
	case managed:
		return "Your organization manages this machine and installs scanners only from its own mirror, which does not carry osv-scanner yet, so it is not downloaded here.", secengine.BlockManagedNoMirror
	case !osvPinned(goos, goarch):
		return "The pinned download is osv-scanner's linux amd64 build and this machine is " + goos + " " + goarch + ", so install osv-scanner yourself from the vendor's ways.", secengine.BlockPinOwed
	case osvFetch == nil:
		return "This build of Observer has no download lane for osv-scanner (the sandbox module is not in it), so install osv-scanner yourself from the vendor's ways.", osvNoDownloadLane
	}
	return "", ""
}

// osvPinned reports a pinned asset for the platform.
func osvPinned(goos, goarch string) bool {
	_, ok := depscan.OSVScannerAssetFor(goos, goarch)
	return ok
}

// osvConsentText is what a person reads before the download, on the page and on the
// command line.
func osvConsentText(a depscan.OSVScannerAsset) string {
	return fmt.Sprintf("Downloads osv-scanner %s (%s, %s) from %s, checks it against the pinned sha256 %s and puts the one program in this machine's cache, where the dependency scan and the box assessment find it. Nothing about your projects is sent.",
		depscan.OSVScannerMinVersion, a.Name, a.About, a.URL(), a.SHA256)
}

// osvScannerStatus is the install state the Scanners card and the box dialog read.
func osvScannerStatus(managed bool) dashapi.OSVScannerStatus {
	st := dashapi.OSVScannerStatus{Version: depscan.OSVScannerMinVersion, Path: osvInstalledPath()}
	st.Blocked, st.BlockedCode = osvBlockedReason(managed, runtime.GOOS, runtime.GOARCH)
	if a, ok := depscan.OSVScannerAssetFor(runtime.GOOS, runtime.GOARCH); ok {
		st.Asset, st.URL, st.SHA256, st.Bytes, st.About, st.ConsentText = a.Name, a.URL(), a.SHA256, a.MaxBytes, a.About, osvConsentText(a)
		if st.Path != "" {
			if fi, err := os.Lstat(st.Path); err == nil && fi.Mode().IsRegular() {
				sum, err := iacProbeHashes.hash(filehash.SHA256, os.Stat)(st.Path)
				st.Installed = err == nil && strings.EqualFold(sum, a.SHA256)
				st.Unverified = !st.Installed
			}
		}
	}
	if !st.Installed {
		if res := extrunhost.NewRunner(extrunhost.Options{}).Resolve(osvscanner.Spec); res.Bin != "" && res.Bin != st.Path {
			switch res.Verdict {
			case toolresolve.VerdictOK, toolresolve.VerdictOKOffPath, toolresolve.VerdictShadowed:
				st.Elsewhere = res.Bin
			}
		}
	}
	st.Installing, st.LastError = securityDownloads.Running(dlOSVScanner), downloadLastError(dlOSVScanner)
	st.Download = securityDownloads.Ptr(dlOSVScanner)
	return st
}

// startOSVScannerInstall starts the download for the pin the person accepted, in the
// background under ctx (the daemon's root context, so a daemon stop ends it).
func startOSVScannerInstall(ctx context.Context, managed bool, sha string) error {
	a, ok := depscan.OSVScannerAssetFor(runtime.GOOS, runtime.GOARCH)
	if ok && !strings.EqualFold(strings.TrimSpace(sha), a.SHA256) {
		return &dashapi.OSVScannerPinChanged{SHA256: a.SHA256}
	}
	if why := osvBlocked(managed, runtime.GOOS, runtime.GOARCH); why != "" {
		return errors.New(why)
	}
	// The page shows the bytes against the size the consent names (the
	// pin's "about 58 MB": an estimate, its cap is larger) and offers
	// Cancel.
	return startSecurityDownload(ctx, dlOSVScanner, aboutMB(a.About), true, "osv-scanner is already being installed", func(jctx context.Context) error {
		_, err := downloadOSVScanner(jctx)
		return err
	})
}

// aboutMB reads a size the consent names ("about 58 MB") as bytes, 0 when
// it names none.
func aboutMB(about string) int64 {
	f := strings.Fields(about)
	for i := 0; i+1 < len(f); i++ {
		if f[i+1] != "MB" {
			continue
		}
		if n, err := strconv.ParseFloat(f[i], 64); err == nil && n > 0 {
			return int64(n * 1e6)
		}
	}
	return 0
}

// downloadOSVScanner fetches this platform's pinned asset, checks it and installs it.
func downloadOSVScanner(ctx context.Context) (string, error) {
	a, ok := depscan.OSVScannerAssetFor(runtime.GOOS, runtime.GOARCH)
	if !ok || osvFetch == nil {
		return "", errors.New(osvBlocked(false, runtime.GOOS, runtime.GOARCH))
	}
	var buf bytes.Buffer
	// The page's job counts the bytes (dlprogress); a cancel stops the
	// transfer and nothing reaches the disk (the buffer is dropped).
	n, _, err := osvFetch(ctx, a.URL(), a.MaxBytes, dlprogress.Writer(ctx, &buf))
	if err != nil {
		return "", fmt.Errorf("the download did not finish: %w", err)
	}
	got := sha256.Sum256(buf.Bytes())
	sum := hex.EncodeToString(got[:])
	if n != int64(buf.Len()) || n == 0 || n > a.MaxBytes || sum != a.SHA256 {
		return "", fmt.Errorf("the download is not the pinned release (%d bytes, sha256 %s): nothing was installed", n, sum)
	}
	return installOSVScannerBytes(buf.Bytes())
}

// installOSVScannerBytes writes the verified program beside its install path and
// renames it into place, so a half-written file is never at the path.
func installOSVScannerBytes(data []byte) (string, error) {
	dst := osvInstalledPath()
	if dst == "" {
		return "", errors.New("this machine has no user cache directory to install osv-scanner into")
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("make %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".osv-scanner-*")
	if err != nil {
		return "", fmt.Errorf("write osv-scanner: %w", err)
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmp, 0o755)
	}
	if werr == nil {
		werr = os.Rename(tmp, dst)
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("install osv-scanner at %s: %w", dst, werr)
	}
	return dst, nil
}

// wireOSVScannerDash sets the Scanners card's osv-scanner install on the seam; ctx
// is the daemon's root context and managed reads the machine's tenancy (nil: an
// individual machine).
func wireOSVScannerDash(ctx context.Context, seam *dashapi.ScannerDB, managed func() bool) {
	isManaged := func() bool { return managed != nil && managed() }
	seam.OSVScanner = func(context.Context) dashapi.OSVScannerStatus { return osvScannerStatus(isManaged()) }
	seam.InstallOSVScanner = func(_ context.Context, sha string) error { return startOSVScannerInstall(ctx, isManaged(), sha) }
}

// osvManagedFor reads the machine's tenancy from its own database for the command
// line; a database that cannot be opened reads as an individual machine.
func osvManagedFor(ctx context.Context, configPath string) bool {
	_, database, cleanup, err := loadConfigAndDB(ctx, configPath)
	if err != nil {
		return false
	}
	defer cleanup()
	lk := codeSecurityManagedLookup(store.New(database))
	return lk != nil && lk()
}

func newSecurityScanInstallCmd() *cobra.Command {
	var how bool
	var configPath string
	c := &cobra.Command{
		Use:   "install-osv-scanner",
		Short: "Download and install the pinned osv-scanner release for the security.scan.osv driver",
		Long: "Downloads osv-scanner " + depscan.OSVScannerMinVersion + " (the pinned linux amd64 release, the build a box assessment runs), checks its sha256 " +
			"and installs it in this machine's scanner cache, where the dependency scan finds it before any osv-scanner on the PATH. " +
			"--how prints the vendor's own ways to install it instead and installs nothing. A machine an organization manages, or a platform with no pinned download, gets the vendor's ways.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			if how {
				fmt.Fprint(out, osvInstallOffer().Text())
				return nil
			}
			if why := osvBlocked(osvManagedFor(cmd.Context(), configPath), runtime.GOOS, runtime.GOARCH); why != "" {
				fmt.Fprint(out, osvInstallOffer().Text())
				return errors.New(why)
			}
			st := osvScannerStatus(false)
			if st.Installed {
				fmt.Fprintf(out, "osv-scanner %s is already installed at %s (sha256 %s).\n", st.Version, st.Path, st.SHA256)
				return nil
			}
			fmt.Fprintln(out, st.ConsentText)
			path, err := downloadOSVScanner(cmd.Context())
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "Installed osv-scanner %s at %s (sha256 %s).\n", st.Version, path, st.SHA256)
			return nil
		},
	}
	c.Flags().BoolVar(&how, "how", false, "print the vendor's ways to install osv-scanner; install nothing")
	c.Flags().StringVar(&configPath, "config", "", "path to config.toml (default: ~/.observer/config.toml)")
	return c
}
