//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxsetupnet"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_assess_box_nuclei_get.go is the guided install of the app scan's program:
// the pinned nuclei release zip downloaded through sandbox setup's egress lane
// (sandbox.setup.net, internal/sandboxsetupnet: HTTPS to github.com and its two
// release-asset hosts only, the body capped at the pin's size, no cookie, nothing
// about the project or the person sent), checked against the pinned size and sha256,
// and unpacked by the same installer the zip path uses. It runs only on a person's
// action: the dashboard's Install button (a confirm-token POST that echoes the pin the
// dialog showed) or `observer security assess box install-nuclei`; R-165 keeps an
// agent from either. An organization's machine never downloads it (its scanners come
// from the org mirror, which does not carry nuclei yet).

// boxNucleiFetch downloads the pinned zip into w (tests replace it with a fake; the
// production fetch is the lane's).
var boxNucleiFetch = func(ctx context.Context, url string, limit int64, w io.Writer) (int64, string, error) {
	return sandboxsetupnet.New(sandboxsetupnet.Options{}).Download(ctx, url, limit, w)
}

// nucleiConsentText is what a person reads before the download, on the page and on
// the command line.
func nucleiConsentText() string {
	return nucleiDownloadWords() + " Nothing about your project is sent. The program runs only inside a run box, against your app."
}

// nucleiDownloadWords is what the download does, the part every accept of it
// shares.
func nucleiDownloadWords() string {
	return fmt.Sprintf("Downloads nuclei %s for linux amd64 (%s, %s) from %s, checks it against the pinned sha256 %s and unpacks the one program into this machine's cache.",
		secengine.NucleiVersion, secengine.NucleiAsset, boxMB(secengine.NucleiZipBytes), secengine.NucleiURL(), secengine.NucleiZipSHA256)
}

// boxMB is "about N MB".
func boxMB(n int64) string { return fmt.Sprintf("about %d MB", (n+500_000)/1_000_000) }

// nucleiBlocked is why this machine may not download nuclei ("" when it may): a
// machine an organization manages installs scanners only from the org mirror. An
// owner-managed machine (the developer's own personal organization) reads as an
// individual one here, as everywhere in code security.
func (w *boxWire) nucleiBlocked() string {
	if w.managed != nil && w.managed() {
		return "Your organization manages this machine and installs scanners only from its own mirror, which does not carry nuclei yet, so it is not downloaded here. Ask your administrator for the pinned zip and install it with observer security assess box install-nuclei --zip FILE."
	}
	return ""
}

// boxNucleiBlockedFor is nucleiBlocked for the command line: the machine's tenancy
// read from its own database. A database that cannot be opened reads as an
// individual machine, as the box wire does without one.
func boxNucleiBlockedFor(ctx context.Context, configPath string) string {
	_, database, cleanup, err := loadConfigAndDB(ctx, configPath)
	if err != nil {
		return ""
	}
	defer cleanup()
	w := &boxWire{managed: codeSecurityManagedLookup(store.New(database))}
	return w.nucleiBlocked()
}

// nucleiStatus is the install state the dialog reads.
func (w *boxWire) nucleiStatus(context.Context) dashapi.BoxNucleiStatus {
	_, code := w.nucleiProgram()
	st := dashapi.BoxNucleiStatus{
		Version: secengine.NucleiVersion, URL: secengine.NucleiURL(), SHA256: secengine.NucleiZipSHA256, Bytes: secengine.NucleiZipBytes,
		Installed: code == "", Unverified: code == "driver_unverified", Blocked: w.nucleiBlocked(), ConsentText: nucleiConsentText(),
	}
	w.nucMu.Lock()
	st.Installing, st.LastError = w.nucRunning, w.nucErr
	w.nucMu.Unlock()
	return st
}

// installNucleiJob starts the download for the pin the dialog showed. The job runs
// under the daemon's context, so a daemon stop ends it; nothing is written before the
// zip verifies.
func (w *boxWire) installNucleiJob(_ context.Context, sha string) error {
	if !strings.EqualFold(strings.TrimSpace(sha), secengine.NucleiZipSHA256) {
		return &dashapi.BoxNucleiPinChanged{SHA256: secengine.NucleiZipSHA256}
	}
	if why := w.nucleiBlocked(); why != "" {
		return errors.New(why)
	}
	w.nucMu.Lock()
	if w.nucRunning {
		w.nucMu.Unlock()
		return errors.New("nuclei is already being installed")
	}
	w.nucRunning, w.nucErr = true, ""
	w.nucMu.Unlock()
	go func() {
		_, err := downloadNuclei(w.ctx)
		w.nucMu.Lock()
		w.nucRunning = false
		if err != nil {
			w.nucErr = secassess.CleanText(err.Error(), 300)
		}
		w.nucMu.Unlock()
		// The plan reads the new program at once rather than after the facts expire.
		w.mu.Lock()
		clear(w.cache)
		w.mu.Unlock()
	}()
	return nil
}

// downloadNuclei fetches the pinned zip, checks it and installs the program.
func downloadNuclei(ctx context.Context) (string, error) {
	var buf bytes.Buffer
	buf.Grow(int(secengine.NucleiZipBytes))
	n, sum, err := boxNucleiFetch(ctx, secengine.NucleiURL(), secengine.NucleiZipBytes, &buf)
	if err != nil {
		return "", fmt.Errorf("the download did not finish: %w", err)
	}
	if n != secengine.NucleiZipBytes || !strings.EqualFold(sum, secengine.NucleiZipSHA256) {
		return "", fmt.Errorf("the download is not the pinned release (%d bytes, sha256 %s): nothing was installed", n, sum)
	}
	return installNucleiBytes(buf.Bytes())
}
