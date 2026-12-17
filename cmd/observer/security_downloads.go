//go:build !sbo_omit_security

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dlprogress"
)

// security_downloads.go is the one owner of the Code security page's
// downloads in this process (the scan engines and the vulnerability
// databases the Scanners tab starts): each runs as a dlprogress job, so
// its card shows how many megabytes arrived of how many and offers Cancel.
// A cancel stops the transfer; every download writes to a temporary file it
// removes on error and renames into place only after its checks, so a
// cancelled one leaves the earlier install as it was and the card says it
// was cancelled, never installed.

// securityDownloads holds the jobs, one per id below (an IaC engine's job
// id is its engine id: trivy, kics).
var securityDownloads = dlprogress.NewBoard()

// The download ids.
const (
	dlOpengrep   = "opengrep"
	dlOSVScanner = "osv-scanner"
	dlOSVDB      = "osv-db"
	dlOSDB       = "os-db"
	dlTrivyDB    = "trivy-db"
)

// securityDownloadTimeout bounds one download started from the page: long,
// since a 160 MB engine takes ten minutes on a slow home line and the person
// can cancel it at any time.
const securityDownloadTimeout = 2 * time.Hour

// errNoDownload is a cancel with nothing downloading.
var errNoDownload = errors.New("nothing is downloading")

// startSecurityDownload runs fn in the background as job id under ctx
// (pass context.WithoutCancel of a request's context so the download
// outlives the request; the daemon's own context so a daemon stop ends
// it). total is what it comes to (0: not known), approx marks it as an
// estimate. A job of that id already running is refused with busy.
func startSecurityDownload(ctx context.Context, id string, total int64, approx bool, busy string, fn func(ctx context.Context) error) error {
	jctx, finish, ok := securityDownloads.Start(ctx, id, total, approx)
	if !ok {
		return errors.New(busy)
	}
	go func() {
		tctx, cancel := context.WithTimeout(jctx, securityDownloadTimeout)
		defer cancel()
		err := fn(tctx)
		if err != nil && errors.Is(tctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("the download took longer than %s and was stopped; nothing new was installed", securityDownloadTimeout)
		}
		finish(err)
	}()
	return nil
}

// cancelSecurityDownload stops job id.
func cancelSecurityDownload(id string) error {
	if !securityDownloads.Cancel(id) {
		return errNoDownload
	}
	return nil
}

// downloadLastError is a failed job's error ("" for any other state).
func downloadLastError(id string) string {
	if p, ok := securityDownloads.Get(id); ok && p.State == dlprogress.StateFailed {
		return p.Error
	}
	return ""
}
