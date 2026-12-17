//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvdb"
	"github.com/marmutapp/superbased-observer/internal/secscan/scalibrfacade"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_scan_dash.go is the dashboard seam of the scanners' one-time
// database accept (operator ruling PT-19 (2)): the Scanners card reads the
// download gate's state through it and records the developer's accept
// given in its confirm dialog, through the same record the CLI writes
// (osvdb.RecordConsent) and the same gate the daemon walks
// (depsDownloadGate).

// scannerDBDash returns the seam for the config at configPath; ctx is the daemon's
// root context, which a background install (osv-scanner's) runs under.
func scannerDBDash(ctx context.Context, configPath string, database *sql.DB) *dashapi.ScannerDB {
	open := func() (*depsScanEnv, bool, error) {
		cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
		if err != nil {
			return nil, false, err
		}
		resolved, err := config.ResolveGlobalPath(configPath)
		if err != nil {
			return nil, false, err
		}
		dir := secposture.LayoutFor(resolved).Dir
		e := &depsScanEnv{cfg: cfg, dir: dir, db: osvdb.Open(filepath.Join(dir, "osv")), disclose: readDepsDisclosure(dir), consent: osvdb.ReadConsent(dir, depsRecordKey(dir)), osConsent: osvdb.ReadOSConsent(dir, depsRecordKey(dir))}
		// The package lookup posture's records (lane RM-2).
		e.remoteConsent, e.remotePrivate = osvdb.ReadRemoteConsent(dir, depsRecordKey(dir)), osvdb.ReadRemotePrivateConsent(dir, depsRecordKey(dir))
		e.configPath, e.logger = configPath, slog.Default()
		if database != nil {
			if lk := codeSecurityManagedLookup(store.New(database)); lk != nil {
				e.managed = lk()
			}
		}
		return e, depsScanSelected(componentSnapshotForConfig(cfg)), nil
	}
	seam := &dashapi.ScannerDB{
		Status: func(context.Context) (dashapi.ScannerDBStatus, error) {
			e, _, err := open()
			if err != nil {
				return dashapi.ScannerDBStatus{}, err
			}
			return scannerDBStatus(e), nil
		},
		// Accept records the accept (once: an accept already given is kept
		// as it was) and starts the download now, as the page's job, so the
		// card shows its megabytes and offers Cancel instead of waiting for
		// the daemon's next refresh.
		Accept: func(context.Context) error { return acceptOSVDBDashJob(ctx, configPath, open) },
		// The OS release databases' one accept (ruling Q1 (b)), its own
		// signed record (osvdb.RecordOSConsent).
		AcceptOS: func(context.Context) error { return acceptOSDBDashJob(ctx, configPath, open) },
		// CancelDownload stops one of the page's downloads.
		CancelDownload: func(_ context.Context, id string) error {
			switch id {
			case dlOSVDB, dlOSDB, dlTrivyDB, dlOSVScanner:
				return cancelSecurityDownload(id)
			}
			return fmt.Errorf("no download is named %q", id)
		},
	}
	// The package lookup posture (lane RM-2, plan section 13.10): the
	// Privacy page's card reads it and changes it through the one writer
	// the CLI uses (applyLookupChange); a managed node refuses every change.
	seam.Lookup = func(ctx context.Context) (dashapi.PackageLookupStatus, error) {
		e, _, err := open()
		if err != nil {
			return dashapi.PackageLookupStatus{}, err
		}
		return lookupStatus(ctx, e), nil
	}
	seam.SetLookup = func(ctx context.Context, ch dashapi.PackageLookupChange) error {
		e, active, err := open()
		if err != nil {
			return err
		}
		if !active {
			return errors.New("no dependency driver is selected on this node")
		}
		return applyLookupChange(ctx, e, lookupChange{PackageLookupChange: ch, surface: "dashboard"})
	}
	// The artifact folders (M3L-2 item 4, ruling 2026-11-05): a project's
	// candidate build output folders and the developer's per-folder choice.
	// Local to this machine and the developer's call (guard rule R-165
	// denies an agent the route and the file); a managed node's developer
	// keeps the choice too, since artifacts are the developer's own build
	// output.
	seam.Artifacts = func(_ context.Context, root string) (dashapi.ArtifactFolders, error) {
		e, _, err := open()
		if err != nil {
			return dashapi.ArtifactFolders{}, err
		}
		return artifactFolders(e.dir, root), nil
	}
	seam.SetArtifact = func(_ context.Context, root string, ch dashapi.ArtifactChange) error {
		e, active, err := open()
		if err != nil {
			return err
		}
		if !active {
			return errors.New("no dependency driver is selected on this node")
		}
		if !scalibrfacade.Compiled {
			return errors.New("the SCALIBR driver, which reads build artifacts, is not in this build")
		}
		_, err = setArtifactDir(e.dir, root, ch.Dir, ch.Enabled)
		return err
	}
	// The Go source check (3b-src): the project's signed opt-in, its status
	// and a run started from the card. The developer's (R-165 denies an
	// agent the route and the record).
	wireReachSourceDash(seam, open)
	// Trivy's database accept (lane OS-2 T), its own signed record
	// (osvdb.RecordTrivyConsent); nil in a build without the Trivy image
	// driver, so the route answers 404.
	if trivyImageCompiled() {
		seam.AcceptTrivyDB = func(context.Context) error { return acceptTrivyDBDashJob(ctx, configPath, open) }
	}
	// osv-scanner's guided install (v1.49.2, D-766 lifted).
	var managed func() bool
	if database != nil {
		managed = codeSecurityManagedLookup(store.New(database))
	}
	wireOSVScannerDash(ctx, seam, managed)
	return seam
}

// scannerDBOpen opens the node's dependency scan state for one request and
// reports whether a dependency driver is selected.
type scannerDBOpen func() (*depsScanEnv, bool, error)

// acceptOSVDBDashJob records the OSV databases' accept (once: an accept
// already given is kept as it was) and starts the download now, as the
// page's job, so the card shows its megabytes and offers Cancel instead of
// waiting for the daemon's next refresh.
func acceptOSVDBDashJob(ctx context.Context, configPath string, open scannerDBOpen) error {
	e, active, err := open()
	if err != nil {
		return err
	}
	if !active {
		return errors.New("no dependency driver is selected on this node")
	}
	if e.managed {
		return errors.New("a managed node's OSV databases come from its organization's mirror: there is nothing to accept")
	}
	if !e.consent.Accepted() {
		key, err := depsRecordSigningKey(e.dir)
		if err != nil {
			return err
		}
		if _, err := osvdb.RecordConsent(e.dir, "dashboard", depsLocalAccount(), time.Now(), key); err != nil {
			return err
		}
	}
	if securityDownloads.Running(dlOSVDB) {
		return nil // already downloading: the accept joins it
	}
	return startOSVDBDownload(ctx, configPath)
}

// acceptOSDBDashJob records the OS release databases' one accept (ruling
// Q1 (b)), its own signed record (osvdb.RecordOSConsent). A release
// downloads when an image scan needs it; the releases already installed
// refresh now, as the page's job.
func acceptOSDBDashJob(ctx context.Context, configPath string, open scannerDBOpen) error {
	e, active, err := open()
	if err != nil {
		return err
	}
	if !active {
		return errors.New("no dependency driver is selected on this node")
	}
	if e.managed {
		return errors.New("a managed node's OS release databases come from its organization's mirror: there is nothing to accept")
	}
	if !e.osConsent.Accepted() {
		key, err := depsRecordSigningKey(e.dir)
		if err != nil {
			return err
		}
		if _, err := osvdb.RecordOSConsent(e.dir, "dashboard", depsLocalAccount(), time.Now(), key); err != nil {
			return err
		}
	}
	if len(e.db.OSReleasesInstalled()) == 0 || securityDownloads.Running(dlOSDB) {
		return nil
	}
	return startOSDBDownload(ctx, configPath)
}

// acceptTrivyDBDashJob records Trivy's database accept (lane OS-2 T, its
// own signed record osvdb.RecordTrivyConsent) and starts the download now,
// as the page's job (bytes and Cancel).
func acceptTrivyDBDashJob(ctx context.Context, configPath string, open scannerDBOpen) error {
	e, _, err := open()
	if err != nil {
		return err
	}
	if !trivyDBAccepted(e) {
		if err := acceptTrivyDBDash(e); err != nil {
			return err
		}
	}
	if securityDownloads.Running(dlTrivyDB) {
		return nil
	}
	return startSecurityDownload(ctx, dlTrivyDB, osvdb.TrivyApproxDownloadMB*1_000_000, true, "Trivy's database is already downloading", func(jctx context.Context) error {
		je, err := openSelectedDepsScanEnv(jctx, configPath)
		if err != nil {
			return err
		}
		defer je.cleanup()
		return trivyDBDownloadNow(jctx, je)
	})
}

// scannerDBStatus assembles the card's state.
func scannerDBStatus(e *depsScanEnv) dashapi.ScannerDBStatus {
	out := dashapi.ScannerDBStatus{
		Accepted: e.consent.Accepted(), ApproxMB: osvdb.ApproxDownloadMB, Source: osvdb.Source, Text: osvdb.ConsentText,
		Managed: e.managed, Blocked: e.downloadBlocked(),
	}
	if out.Accepted {
		out.AcceptedAt, out.AcceptedOn, out.By = e.consent.AcceptedAt.UTC().Format(time.RFC3339), e.consent.Surface, e.consent.By
	}
	if eps, err := e.db.Installed(); err == nil {
		out.Installed = len(eps)
	}
	out.DBSource, out.SourceOrder = e.dbSetting(), e.sourcePlan()
	if rec, ok := readDepsOSVSource(e.dir); ok {
		out.LastSource, out.LastSourceAt, out.Fallback, out.SourceError = rec.Source, rec.At.UTC().Format(time.RFC3339), rec.Fallback, rec.Error
	}
	out.OS = osDBStatus(e)
	if out.OS != nil {
		out.OS.Download = securityDownloads.Ptr(dlOSDB)
	}
	out.Image = imageDriverStatus(e) // lane OS-2 T
	if out.Image != nil && out.Image.Trivy != nil {
		out.Image.Trivy.DB.Download = securityDownloads.Ptr(dlTrivyDB)
	}
	out.Download = securityDownloads.Ptr(dlOSVDB)
	lk := lookupStatus(context.Background(), e) // lane RM-2
	out.Lookup = &lk
	return out
}

// startOSVDBDownload refreshes the language OSV databases now as the page's
// job (the accept's download): the same refresh as the daemon's tick and
// `observer security scan db refresh`, from the node's first source that
// serves it. The source's client counts the bytes on the job's context
// (dlprogress); a first download's total is the accept's "about 300 MB".
// A cancel ends the refresh: each ecosystem's database is swapped in only
// whole and checked, so one that finished before the cancel is installed
// and every other keeps what it had.
func startOSVDBDownload(ctx context.Context, configPath string) error {
	e, err := openSelectedDepsScanEnv(ctx, configPath)
	if err != nil {
		return err
	}
	blocked := e.downloadBlocked()
	var total int64
	if eps, err := e.db.Installed(); err == nil && len(eps) == 0 {
		total = osvdb.ApproxDownloadMB * 1_000_000
	}
	e.cleanup()
	if blocked != "" {
		return fmt.Errorf("the OSV database download is not allowed here (%s)", blocked)
	}
	return startSecurityDownload(ctx, dlOSVDB, total, true, "the OSV databases are already downloading", func(jctx context.Context) error {
		je, err := openSelectedDepsScanEnv(jctx, configPath)
		if err != nil {
			return err
		}
		defer je.cleanup()
		rep, blocked, err := je.refreshDB(jctx)
		switch {
		case blocked != "":
			return fmt.Errorf("the OSV database download is not allowed here (%s)", blocked)
		case err != nil:
			return err
		case len(rep.Failed) > 0:
			return fmt.Errorf("%d of %d databases did not download; each keeps what it had (see the database list)", len(rep.Failed), len(rep.Failed)+len(rep.Changed)+len(rep.Unchanged))
		}
		// The exploit data rides the same accept, as on the daemon's tick.
		if !je.osvImportOnly() {
			je.refreshExploitNow(jctx, time.Now())
		}
		return nil
	})
}

// startOSDBDownload refreshes the installed OS release databases now as the
// page's job; the feed client counts the bytes (dlprogress). A cancel keeps
// each release's installed database.
func startOSDBDownload(ctx context.Context, configPath string) error {
	return startSecurityDownload(ctx, dlOSDB, 0, true, "the OS release databases are already downloading", func(jctx context.Context) error {
		je, err := openSelectedDepsScanEnv(jctx, configPath)
		if err != nil {
			return err
		}
		defer je.cleanup()
		rep := je.refreshOSReleases(jctx, time.Now())
		switch {
		case rep.Blocked != "":
			return fmt.Errorf("the OS release database download is not allowed here (%s)", rep.Blocked)
		case jctx.Err() != nil:
			return jctx.Err()
		case len(rep.Failed) > 0:
			return fmt.Errorf("%d of %d releases did not refresh; each keeps its installed database", len(rep.Failed), len(rep.Failed)+len(rep.Changed)+len(rep.Unchanged))
		}
		return nil
	})
}
