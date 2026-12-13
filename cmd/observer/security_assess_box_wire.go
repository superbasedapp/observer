//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/workspace"
)

// security_assess_box_wire.go is the cmd wiring of the box assessment: it builds
// the dashapi.Box seam the dashboard's routes use. The seam holds the daemon's
// lifetime context, reads the machine's plain facts for a plan (the sandbox rows
// that can run it and what each declares, the box-minute limits, the upload's size
// and scope key, each engine's availability), runs one assessment and deletes what a
// run left. Nothing here dials by itself and no backend is named: the rows come from
// a boxRowSource (production: the registered hosted drivers whose registry row
// declares a box assessment duty), and a launch builds the row's own client. With
// sbo_omit_security (or without the hosted sandboxes) security_assess_box_wire_omit.go
// stands in.
//
// Ported from the fork's security_assess_box_wire.go (11a583e... and 805bc6f5ef):
// the profile offers (security_assess_box_setup.go), the review facts and the
// repository-source facts. The fork's scan profile, its sealed-isolation tick and its
// node-memory read are not carried: the scan box here needs no profile, and the
// isolation asked is the box_min_isolation setting.

// boxFactsTTL is how long a plan's facts are reused: a plan is re-read as the person
// types, and the reads are not free.
const boxFactsTTL = 4 * time.Second

// dashboardBox builds the seam. ctx is the daemon's root context; database reads
// whether the node is managed (an org's rule pack and pins hold then). An
// owner-managed machine (the developer's own personal organization) reads as an
// individual node here, as it does for the rest of code security
// (codeSecurityManagedLookup): the engine decisions this value feeds are the same
// ones, so a box assessment installs and runs engines on the developer's own consent.
func dashboardBox(ctx context.Context, cfg config.Config, configPath string, database *sql.DB) *dashapi.Box {
	var managed func() bool
	if database != nil {
		managed = codeSecurityManagedLookup(store.New(database))
	}
	return newBoxWire(ctx, cfg, configPath, managed, hostedBoxRows).seam()
}

// boxCleanupFor is the restart pass's cleanup: it deletes the box a run's record
// names.
func boxCleanupFor() func(ctx context.Context, runID string) error {
	return func(ctx context.Context, runID string) error {
		obs, err := hostedObserverDir()
		if err != nil {
			return err
		}
		return boxCleanup(ctx, obs, runID)
	}
}

type boxFactsEntry struct {
	at    time.Time
	facts dashapi.BoxFacts
}

type boxWire struct {
	ctx        context.Context
	cfg        config.Config
	configPath string
	managed    func() bool
	rows       boxRowSource

	mu    sync.Mutex
	cache map[string]boxFactsEntry

	// The app scan program's install job (security_assess_box_nuclei_get.go).
	nucMu      sync.Mutex
	nucRunning bool
	nucErr     string
}

func newBoxWire(ctx context.Context, cfg config.Config, configPath string, managed func() bool, rows boxRowSource) *boxWire {
	return &boxWire{ctx: ctx, cfg: cfg, configPath: configPath, managed: managed, rows: rows, cache: map[string]boxFactsEntry{}}
}

// seam is the dashapi.Box this wire serves.
func (w *boxWire) seam() *dashapi.Box {
	return &dashapi.Box{
		Ctx: w.ctx, Facts: w.facts, Run: w.runBoxAssessment, Cleanup: w.cleanup, StartToken: llmrtStartToken,
		OfferProfiles: w.offerProfiles, OfferReviewProfile: w.offerReviewProfile,
		NucleiStatus: w.nucleiStatus, InstallNuclei: w.installNucleiJob,
	}
}

// liveConfig is the config as it is on disk now (a Settings change applies without a
// restart); the daemon's start-time config when it cannot be read.
func (w *boxWire) liveConfig() config.Config {
	if w.configPath == "" {
		return w.cfg
	}
	if _, err := os.Stat(w.configPath); err != nil {
		return w.cfg
	}
	c, err := config.Load(config.LoadOptions{GlobalPath: w.configPath})
	if err != nil {
		return w.cfg
	}
	return c
}

// rowByID returns a row of the source by id.
func (w *boxWire) rowByID(cfg config.Config, id string) (boxRowDef, bool) {
	for _, d := range w.rows(cfg) {
		if d.ID == id {
			return d, true
		}
	}
	return boxRowDef{}, false
}

// cleanup deletes the box a run's record names.
func (w *boxWire) cleanup(ctx context.Context, runID string) error {
	obs, err := hostedObserverDir()
	if err != nil {
		return err
	}
	return boxCleanup(ctx, obs, runID)
}

// facts reads the machine's facts for a plan.
func (w *boxWire) facts(ctx context.Context, q dashapi.BoxQuery) dashapi.BoxFacts {
	key := q.Root + "\x00" + q.Subdir + "\x00" + q.RepoURL + "\x00" + q.Commit + "\x00" + strconv.FormatBool(secassess.BoxNeedsSetup(q.Steps, q.RepoURL))
	w.mu.Lock()
	if e, ok := w.cache[key]; ok && time.Since(e.at) < boxFactsTTL {
		w.mu.Unlock()
		return e.facts
	}
	w.mu.Unlock()
	f := w.readFacts(ctx, q)
	w.mu.Lock()
	w.cache[key] = boxFactsEntry{at: time.Now(), facts: f}
	if len(w.cache) > 32 {
		for k, e := range w.cache {
			if time.Since(e.at) > time.Minute {
				delete(w.cache, k)
			}
		}
	}
	w.mu.Unlock()
	return f
}

// readFacts reads the rows, the engines and, for a plan with a folder, the upload's
// size and scope key. It makes no box and sends no project file. The one call it may
// make is the read of a row's saved profiles and keys (names, hosts and bound states,
// never a value), and only for a plan whose steps need a box made from a profile or
// that names a repository.
func (w *boxWire) readFacts(ctx context.Context, q dashapi.BoxQuery) dashapi.BoxFacts {
	cfg := w.liveConfig()
	a := cfg.Security.Assessments
	f := dashapi.BoxFacts{Engines: map[string]dashapi.BoxEngineFact{}, MinIsoRank: vocab.IsoClass(a.BoxMinIsolation).Rank(), MinIsoClass: a.BoxMinIsolation}
	now := time.Now()
	obs, obsErr := hostedObserverDir()
	needSetup := secassess.BoxNeedsSetup(q.Steps, q.RepoURL)
	for _, d := range w.rows(cfg) {
		used := 0
		if obsErr == nil {
			used = hostedLedgerUsed(obs, d.ID, now, d.Caps.DailyBoxMinutes)
		}
		fact := d.factOf(a.BoxScanMinutes, used)
		if needSetup {
			fact.Setup = w.readSetup(ctx, d)
		}
		f.Rows = append(f.Rows, fact)
		if d.CloneOffered && cfg.Terminal.Sandbox.AllowRemoteClone {
			f.RemoteCloneAllowed = true
			if q.RepoURL != "" && workspace.ValidateBoxCloneURL(q.RepoURL, cfg.Terminal.Sandbox.RemoteAllowedHosts, d.CloneHTTPSOnly) == nil {
				f.RepoHostListed = true
			}
		}
	}
	for step, spec := range boxScanEngines {
		f.Engines[step] = spec.avail(w, cfg)
	}
	// The secrets step is Observer's own detectors on this machine: always there.
	f.Engines[string(secassess.BoxSecrets)] = dashapi.BoxEngineFact{Available: true}
	// The app scan needs the pinned nuclei on this machine.
	f.Engines[string(secassess.BoxDAST)] = w.nucleiAvail()
	switch {
	case q.RepoURL != "":
		// The tree is not on this machine before the fetch: the scope key names the
		// repository and the commit the person was shown (BoxRepoScopeKey).
		f.ScopeKey = secassess.BoxRepoScopeKey(q.RepoURL, q.Commit)
	case q.Root != "":
		m, real, err := boxPlanManifestSub(ctx, q.Root, q.Subdir, cfg)
		if err != nil {
			f.ManifestRefused = boxManifestRefusal(err)
		} else {
			f.ManifestCount, f.ManifestBytes, f.ManifestExcluded, f.ScopeKey = m.Count, m.Bytes, len(m.Excluded), m.ScopeKey
			f.GoModules = boxGoModulesAt(real)
			f.App = boxAppGuessAt(real, m)
		}
	}
	return f
}

// boxAppGuessAt guesses the app scan's start command and port from the copy's own
// files: only the fixed names of secassess.BoxAppFiles that the copy holds are read,
// each capped, and only the presence of secassess.BoxAppMarkers is checked. No file
// that may carry a secret (.env and the like) is named, so none is read.
func boxAppGuessAt(real string, m sandboxremote.Manifest) dashapi.BoxAppSuggestion {
	size := make(map[string]int64, len(m.Files))
	for _, f := range m.Files {
		size[f.Path] = f.Size
	}
	in := secassess.BoxAppInput{Files: map[string]string{}, Present: map[string]bool{}}
	for _, name := range secassess.BoxAppMarkers {
		_, in.Present[name] = size[name]
	}
	for _, name := range secassess.BoxAppFiles {
		n, ok := size[name]
		if !ok || n > secassess.BoxAppFileMax {
			continue
		}
		p := filepath.Join(real, filepath.FromSlash(name))
		if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() || fi.Size() > secassess.BoxAppFileMax {
			continue
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a fixed project-relative name the copy holds, size-checked above
		if err == nil && int64(len(b)) <= secassess.BoxAppFileMax {
			in.Files[name] = string(b)
		}
	}
	g := secassess.BoxGuessApp(in)
	return dashapi.BoxAppSuggestion{Start: g.Start, Port: g.Port, From: g.From}
}
