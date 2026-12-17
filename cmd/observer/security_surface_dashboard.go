//go:build !sbo_omit_security && !sbo_omit_security_surface && !sbo_omit_security_dast

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/secfix"
	"github.com/marmutapp/superbased-observer/internal/secsurface"
	"github.com/marmutapp/superbased-observer/internal/secsurfacenet"
)

// security_surface_dashboard.go is the Infrastructure security page's
// Domains card seam (dashapi.SecuritySurface): the same domains file and
// run as `observer security surface`, changed and started by the person on
// the page (a CapabilityLocal route behind the confirm token; guard rule
// R-165 keeps agents off it). One run at a time in the daemon, with a stop.

// surfaceRuns is the daemon's one running domain run.
var surfaceRuns struct {
	mu      sync.Mutex
	running *dashapi.SurfaceRunning
	cancel  context.CancelFunc
	// lastErr is the last run's failure to record, in words.
	lastErr string
	// installing: the templates download is going.
	installing bool
	// nucleiInstalling: the pinned nuclei download is going.
	nucleiInstalling bool
}

// surfaceNucleiDownload downloads, checks and installs the pinned nuclei
// release (the app scan's guided install, set by
// security_surface_nuclei_install.go in a build that carries it; nil
// otherwise). surfaceNucleiAcceptText is what the person accepts first.
var (
	surfaceNucleiDownload   func(ctx context.Context) (string, error)
	surfaceNucleiAcceptText = func() string { return "" }
)

func securitySurfaceDash(configPath string) *dashapi.SecuritySurface {
	return &dashapi.SecuritySurface{
		State: func(context.Context) dashapi.SurfaceState { return surfaceDashState(configPath) },
		Action: func(_ context.Context, a dashapi.SurfaceAction) (dashapi.SurfaceActionResult, error) {
			return surfaceDashAction(configPath, a)
		},
	}
}

func surfaceDashState(configPath string) dashapi.SurfaceState {
	st := dashapi.SurfaceState{Compiled: true, Beta: secsurface.BetaNote, Domains: []dashapi.SurfaceDomain{}}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err == nil {
		l := secsurface.Limits{RatePerSecond: cfg.Security.Surface.RatePerSecond, PerHost: cfg.Security.Surface.MaxRequestsPerHost}.Normalize()
		st.RatePerSecond, st.PerHost = l.RatePerSecond, l.PerHost
	}
	fx := loadSecFixEnvAt(configPath)
	st.Fixes = []dashapi.Fix{}
	if f := fx.componentFix(secfix.Domains, "security.surface", secfix.DomainsOff, secfix.DomainsOrgBlocked); f != nil {
		st.Fixes = append(st.Fixes, *f)
	}
	e, err := openSurfaceEnv(configPath)
	if err != nil {
		if !errors.Is(err, errSurfaceNotSelected) {
			st.Error = err.Error()
		}
		return st
	}
	st.Selected = true
	st.AcceptText = surfaceAcceptText("the domain")
	managed := surfaceManaged(configPath)
	st.NucleiAvailable, st.NucleiReason, st.TemplatesInstalled = surfaceProbe(managed)
	st.CertSpotter = surfaceCertSpotterKey(e) != ""
	if st.NucleiReason != "" {
		f := fx.fix(secfix.Domains, st.NucleiReason, secfix.Params{})
		if f.Kind == string(secfix.InstallNuclei) && surfaceNucleiDownload == nil {
			// This build has no download lane for nuclei: the words stand
			// with the command line's own install.
			f.Kind, f.Label = string(secfix.Nobody), ""
		}
		st.Fixes = append(st.Fixes, f)
		if f.Kind == string(secfix.InstallNuclei) {
			st.NucleiAcceptText = surfaceNucleiAcceptText()
		}
	}
	if !st.TemplatesInstalled && !managed && st.NucleiReason != secfix.DomainsNucleiPlatform && st.NucleiReason != secfix.DomainsTemplateMissing {
		st.Fixes = append(st.Fixes, fx.fix(secfix.Domains, secfix.DomainsTemplateMissing, secfix.Params{}))
	}
	surfaceRuns.mu.Lock()
	if surfaceRuns.running != nil {
		r := *surfaceRuns.running
		st.Running = &r
	}
	st.TemplatesInstalling = surfaceRuns.installing
	st.NucleiInstalling = surfaceRuns.nucleiInstalling
	// An install failure is stale once the thing is installed (by a later
	// press, or by the command line).
	stale := (st.TemplatesInstalled && strings.HasPrefix(surfaceRuns.lastErr, surfaceTemplatesFailed)) ||
		(st.NucleiAvailable && strings.HasPrefix(surfaceRuns.lastErr, surfaceNucleiFailed))
	if surfaceRuns.lastErr != "" && !stale {
		st.Error = surfaceRuns.lastErr
	}
	surfaceRuns.mu.Unlock()
	f, err := e.read()
	if err != nil {
		st.Error = err.Error()
		return st
	}
	for _, ent := range f.Domains {
		st.Domains = append(st.Domains, surfaceDomainOf(e, ent))
	}
	return st
}

// The words an install failure starts with.
const (
	surfaceTemplatesFailed = "the templates could not be installed: "
	surfaceNucleiFailed    = "nuclei could not be installed: "
)

func surfaceDomainOf(e surfaceEnv, ent surfaceEntry) dashapi.SurfaceDomain {
	d := dashapi.SurfaceDomain{Name: ent.Name, Method: string(ent.Method), AcceptedAt: ent.AcceptedAt, ProofValue: secsurface.ProofValue(ent.Token)}
	d.ProofName = secsurface.TXTName(ent.Name)
	if ent.Method == secsurface.MethodFile {
		d.ProofName = "https://" + ent.Name + secsurface.WellKnownPath
	}
	last, ok := e.readLast(ent.Name)
	byHost := map[string]secsurface.HostResult{}
	hits := map[string]int{}
	if ok {
		t := last.Result.Finished
		d.LastRun = &t
		d.Proven, d.ProofDetail = last.Result.Proven, last.Result.ProofDetail
		d.LimitStopped, d.Stopped = last.Result.LimitStopped, last.Result.Stopped
		d.Found = last.Result.Found
		for _, tk := range last.Result.Ticks {
			d.Ticks = append(d.Ticks, string(tk))
		}
		for _, h := range last.Result.Hosts {
			byHost[h.Host] = h
		}
		for _, h := range last.Result.Hits {
			hits[h.Host]++
		}
		for _, r := range last.Recorded {
			d.Recorded = append(d.Recorded, dashapi.SurfaceRecorded(r))
		}
	}
	for _, h := range ent.Hosts {
		sh := dashapi.SurfaceHost{Host: h, Ticked: ent.Ticks(h), Findings: hits[h]}
		if hr, ok := byHost[h]; ok {
			sh.State, sh.Reason, sh.Address, sh.Requests = string(hr.State), hr.Reason, hr.Address, hr.Requests
			for _, p := range hr.Ports {
				sh.Ports = append(sh.Ports, strconv.Itoa(p.Port)+"/"+p.Scheme)
			}
			sh.NoAnswer = hr.NoAnswer
		}
		d.Hosts = append(d.Hosts, sh)
	}
	return d
}

func surfaceBad(err error) error { return fmt.Errorf("%w: %w", dashapi.ErrSurfaceBadRequest, err) }

func surfaceDashAction(configPath string, a dashapi.SurfaceAction) (dashapi.SurfaceActionResult, error) {
	if a.Action == "stop" {
		surfaceRuns.mu.Lock()
		defer surfaceRuns.mu.Unlock()
		if surfaceRuns.running == nil {
			return dashapi.SurfaceActionResult{OK: true, Message: "Nothing is running."}, nil
		}
		surfaceRuns.running.Stopping = true
		surfaceRuns.cancel()
		return dashapi.SurfaceActionResult{OK: true, Message: "Stopping."}, nil
	}
	e, err := openSurfaceEnv(configPath)
	if err != nil {
		if errors.Is(err, errSurfaceNotSelected) {
			return dashapi.SurfaceActionResult{}, fmt.Errorf("%w: %w", dashapi.ErrSurfaceNotSelected, err)
		}
		return dashapi.SurfaceActionResult{}, err
	}
	switch a.Action {
	case "add_domain":
		if !a.Accept {
			return dashapi.SurfaceActionResult{}, surfaceBad(errors.New("each domain needs your accept"))
		}
		ent, err := e.addDomain(a.Domain, secsurface.Method(a.Method), "dashboard")
		if err != nil {
			return dashapi.SurfaceActionResult{}, surfaceBad(err)
		}
		return dashapi.SurfaceActionResult{OK: true, Message: "Added " + ent.Name + ". Nothing has been sent to it."}, nil
	case "remove_domain":
		if err := e.removeDomain(a.Domain); err != nil {
			return dashapi.SurfaceActionResult{}, surfaceBad(err)
		}
		return dashapi.SurfaceActionResult{OK: true, Message: "Removed."}, nil
	case "add_host", "remove_host", "tick", "untick":
		op := map[string]string{"add_host": "add", "remove_host": "remove", "tick": "tick", "untick": "untick"}[a.Action]
		if err := e.changeHost(a.Domain, a.Host, op); err != nil {
			return dashapi.SurfaceActionResult{}, surfaceBad(err)
		}
		return dashapi.SurfaceActionResult{OK: true}, nil
	case "prove":
		f, err := e.read()
		if err != nil {
			return dashapi.SurfaceActionResult{}, err
		}
		ent, err := f.find(a.Domain)
		if err != nil {
			return dashapi.SurfaceActionResult{}, surfaceBad(err)
		}
		d := ent.Domain
		d.Ticked = nil
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res := secsurface.Run(ctx, secsurface.Input{Domain: d, Limits: e.limits()}, secsurfacenet.New(), nil)
		if res.Proven {
			return dashapi.SurfaceActionResult{OK: true, Message: "Proven: " + res.ProofDetail + "."}, nil
		}
		return dashapi.SurfaceActionResult{OK: false, Message: "Not proven: " + res.ProofDetail + "."}, nil
	case "run":
		return surfaceDashRun(configPath, e, a)
	case "certspotter_set":
		key := strings.TrimSpace(a.Key)
		if key == "" || len(key) > 4096 {
			return dashapi.SurfaceActionResult{}, surfaceBad(errors.New("no key was given"))
		}
		ks := keystore.Open(surfaceKeystoreService, filepath.Dir(filepath.Dir(e.dir)), nil)
		if err := ks.Set(surfaceKeystoreRecord, key); err != nil {
			return dashapi.SurfaceActionResult{}, err
		}
		return dashapi.SurfaceActionResult{OK: true, Message: "Kept in the " + ks.Backend() + " store."}, nil
	case "certspotter_remove":
		if err := keystore.Open(surfaceKeystoreService, filepath.Dir(filepath.Dir(e.dir)), nil).Delete(surfaceKeystoreRecord); err != nil {
			return dashapi.SurfaceActionResult{}, err
		}
		return dashapi.SurfaceActionResult{OK: true, Message: "Removed."}, nil
	case "install_templates":
		return surfaceDashInstallTemplates(configPath)
	case "install_nuclei":
		return surfaceDashInstallNuclei(configPath, a.Accept)
	case "set_limits":
		return surfaceDashSetLimits(configPath, a.RatePerSecond, a.PerHost)
	}
	return dashapi.SurfaceActionResult{}, surfaceBad(fmt.Errorf("unknown action %q", a.Action))
}

// surfaceDashRun starts one run of a domain in the background: one at a
// time in this process, stopped by the stop action.
func surfaceDashRun(configPath string, e surfaceEnv, a dashapi.SurfaceAction) (dashapi.SurfaceActionResult, error) {
	var ticks []secsurface.Tick
	for _, t := range a.Ticks {
		tk := secsurface.Tick(t)
		if !tk.Valid() {
			return dashapi.SurfaceActionResult{}, surfaceBad(fmt.Errorf("unknown nuclei tick %q", t))
		}
		ticks = append(ticks, tk)
	}
	f, err := e.read()
	if err != nil {
		return dashapi.SurfaceActionResult{}, err
	}
	ent, err := f.find(a.Domain)
	if err != nil {
		return dashapi.SurfaceActionResult{}, surfaceBad(err)
	}
	surfaceRuns.mu.Lock()
	if surfaceRuns.running != nil {
		surfaceRuns.mu.Unlock()
		return dashapi.SurfaceActionResult{}, fmt.Errorf("%w: %s is being checked", dashapi.ErrSurfaceBusy, surfaceRuns.running.Domain)
	}
	ctx, cancel := context.WithCancel(context.Background())
	surfaceRuns.running = &dashapi.SurfaceRunning{Domain: ent.Name, Started: time.Now().UTC(), Hosts: len(ent.Hosts)}
	surfaceRuns.cancel, surfaceRuns.lastErr = cancel, ""
	surfaceRuns.mu.Unlock()
	managed := surfaceManaged(configPath)
	go func() {
		var runErr error
		defer func() {
			cancel()
			surfaceRuns.mu.Lock()
			surfaceRuns.running, surfaceRuns.cancel = nil, nil
			if runErr != nil {
				surfaceRuns.lastErr = "the last run could not be recorded: " + runErr.Error()
			}
			surfaceRuns.mu.Unlock()
		}()
		_, runErr = e.run(ctx, ent.Name, ticks, managed, func(r secsurface.Result) {
			surfaceRuns.mu.Lock()
			if surfaceRuns.running != nil {
				surfaceRuns.running.HostsDone = len(r.Hosts)
			}
			surfaceRuns.mu.Unlock()
		})
	}()
	return dashapi.SurfaceActionResult{OK: true, Message: "Started."}, nil
}

// surfaceDashInstallTemplates downloads the pinned nuclei templates in the
// background (installed only when their digest is the pinned one).
func surfaceDashInstallTemplates(configPath string) (dashapi.SurfaceActionResult, error) {
	if surfaceManaged(configPath) {
		return dashapi.SurfaceActionResult{}, surfaceBad(errSurfaceTemplatesManaged)
	}
	dest, err := surfaceTemplatesDir()
	if err != nil {
		return dashapi.SurfaceActionResult{}, err
	}
	surfaceRuns.mu.Lock()
	if surfaceRuns.installing {
		surfaceRuns.mu.Unlock()
		return dashapi.SurfaceActionResult{}, fmt.Errorf("%w: the templates are being installed", dashapi.ErrSurfaceBusy)
	}
	surfaceRuns.installing, surfaceRuns.lastErr = true, ""
	surfaceRuns.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		_, err := secsurfacenet.DownloadTemplates(ctx, dest)
		surfaceRuns.mu.Lock()
		surfaceRuns.installing = false
		if err != nil {
			surfaceRuns.lastErr = surfaceTemplatesFailed + err.Error()
		}
		surfaceRuns.mu.Unlock()
	}()
	return dashapi.SurfaceActionResult{OK: true, Message: "Downloading nuclei-templates " + secsurface.TemplatesVersion + "; they are installed only if their digest is the pinned one."}, nil
}

// surfaceDashInstallNuclei downloads the pinned nuclei release in the
// background, on the person's accept of its size and source. A machine an
// organization manages never downloads it (its scanners come from the org
// mirror).
func surfaceDashInstallNuclei(configPath string, accept bool) (dashapi.SurfaceActionResult, error) {
	if surfaceManaged(configPath) {
		return dashapi.SurfaceActionResult{}, surfaceBad(errSurfaceTemplatesManaged)
	}
	if surfaceNucleiDownload == nil {
		return dashapi.SurfaceActionResult{}, surfaceBad(errors.New("this build cannot download nuclei"))
	}
	if !accept {
		return dashapi.SurfaceActionResult{}, surfaceBad(errors.New("installing nuclei needs your accept"))
	}
	surfaceRuns.mu.Lock()
	if surfaceRuns.nucleiInstalling {
		surfaceRuns.mu.Unlock()
		return dashapi.SurfaceActionResult{}, fmt.Errorf("%w: nuclei is being installed", dashapi.ErrSurfaceBusy)
	}
	surfaceRuns.nucleiInstalling, surfaceRuns.lastErr = true, ""
	surfaceRuns.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		_, err := surfaceNucleiDownload(ctx)
		surfaceRuns.mu.Lock()
		surfaceRuns.nucleiInstalling = false
		if err != nil {
			surfaceRuns.lastErr = surfaceNucleiFailed + err.Error()
		}
		surfaceRuns.mu.Unlock()
	}()
	return dashapi.SurfaceActionResult{OK: true, Message: "Downloading nuclei " + secengine.NucleiVersion + "; it is installed only if it is the pinned release."}, nil
}

// surfaceDashSetLimits writes the two limits to [security.surface] in the
// person's config file (comments kept, the old file backed up). Every run
// reads them, so the next run uses them.
func surfaceDashSetLimits(configPath string, rate float64, perHost int) (dashapi.SurfaceActionResult, error) {
	c := config.SecuritySurfaceConfig{RatePerSecond: rate, MaxRequestsPerHost: perHost}
	if rate == 0 || perHost == 0 {
		return dashapi.SurfaceActionResult{}, surfaceBad(errors.New("give both limits"))
	}
	if err := c.Validate(); err != nil {
		return dashapi.SurfaceActionResult{}, surfaceBad(err)
	}
	path, err := config.ResolveGlobalPath(configPath)
	if err != nil {
		return dashapi.SurfaceActionResult{}, err
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: path})
	if err != nil {
		return dashapi.SurfaceActionResult{}, err
	}
	cfg.Security.Surface = c
	patches := []config.Patch{
		{Dotted: "security.surface.rate_per_second", RHS: strconv.FormatFloat(rate, 'f', -1, 64), Scalar: true},
		{Dotted: "security.surface.max_requests_per_host", RHS: strconv.Itoa(perHost), Scalar: true},
	}
	if !strings.Contains(patches[0].RHS, ".") {
		patches[0].RHS += ".0"
	}
	if _, err := config.PatchFile(path, cfg, patches); err != nil {
		return dashapi.SurfaceActionResult{}, err
	}
	return dashapi.SurfaceActionResult{OK: true, Message: fmt.Sprintf("Saved: at most %s requests a second and %d per host. The next run uses them.", strconv.FormatFloat(rate, 'f', -1, 64), perHost)}, nil
}

// surfaceProbeCache keeps the last nuclei and templates check: both hash
// on disk (the program and 10,000 templates), so the card's state, read on
// every poll, checks again only when the files changed.
var surfaceProbeCache struct {
	mu        sync.Mutex
	key       string
	available bool
	reason    string
	templates bool
}

// surfaceProbe reports whether the nuclei ticks can run here (and why
// not) and whether the pinned templates are installed.
func surfaceProbe(managed bool) (bool, string, bool) {
	key := strconv.FormatBool(managed)
	if base, err := os.UserCacheDir(); err == nil {
		nd := filepath.Join(base, "superbased-observer", "scanners", "nuclei")
		for _, p := range []string{filepath.Join(nd, "install.json"), filepath.Join(nd, "bin", secengine.NucleiProgram)} {
			if fi, err := os.Stat(p); err == nil {
				key += "|" + fi.ModTime().String() + "|" + strconv.FormatInt(fi.Size(), 10)
			}
		}
	}
	tdir, terr := surfaceTemplatesDir()
	if terr == nil {
		if fi, err := os.Stat(tdir); err == nil {
			key += "|" + fi.ModTime().String()
		}
	}
	surfaceProbeCache.mu.Lock()
	defer surfaceProbeCache.mu.Unlock()
	if surfaceProbeCache.key == key {
		return surfaceProbeCache.available, surfaceProbeCache.reason, surfaceProbeCache.templates
	}
	nuc, why := surfaceNucleiCode(managed)
	templates := false
	if terr == nil {
		_, err := secsurfacenet.CheckTemplates(tdir)
		templates = err == nil
	}
	surfaceProbeCache.key, surfaceProbeCache.available, surfaceProbeCache.reason, surfaceProbeCache.templates = key, nuc != nil, why, templates
	return nuc != nil, why, templates
}
