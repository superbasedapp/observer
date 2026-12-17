//go:build !sbo_omit_security && !sbo_omit_security_surface && !sbo_omit_security_dast

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/guardposture"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/secfix"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secsubject"
	"github.com/marmutapp/superbased-observer/internal/secsurface"
	"github.com/marmutapp/superbased-observer/internal/secsurfacenet"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_surface.go is the cmd seam of the Domains check (component
// security.surface, security gap closure lane C3). The rules are
// internal/secsurface's; every connection goes through
// internal/secsurfacenet (the security.surface egress lane). The domains
// the person added live in one signed file in the security directory; a
// person adds each domain with its own accept, and starts every run (guard
// rule R-165 denies an agent the verbs, the route prefix and the file).

// surfaceKeystoreService holds the person's own Cert Spotter key.
const (
	surfaceKeystoreService = "sbo-surface-certspotter-v1"
	surfaceKeystoreRecord  = "api-key"
	surfaceMACDomain       = "sbo-surface-domains-v1"
	surfaceFileVersion     = 1
)

var errSurfaceNotSelected = fmt.Errorf("the %s component is not selected: add it under [components] (observer components status)", secsurface.ComponentID)

// errSurfaceTemplatesManaged refuses the templates download on a machine an
// organization manages: it installs scanners only from its own mirror,
// which does not carry nuclei or its templates.
var errSurfaceTemplatesManaged = errors.New("your organization manages this machine and installs scanners only from its own mirror, which does not carry nuclei or its templates; Observer's own checks still run")

// surfaceAcceptText is what a person accepts for each domain they add.
func surfaceAcceptText(domain string) string {
	return "Observer will check web hosts under " + domain + " from this machine, only after you prove you own it " +
		"(a DNS TXT record, or a file on the site) and only the hosts you tick. Each run connects only to the address " +
		"a host's name resolved to (never a private, loopback, link-local or cloud metadata address), follows no redirect " +
		"off the host, and sends at most " + secsurface.Limits{}.Normalize().String() + " by default. It checks about 10 web ports, " +
		"the certificate, and exposed files and panels; with the nuclei ticks, nuclei's exposure templates and, separately, " +
		"templates that send a working attack (intrusive, denial-of-service, brute-force and fuzzing templates are always " +
		"left out). Your hosts will see and log the requests. Findings are stored on this machine; no page body is kept. " +
		"You start every run; an agent cannot."
}

// surfaceEntry is one added domain with its accept.
type surfaceEntry struct {
	secsurface.Domain
	AcceptedAt time.Time `json:"accepted_at"`
	Surface    string    `json:"surface"`
	By         string    `json:"by,omitempty"`
}

// surfaceFile is the signed list of domains.
type surfaceFile struct {
	Version int            `json:"version"`
	Domains []surfaceEntry `json:"domains"`
	MAC     string         `json:"mac,omitempty"`
}

func (f surfaceFile) canonical() []byte {
	c := f
	c.MAC = ""
	b, _ := json.Marshal(c)
	return b
}

// surfaceEnv is what one verb opens.
type surfaceEnv struct {
	configPath string
	cfg        config.Config
	dir        string
}

func openSurfaceEnv(configPath string) (surfaceEnv, error) {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil {
		return surfaceEnv{}, err
	}
	if !securitySelected(componentSnapshotForConfig(cfg), secsurface.ComponentID) {
		return surfaceEnv{}, errSurfaceNotSelected
	}
	resolved, err := config.ResolveGlobalPath(configPath)
	if err != nil {
		return surfaceEnv{}, err
	}
	dir := secposture.LayoutFor(resolved).Dir
	if dir == "" {
		return surfaceEnv{}, errors.New("no security directory for the domains file")
	}
	return surfaceEnv{configPath: configPath, cfg: cfg, dir: filepath.Join(dir, "surface")}, nil
}

func (e surfaceEnv) keyPath() string {
	return filepath.Join(filepath.Dir(filepath.Dir(e.dir)), guardposture.KeyFilename)
}

func (e surfaceEnv) limits() secsurface.Limits {
	return secsurface.Limits{RatePerSecond: e.cfg.Security.Surface.RatePerSecond, PerHost: e.cfg.Security.Surface.MaxRequestsPerHost}.Normalize()
}

// surfaceFileMu keeps one writer of the domains file in this process.
var surfaceFileMu sync.Mutex

// read loads the domains file; a file whose signature does not verify is
// refused (nothing in it is checked).
func (e surfaceEnv) read() (surfaceFile, error) {
	b, err := os.ReadFile(filepath.Join(e.dir, "domains.json")) //nolint:gosec // G304: a fixed name in the security directory
	if errors.Is(err, os.ErrNotExist) {
		return surfaceFile{Version: surfaceFileVersion}, nil
	}
	if err != nil {
		return surfaceFile{}, err
	}
	var f surfaceFile
	if err := json.Unmarshal(b, &f); err != nil {
		return surfaceFile{}, fmt.Errorf("the domains file could not be read: %w", err)
	}
	key, err := guardposture.ReadKey(e.keyPath())
	if err != nil || !guardposture.VerifyRecordMAC(surfaceMACDomain, f.canonical(), key, f.MAC) {
		return surfaceFile{}, errors.New("the domains file is not signed by this machine: it was changed outside Observer, so none of its domains is checked (remove it and add the domains again)")
	}
	return f, nil
}

func (e surfaceEnv) write(f surfaceFile) error {
	key, err := guardposture.LoadOrCreateKeyBeforePosture(e.keyPath())
	if err != nil {
		return err
	}
	f.Version = surfaceFileVersion
	sort.Slice(f.Domains, func(i, j int) bool { return f.Domains[i].Name < f.Domains[j].Name })
	f.MAC = guardposture.RecordMAC(surfaceMACDomain, f.canonical(), key)
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return surfaceWriteFile(e.dir, "domains.json", b)
}

func surfaceWriteFile(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-"+name+"-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(b)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), filepath.Join(dir, name))
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}

// update reads, changes and writes the domains file under the lock.
func (e surfaceEnv) update(change func(*surfaceFile) error) error {
	surfaceFileMu.Lock()
	defer surfaceFileMu.Unlock()
	f, err := e.read()
	if err != nil {
		return err
	}
	if err := change(&f); err != nil {
		return err
	}
	return e.write(f)
}

func (f *surfaceFile) find(name string) (*surfaceEntry, error) {
	n, err := secsurface.NormalizeName(name)
	if err != nil {
		return nil, err
	}
	for i := range f.Domains {
		if f.Domains[i].Name == n {
			return &f.Domains[i], nil
		}
	}
	return nil, fmt.Errorf("%s is not added (observer security surface add %s)", n, n)
}

func surfaceAccount() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

// addDomain adds a domain with the person's accept (surface "cli" or
// "dashboard") and returns its entry.
func (e surfaceEnv) addDomain(name string, method secsurface.Method, surface string) (surfaceEntry, error) {
	d, err := secsurface.ValidateDomain(name)
	if err != nil {
		return surfaceEntry{}, err
	}
	if method == "" {
		method = secsurface.MethodDNS
	}
	if !method.Valid() {
		return surfaceEntry{}, fmt.Errorf("proof method %q: use dns or file", method)
	}
	var out surfaceEntry
	err = e.update(func(f *surfaceFile) error {
		if _, err := f.find(d); err == nil {
			return fmt.Errorf("%s is already added", d)
		}
		if len(f.Domains) >= secsurface.MaxDomains {
			return fmt.Errorf("at most %d domains can be added", secsurface.MaxDomains)
		}
		rb := make([]byte, secsurface.TokenBytes)
		if _, err := rand.Read(rb); err != nil {
			return err
		}
		tok, err := secsurface.NewToken(rb)
		if err != nil {
			return err
		}
		out = surfaceEntry{Domain: secsurface.Domain{Name: d, Method: method, Token: tok, Hosts: []string{d}, Ticked: []string{d}}, AcceptedAt: time.Now().UTC(), Surface: surface, By: surfaceAccount()}
		f.Domains = append(f.Domains, out)
		return nil
	})
	return out, err
}

func (e surfaceEnv) removeDomain(name string) error {
	return e.update(func(f *surfaceFile) error {
		ent, err := f.find(name)
		if err != nil {
			return err
		}
		n := ent.Name
		out := f.Domains[:0]
		for _, x := range f.Domains {
			if x.Name != n {
				out = append(out, x)
			}
		}
		f.Domains = out
		_ = os.Remove(filepath.Join(e.dir, surfaceLastName(n)))
		return nil
	})
}

// changeHost adds, removes, ticks or unticks one host of a domain.
func (e surfaceEnv) changeHost(domain, host, op string) error {
	return e.update(func(f *surfaceFile) error {
		ent, err := f.find(domain)
		if err != nil {
			return err
		}
		h, err := secsurface.ValidateHost(host, ent.Name)
		if err != nil {
			return err
		}
		switch op {
		case "add", "tick":
			return ent.AddHost(h, true)
		case "add-unticked":
			return ent.AddHost(h, false)
		case "untick":
			if !slicesHas(ent.Hosts, h) {
				return fmt.Errorf("%s is not one of %s's hosts", h, ent.Name)
			}
			return ent.AddHost(h, false)
		case "remove":
			ent.RemoveHost(h)
			return nil
		}
		return fmt.Errorf("unknown host change %q", op)
	})
}

func slicesHas(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func surfaceLastName(domain string) string { return "last-" + domain + ".json" }

// surfaceLast is the last run of a domain kept for the page: the result
// (facts only, no page body) and what was recorded.
type surfaceLast struct {
	Result   secsurface.Result `json:"result"`
	Recorded []surfaceRecorded `json:"recorded"`
}

type surfaceRecorded struct {
	Driver   string `json:"driver"`
	Outcome  string `json:"outcome"`
	Findings int    `json:"findings"`
	New      int    `json:"new"`
	Closed   int    `json:"closed"`
	Complete bool   `json:"complete"`
}

func (e surfaceEnv) readLast(domain string) (surfaceLast, bool) {
	b, err := os.ReadFile(filepath.Join(e.dir, surfaceLastName(domain))) //nolint:gosec // G304: a name built from a validated domain in the security directory
	if err != nil {
		return surfaceLast{}, false
	}
	var l surfaceLast
	if json.Unmarshal(b, &l) != nil {
		return surfaceLast{}, false
	}
	return l, true
}

// surfaceNucleiProgram finds the pinned nuclei on this machine (the one
// `observer security assess box install-nuclei` installs), checked against
// its install record. Not on a managed node: nuclei is not in the
// organization's mirror.
func surfaceNucleiProgram(managed bool) (string, string) {
	if managed {
		return "", secfix.DomainsNucleiManaged
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return "", secfix.DomainsNucleiPlatform
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", secfix.DomainsNucleiMissing
	}
	dir := filepath.Join(base, "superbased-observer", "scanners", "nuclei")
	prog := filepath.Join(dir, "bin", secengine.NucleiProgram)
	fi, err := os.Lstat(prog)
	if err != nil || !fi.Mode().IsRegular() {
		return "", secfix.DomainsNucleiMissing
	}
	b, err := os.ReadFile(filepath.Join(dir, "install.json")) //nolint:gosec // G304: a fixed name under the user's own cache
	if err != nil {
		return "", secfix.DomainsNucleiMissing
	}
	var rec struct {
		Version       string `json:"version"`
		ZipSHA256     string `json:"zip_sha256"`
		ProgramSHA256 string `json:"program_sha256"`
	}
	if json.Unmarshal(b, &rec) != nil || rec.Version != secengine.NucleiVersion || rec.ZipSHA256 != secengine.NucleiZipSHA256 {
		return "", secfix.DomainsNucleiMismatch
	}
	f, err := os.Open(prog) //nolint:gosec // G304: the pinned program under the user's own cache
	if err != nil {
		return "", secfix.DomainsNucleiMissing
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	_ = f.Close()
	if err != nil || hex.EncodeToString(h.Sum(nil)) != rec.ProgramSHA256 {
		return "", secfix.DomainsNucleiMismatch
	}
	return prog, ""
}

// surfaceNucleiWords are a nuclei reason's words for the CLI and a run's
// record (the dashboard shows the reason's fix instead).
var surfaceNucleiWords = map[string]string{
	secfix.DomainsNucleiManaged:   "Your organization manages this machine and installs scanners only from its own mirror, which does not carry nuclei yet; Observer's own checks still run.",
	secfix.DomainsNucleiPlatform:  "nuclei " + secengine.NucleiVersion + " is published for Linux amd64 only; Observer's own checks still run.",
	secfix.DomainsNucleiMissing:   "nuclei " + secengine.NucleiVersion + " is not installed: install it with observer security assess box install-nuclei, or Install nuclei on the Domains card.",
	secfix.DomainsNucleiMismatch:  "the nuclei on this machine does not match the pinned release; install it again with observer security assess box install-nuclei, or on the Domains card.",
	secfix.DomainsTemplateMissing: "the pinned nuclei templates (" + secsurface.TemplatesVersion + ") are not installed or do not match: install them with observer security surface templates install.",
}

// surfaceTemplatesDir is where the pinned templates are installed.
func surfaceTemplatesDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "superbased-observer", "scanners", "nuclei-templates", secsurface.TemplatesVersion), nil
}

// surfaceNuclei is the nuclei runner for a run, or nil with the reason.
func surfaceNuclei(managed bool) (secsurface.Nuclei, string) {
	n, code := surfaceNucleiCode(managed)
	if code != "" {
		return nil, surfaceNucleiWords[code]
	}
	return n, ""
}

// surfaceNucleiCode is surfaceNuclei with the reason as its secfix code.
func surfaceNucleiCode(managed bool) (secsurface.Nuclei, string) {
	prog, code := surfaceNucleiProgram(managed)
	if code != "" {
		return nil, code
	}
	tdir, err := surfaceTemplatesDir()
	if err != nil {
		return nil, secfix.DomainsTemplateMissing
	}
	if _, err := secsurfacenet.CheckTemplates(tdir); err != nil {
		return nil, secfix.DomainsTemplateMissing
	}
	return func(ctx context.Context, t secsurface.Tick, target, proxyURL string, l secsurface.Limits) secsurface.NucleiRun {
		return runSurfaceNuclei(ctx, prog, tdir, t, target, proxyURL, l)
	}, ""
}

// runSurfaceNuclei runs one tick: a throwaway HOME, no proxy from the
// environment (only the lane's own loopback proxy), no update check, no
// out-of-band server. Only template facts are read from its output.
func runSurfaceNuclei(ctx context.Context, prog, tdir string, t secsurface.Tick, target, proxyURL string, l secsurface.Limits) secsurface.NucleiRun {
	home, err := os.MkdirTemp("", "sbo-surface-nuclei-*")
	if err != nil {
		return secsurface.NucleiRun{Reason: err.Error()}
	}
	defer func() { _ = os.RemoveAll(home) }()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Hour)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, secsurface.NucleiArgs(t, tdir, target, proxyURL, l)...) //nolint:gosec // G204: the pinned program, fixed arguments
	cmd.Dir = home
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "TMPDIR=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"), "XDG_CACHE_HOME=" + filepath.Join(home, ".cache")}
	cmd.Stderr = io.Discard
	out, err := cmd.StdoutPipe()
	if err != nil {
		return secsurface.NucleiRun{Reason: err.Error()}
	}
	if err := cmd.Start(); err != nil {
		return secsurface.NucleiRun{Reason: "nuclei did not start: " + err.Error()}
	}
	var run secsurface.NucleiRun
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		if h, ok := secsurface.ParseNucleiLine(sc.Bytes()); ok {
			run.Hits = append(run.Hits, h)
		}
	}
	werr := cmd.Wait()
	switch {
	case ctx.Err() != nil:
		run.Reason = "stopped before nuclei finished"
	case werr != nil:
		run.Reason = "nuclei exited with an error: " + werr.Error()
	default:
		run.Completed = true
	}
	return run
}

// surfaceCertSpotterKey is the person's own Cert Spotter key, "" when none
// is set. It is never printed or logged.
func surfaceCertSpotterKey(e surfaceEnv) string {
	ks := keystore.Open(surfaceKeystoreService, filepath.Dir(filepath.Dir(e.dir)), nil)
	v, err := ks.Get(surfaceKeystoreRecord)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// surfaceRun is one run of one domain, recorded: the proof is checked
// again, the ticked hosts are checked, and each engine's findings are
// recorded against the domain subject.
func (e surfaceEnv) run(ctx context.Context, domain string, ticks []secsurface.Tick, managed bool, progress func(secsurface.Result)) (surfaceLast, error) {
	f, err := e.read()
	if err != nil {
		return surfaceLast{}, err
	}
	ent, err := f.find(domain)
	if err != nil {
		return surfaceLast{}, err
	}
	for _, t := range ticks {
		if !t.Valid() {
			return surfaceLast{}, fmt.Errorf("unknown nuclei tick %q (exposure or attack)", t)
		}
	}
	nb := make([]byte, 12)
	if _, err := rand.Read(nb); err != nil {
		return surfaceLast{}, err
	}
	in := secsurface.Input{Domain: ent.Domain, Limits: e.limits(), Ticks: ticks, NotFoundPath: "/observer-check-" + hex.EncodeToString(nb), Now: time.Now}
	if len(ticks) > 0 {
		in.Nuclei, in.NucleiMissing = surfaceNuclei(managed)
	}
	n := secsurfacenet.New()
	if key := surfaceCertSpotterKey(e); key != "" {
		// Certificate logs are read only after the proof holds (Run calls
		// this then).
		in.Logs = func(ctx context.Context, domain string) []string {
			names, _, err := n.CertSpotterNames(ctx, domain, key)
			if err != nil {
				return nil
			}
			return names
		}
	}
	started := time.Now()
	res := secsurface.Run(ctx, in, n, progress)
	// A stopped run still records what it found (its coverage reads
	// incomplete, so nothing older is closed): the record must not ride the
	// cancelled context.
	ctx = context.WithoutCancel(ctx)
	last := surfaceLast{Result: res}
	st, cleanup, err := surfaceStore(e.configPath)
	if err != nil {
		return last, err
	}
	defer cleanup()
	drivers := []string{secsurface.Driver}
	for _, t := range ticks {
		drivers = append(drivers, t.Driver())
	}
	sub := secsubject.Subject{Kind: secsubject.KindDomain, ID: ent.Name, Label: ent.Name, Settings: map[string]string{"how": "proof:" + string(ent.Method)}}
	for _, drv := range drivers {
		findings := secsurface.Findings(ent.Name, drv, res.Hits, started, nil)
		cov := res.Coverage(drv)
		engine := secscan.EngineIdentity{Name: drv, Version: secsurface.Version, RulePackVersion: secsurface.Version}
		if drv != secsurface.Driver {
			engine.Version, engine.RulePackVersion = secengine.NucleiVersion, secsurface.TemplatesVersion
		}
		// An older finding closes only within the parts this run checked
		// in full (its host:port answered or refused, its name is gone, or
		// its host was removed): a port that timed out keeps it open.
		out, err := secsvc.RecordSubjectRun(ctx, st, sub, secscan.Result{Findings: findings, Coverage: cov, Engine: engine}, started, time.Since(started), securityRT.notify, secsvc.PartOf{Of: res.PartOf()})
		if err != nil {
			return last, err
		}
		last.Recorded = append(last.Recorded, surfaceRecorded{Driver: drv, Outcome: string(cov.Outcome), Findings: len(findings), New: out.New, Closed: out.Closed, Complete: out.Complete})
	}
	b, err := json.MarshalIndent(last, "", "  ")
	if err == nil {
		err = surfaceWriteFile(e.dir, surfaceLastName(ent.Name), b)
	}
	return last, err
}

// surfaceStore opens the findings store.
func surfaceStore(configPath string) (*store.Store, func(), error) {
	_, database, cleanup, err := loadConfigAndDB(context.Background(), configPath)
	if err != nil {
		return nil, func() {}, err
	}
	return store.New(database), cleanup, nil
}

// surfaceManaged reports whether an organization manages this machine.
func surfaceManaged(configPath string) bool {
	st, cleanup, err := surfaceStore(configPath)
	if err != nil {
		return false
	}
	defer cleanup()
	if lookup := codeSecurityManagedLookup(st); lookup != nil {
		return lookup()
	}
	return false
}

// surfaceProofHelp is how to publish the proof, in plain words.
func surfaceProofHelp(ent surfaceEntry) string {
	if ent.Method == secsurface.MethodFile {
		return "Serve a file at https://" + ent.Name + secsurface.WellKnownPath + " whose first line is:\n  " + secsurface.ProofValue(ent.Token) +
			"\nThe file proves " + ent.Name + " only; to check names under it, use the DNS record instead."
	}
	return "Add a DNS TXT record:\n  name:  " + secsurface.TXTName(ent.Name) + "\n  value: " + secsurface.ProofValue(ent.Token) +
		"\nIt proves " + ent.Name + " and every name under it, and is checked again before every run."
}

// surfaceHostLine is one host's line in the CLI report.
func surfaceHostLine(h secsurface.HostResult) string {
	s := "  " + h.Host + ": " + string(h.State)
	if h.Address != "" {
		s += " (" + h.Address + ")"
	}
	if len(h.Ports) > 0 {
		var ps []string
		for _, p := range h.Ports {
			ps = append(ps, strconv.Itoa(p.Port)+"/"+p.Scheme)
		}
		s += " ports " + strings.Join(ps, ", ")
	}
	if len(h.NoAnswer) > 0 && h.State != secsurface.HostNoAnswer {
		var ps []string
		for _, p := range h.NoAnswer {
			ps = append(ps, strconv.Itoa(p))
		}
		s += ", no answer on " + strings.Join(ps, ", ") + " (older findings there stay open)"
	}
	if h.Requests > 0 {
		s += ", " + strconv.Itoa(h.Requests) + " requests"
	}
	if h.Reason != "" {
		s += ": " + h.Reason
	}
	return s
}
