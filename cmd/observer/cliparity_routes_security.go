//go:build !sbo_omit_security

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/gitview"
)

// cliparity_routes_security.go: the T18.3 routes of the code security verbs
// that had none (cliparity_routes.go), for the Code security page:
//
//   - GET  /api/security/report                   `security report`
//   - GET  /api/security/export                   `security export --format sarif`
//   - GET  /api/security/exceptions/request-draft `security exception request` (the
//     drawer sends the draft through POST /api/requests, as the Requests page does)
//   - POST /api/security/provenance/export        `security provenance export`
//   - GET  /api/security/cli-jobs                 the poll of the verbs that run for
//     minutes (the refreshes, the imports, `sbom scan`), started by their own routes
//     in the feature files beside this one.
//
// Each handler calls the function its verb calls. None of these verbs is
// guarded for an agent; the guarded imports (`scan db import`, `code rules
// import`) sit under route rows of R-165 (rules_selfapproval.go).

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, securityCLITwinRoutes)
	for pattern, row := range map[string]webParity{
		"GET /api/security/report":                   {Verb: "security report"},
		"GET /api/security/export":                   {Verb: "security export"},
		"GET /api/security/exceptions/request-draft": {Verb: "security exception request"},
		"POST /api/security/provenance/export":       {Verb: "security provenance export"},
		"GET /api/security/cli-jobs":                 {Verb: "security scan db refresh", Also: []string{"security scan db import", "security scan trivy-db refresh", "security code refresh", "security sbom scan"}},
	} {
		dashboardWebParity[pattern] = row
	}
}

// securitySection is the Code security page.
const securitySection = dashapi.Section("code-security")

func securityCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		env.route("GET /api/security/report", "security report", securitySection, env.securityReportHandler),
		env.route("GET /api/security/export", "security export", securitySection, env.securityExportHandler),
		env.route("GET /api/security/exceptions/request-draft", "security exception request", securitySection, env.exceptionRequestDraftHandler),
		env.route("POST /api/security/provenance/export", "security provenance export", securitySection, env.provenanceExportHandler),
		env.route("GET /api/security/cli-jobs", "security scan", securitySection, secTwinJobHandler),
	}
}

// ---- report ---------------------------------------------------------------------

func (env cliTwinEnv) securityReportHandler(w http.ResponseWriter, r *http.Request) {
	framework := strings.TrimSpace(r.URL.Query().Get("framework"))
	if framework == "" {
		framework = "all"
	}
	rows, err := securityFrameworkReport(env.ConfigPath, framework)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{"rows": rows, "scope": "node", "frameworks": securityFrameworkNames()})
}

// ---- export (SARIF) -------------------------------------------------------------

// securityExportHandler is `security export`: ?format (sarif), ?project (a
// root hash) and ?status (default open; present and empty = every status),
// answered as a SARIF file.
func (env cliTwinEnv) securityExportHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := "sarif"
	if q.Has("format") {
		format = strings.TrimSpace(q.Get("format"))
	}
	if err := securityExportFormat(format); err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	status := "open"
	if q.Has("status") {
		status = strings.TrimSpace(q.Get("status"))
	}
	st, ok := env.store(w)
	if !ok {
		return
	}
	data, err := securityExportSARIF(r.Context(), st, strings.TrimSpace(q.Get("project")), status)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/sarif+json")
	w.Header().Set("Content-Disposition", `attachment; filename="observer-findings.sarif"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(append(data, '\n')) //nolint:gosec // G705: securityExportSARIF's own JSON encoding of the store's findings, served as an application/sarif+json attachment with no-store to the owner-local dashboard; never HTML
}

// ---- exception request ----------------------------------------------------------

// exceptionRequestDraftHandler is the request `security exception request
// <finding> <why> --duration D` would send: ?finding, ?why, ?duration. The
// finding drawer shows it and sends it through POST /api/requests (the
// Requests page's send, which prepares and sends through the same org client
// the verb uses).
func (env cliTwinEnv) exceptionRequestDraftHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id := strings.TrimSpace(q.Get("finding"))
	if id == "" {
		cliTwinError(w, http.StatusBadRequest, "finding is required")
		return
	}
	d, err := parseRequestDuration(q.Get("duration"))
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	st, ok := env.store(w)
	if !ok {
		return
	}
	in, err := findingExceptionRequest(r.Context(), st, id, strings.TrimSpace(q.Get("why")))
	if err != nil {
		status := http.StatusInternalServerError
		var none errNoSuchFinding
		if errors.As(err, &none) {
			status = http.StatusNotFound
		}
		cliTwinError(w, status, err.Error())
		return
	}
	in.RequestedDurationS = int64(d / time.Second)
	cliTwinOK(w, map[string]any{"request": in})
}

// ---- provenance export ----------------------------------------------------------

// provenanceExportBody is `security provenance export --dir D --format F
// [--commit C|--range A..B] [--notes]`; the output comes back in the reply
// (there is no --out: the page saves it).
type provenanceExportBody struct {
	Dir    string `json:"dir"`
	Format string `json:"format"`
	Commit string `json:"commit,omitempty"`
	Range  string `json:"range,omitempty"`
	Notes  bool   `json:"notes,omitempty"`
}

func (env cliTwinEnv) provenanceExportHandler(w http.ResponseWriter, r *http.Request) {
	var body provenanceExportBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	dir, ok := cliTwinAbsDir(w, body.Dir, "dir")
	if !ok {
		return
	}
	o := provExportOpts{
		configPath: env.ConfigPath, dir: dir, format: strings.TrimSpace(body.Format),
		commit: strings.TrimSpace(body.Commit), rng: strings.TrimSpace(body.Range), notes: body.Notes,
	}
	if err := provExportCheck(o); err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	root, err := provenanceResolveRoot(r.Context(), gitview.RunReadOnlyTimeout, dir)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	st, ok := env.store(w)
	if !ok {
		return
	}
	var out, log bytes.Buffer
	if err := provenanceExport(r.Context(), st, root, o, &out, &log); err != nil {
		cliTwinJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "log": log.String()})
		return
	}
	cliTwinOK(w, map[string]any{"root": root, "format": o.format, "output": out.String(), "log": log.String()})
}

// ---- paths ----------------------------------------------------------------------

// cliTwinAbsDir reads an absolute path to an existing directory (the verbs'
// DIR argument; the daemon's working directory means nothing to the page).
func cliTwinAbsDir(w http.ResponseWriter, p, field string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" || !filepath.IsAbs(p) {
		cliTwinError(w, http.StatusBadRequest, field+" must be an absolute path to a directory")
		return "", false
	}
	p = filepath.Clean(p)
	if fi, err := os.Stat(p); err != nil || !fi.IsDir() { //nolint:gosec // G703: the person's own absolute DIR argument, only stat'd to check it is a local directory; nothing is read or written here
		cliTwinError(w, http.StatusBadRequest, field+": "+p+" is not a directory on this machine")
		return "", false
	}
	return p, true
}

// cliTwinAbsFile reads an absolute path to an existing regular file.
func cliTwinAbsFile(w http.ResponseWriter, p, field string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" || !filepath.IsAbs(p) {
		cliTwinError(w, http.StatusBadRequest, field+" must be an absolute path to a file")
		return "", false
	}
	p = filepath.Clean(p)
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		cliTwinError(w, http.StatusBadRequest, field+": "+p+" is not a file on this machine")
		return "", false
	}
	return p, true
}

// ---- jobs: the verbs that run for minutes ---------------------------------------

// secTwinJobOutputMax caps a job's kept output (the tail is dropped).
const secTwinJobOutputMax = 256 << 10

// secTwinJobKeep is how many finished jobs the poll keeps.
const secTwinJobKeep = 20

// secTwinJob is one run of a long verb, as the poll answers it. The output
// is what the verb writes on the terminal.
type secTwinJob struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	Status    string     `json:"status"` // running, done, failed
	Output    string     `json:"output"`
	Error     string     `json:"error,omitempty"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
}

// secTwinJobState is a job and its live output.
type secTwinJobState struct {
	mu  sync.Mutex
	job secTwinJob
	out bytes.Buffer
}

// Write keeps the output up to secTwinJobOutputMax.
func (s *secTwinJobState) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if room := secTwinJobOutputMax - s.out.Len(); room > 0 {
		if len(p) > room {
			s.out.Write(p[:room])
		} else {
			s.out.Write(p)
		}
	}
	return len(p), nil
}

func (s *secTwinJobState) snapshot() secTwinJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.job
	j.Output = s.out.String()
	return j
}

// secTwinJobs is the daemon's table of these jobs (in memory: a restart
// forgets them, as it stops them).
var secTwinJobs = struct {
	sync.Mutex
	m map[string]*secTwinJobState
}{m: map[string]*secTwinJobState{}}

// errSecTwinJobRunning refuses a second run of a kind that is running.
var errSecTwinJobRunning = errors.New("already running")

// startSecTwinJob runs run in the background under its own timeout (not the
// request's: the page may move on while a database downloads). One run of a
// kind at a time.
func startSecTwinJob(kind string, timeout time.Duration, run func(ctx context.Context, w io.Writer) error) (secTwinJob, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return secTwinJob{}, err
	}
	s := &secTwinJobState{job: secTwinJob{ID: hex.EncodeToString(raw[:]), Kind: kind, Status: "running", StartedAt: time.Now().UTC()}}
	secTwinJobs.Lock()
	for _, o := range secTwinJobs.m {
		if o.snapshot().Kind == kind && o.snapshot().Status == "running" {
			secTwinJobs.Unlock()
			return secTwinJob{}, fmt.Errorf("%s is %w", kind, errSecTwinJobRunning)
		}
	}
	secTwinJobs.m[s.job.ID] = s
	pruneSecTwinJobsLocked()
	secTwinJobs.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		var err error
		func() {
			defer func() {
				if p := recover(); p != nil {
					err = fmt.Errorf("internal error: %v", p)
				}
			}()
			err = run(ctx, s)
		}()
		s.mu.Lock()
		now := time.Now().UTC()
		s.job.EndedAt = &now
		s.job.Status = "done"
		if err != nil {
			s.job.Status, s.job.Error = "failed", err.Error()
		}
		s.mu.Unlock()
	}()
	return s.snapshot(), nil
}

// pruneSecTwinJobsLocked drops the oldest finished jobs past secTwinJobKeep.
func pruneSecTwinJobsLocked() {
	var done []secTwinJob
	for _, s := range secTwinJobs.m {
		if j := s.snapshot(); j.Status != "running" {
			done = append(done, j)
		}
	}
	if len(done) <= secTwinJobKeep {
		return
	}
	sort.Slice(done, func(i, j int) bool { return done[i].StartedAt.Before(done[j].StartedAt) })
	for _, j := range done[:len(done)-secTwinJobKeep] {
		delete(secTwinJobs.m, j.ID)
	}
}

// secTwinJobHandler is the poll: ?id answers one job, no id every job
// (newest first, ?kind filters).
func secTwinJobHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	secTwinJobs.Lock()
	states := make([]*secTwinJobState, 0, len(secTwinJobs.m))
	for _, s := range secTwinJobs.m {
		states = append(states, s)
	}
	secTwinJobs.Unlock()
	if id := strings.TrimSpace(q.Get("id")); id != "" {
		for _, s := range states {
			if j := s.snapshot(); j.ID == id {
				cliTwinOK(w, j)
				return
			}
		}
		cliTwinError(w, http.StatusNotFound, "no such job")
		return
	}
	kind := strings.TrimSpace(q.Get("kind"))
	jobs := []secTwinJob{}
	for _, s := range states {
		if j := s.snapshot(); kind == "" || j.Kind == kind {
			jobs = append(jobs, j)
		}
	}
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].StartedAt.After(jobs[j].StartedAt) })
	cliTwinOK(w, map[string]any{"jobs": jobs})
}

// secTwinJobStart answers a start route: 202 and the job, 409 while a run of
// the kind is going.
func secTwinJobStart(w http.ResponseWriter, kind string, timeout time.Duration, run func(ctx context.Context, w io.Writer) error) {
	j, err := startSecTwinJob(kind, timeout, run)
	switch {
	case errors.Is(err, errSecTwinJobRunning):
		cliTwinError(w, http.StatusConflict, err.Error())
	case err != nil:
		cliTwinError(w, http.StatusInternalServerError, err.Error())
	default:
		cliTwinJSON(w, http.StatusAccepted, j)
	}
}

// cliTwinDirBody is the body of a verb whose argument is a directory. It
// lives here, under the module's own tag, because the deps and the opengrep
// routes both read it and either can be omitted alone.
type cliTwinDirBody struct {
	Dir string `json:"dir"`
}
