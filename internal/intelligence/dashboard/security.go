//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/guardposture"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/seclang"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secsubject"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security.go serves the security pillar's Phase A routes (security pillar
// plan sections 4.2 and 4.10): the Code security page's posture summary and
// its findings list. A feature-owned file: with sbo_omit_security the
// routes answer 404 component_not_installed (security_omit.go), and while
// the module is inactive the component guard answers it for them.
// securityProjectRow is one project's posture on GET /api/security/status.
//
// A row names its project: ProjectID is the projects row (the Projects
// page's `?project=<id>` detail), Name and RootPath the same name and root
// GET /api/projects serves the same viewers. Before 2026-11-02 a row
// carried only the 64-hex root hash, and the page printed its first 12
// characters, which read as a git commit id: the regression this naming
// fixes (TestSecurityStatusNamesProjects).
type securityProjectRow struct {
	ProjectRootHash string `json:"project_root_hash"`
	ProjectID       int64  `json:"project_id,omitempty"`
	Name            string `json:"name"`
	RootPath        string `json:"root_path,omitempty"`
	LastSessionAt   string `json:"last_session_at,omitempty"`
	// Active is a project the posture writer signs (a session within
	// secsvc.DefaultActiveWithin); an idle project is listed while the
	// store still holds findings or scan runs for it.
	Active   bool              `json:"active"`
	State    string            `json:"state"`
	Reason   string            `json:"reason"`
	Blocking int               `json:"blocking"`
	Open     int               `json:"open"`
	Counts   []securityCountJS `json:"counts"`
	// LastScanAt is the newest working-tree scan run (any driver), Runs
	// each driver's newest run.
	LastScanAt string          `json:"last_scan_at,omitempty"`
	Runs       []securityRunJS `json:"runs"`
	// SubjectKind is set when the row is not a repository but a subject of
	// the Code security page (a container image, lane T0): Name is then its
	// label, and no commit check reads its findings.
	SubjectKind string `json:"subject_kind,omitempty"`
}

type securityCountJS struct {
	Category string `json:"category"`
	Severity string `json:"severity"`
	N        int    `json:"n"`
}

// securityRunJS is one driver's newest scan run on a project.
type securityRunJS struct {
	Driver     string `json:"driver"`
	Scope      string `json:"scope"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
	Findings   int    `json:"findings"`
	StartedAt  string `json:"started_at"`
	DurationMS int64  `json:"duration_ms"`
}

// securityStatusResponse is GET /api/security/status.
type securityStatusResponse struct {
	Module   string               `json:"module"`
	Projects []securityProjectRow `json:"projects"`
}

// securityProjectIndex maps a root hash to its projects row (every path
// root the store holds).
func securityProjectIndex(ctx context.Context, st *store.Store) (map[string]store.SecProjectRef, error) {
	refs, err := st.SecProjectRefs(ctx)
	if err != nil {
		return nil, err
	}
	return indexSecurityProjects(refs), nil
}

// indexSecurityProjects keys refs by root hash. A worktree the
// worktree-roots backfill folded into another project holds a repair mark
// as its name; it is named "<main project> › <its own folder>" instead
// (just the folder when the main project is not among refs).
func indexSecurityProjects(refs []store.SecProjectRef) map[string]store.SecProjectRef {
	byID := make(map[int64]store.SecProjectRef, len(refs))
	for _, r := range refs {
		byID[r.ID] = r
	}
	out := make(map[string]store.SecProjectRef, len(refs))
	for _, r := range refs {
		if store.IsWorktreeRootMovedMark(r.Name) {
			folder := filepath.Base(filepath.Clean(r.Root))
			id, ok := store.WorktreeRootMovedTarget(r.Name)
			r.Name = folder
			if ok {
				if t, found := byID[id]; found && !store.IsWorktreeRootMovedMark(t.Name) {
					r.Name = securityProjectName(t) + " › " + folder
				}
			}
		}
		out[secposture.ProjectRootHash(r.Root)] = r
	}
	return out
}

// securityProjectName is the name a project row shows: the projects row's
// own name, else the root's last element.
func securityProjectName(r store.SecProjectRef) string {
	if r.Name != "" {
		return r.Name
	}
	return filepath.Base(filepath.Clean(r.Root))
}

// handleSecurityStatus serves GET /api/security/status: every active
// project's derived posture state (what the hook would read now), plus
// every idle project the store still holds findings or scan runs for, each
// with its open finding counts and its newest scan runs.
func (s *Server) handleSecurityStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	resolved, _ := config.ResolveGlobalPath(s.opts.ConfigPath)
	layout := secposture.LayoutFor(resolved)
	gp := guardposture.Load(guardposture.PosturePath(resolved), guardposture.KeyPath(resolved))
	module := secposture.ModuleSignalFrom(gp.State, gp.Posture)
	st := store.New(s.db())
	now := time.Now()
	// The projects the posture writer signs (secsvc.WriteAll).
	roots, err := st.SecActiveProjectRoots(ctx, now.Add(-secsvc.DefaultActiveWithin))
	if err != nil {
		http.Error(w, "load projects: "+err.Error(), http.StatusInternalServerError)
		return
	}
	index, err := securityProjectIndex(ctx, st)
	if err != nil {
		http.Error(w, "load projects: "+err.Error(), http.StatusInternalServerError)
		return
	}
	held, err := st.SecProjects(ctx)
	if err != nil {
		http.Error(w, "load projects: "+err.Error(), http.StatusInternalServerError)
		return
	}
	subjects, err := securitySubjectIndex(ctx, st)
	if err != nil {
		http.Error(w, "load subjects: "+err.Error(), http.StatusInternalServerError)
		return
	}
	runs, err := st.SecLatestDriverRuns(ctx, "")
	if err != nil {
		http.Error(w, "load scan runs: "+err.Error(), http.StatusInternalServerError)
		return
	}
	runsBy := map[string][]store.SecDriverRun{}
	for _, run := range runs {
		runsBy[run.ProjectRootHash] = append(runsBy[run.ProjectRootHash], run)
	}
	resp := securityStatusResponse{Module: moduleSignalName(module), Projects: []securityProjectRow{}}
	seen := map[string]bool{}
	add := func(hash, root string, active bool) error {
		if seen[hash] {
			return nil
		}
		seen[hash] = true
		row := securityProjectRow{ProjectRootHash: hash, Active: active, Counts: []securityCountJS{}, Runs: []securityRunJS{}}
		sub, isSubject := subjects[hash]
		if _, isProject := index[hash]; isSubject && !isProject {
			// A subject (lane T0): an image is listed here by its name; a
			// host, cloud account or domain is on the Infrastructure
			// security page instead.
			if info, ok := secsubject.Info(secsubject.Kind(sub.Kind)); !ok || info.Page != secsubject.PageCode {
				return nil
			}
			row.Name, row.SubjectKind = sub.Label, sub.Kind
		}
		if ref, ok := index[hash]; ok {
			row.ProjectID, row.Name, row.RootPath = ref.ID, securityProjectName(ref), ref.Root
			if !ref.LastSessionAt.IsZero() {
				row.LastSessionAt = ref.LastSessionAt.UTC().Format(time.RFC3339)
			}
			if root == "" {
				root = ref.Root
			}
		}
		switch {
		case row.SubjectKind != "":
			// Not a repository: no commit posture to read.
			row.State, row.Reason = string(policy.SecurityPostureAbsent), "not_a_repository"
		case root != "":
			rd := secposture.Load(layout, root, module, now, secposture.Versions{})
			row.State, row.Reason, row.Blocking = string(rd.State.Posture), string(rd.State.Reason), rd.State.Blocking
		default:
			// A hash no stored project names (its project row is gone):
			// its findings stay listed, its posture is unknown.
			row.State, row.Reason = string(policy.SecurityPostureUnknown), "project_not_found"
		}
		counts, err := st.SecOpenCounts(ctx, hash)
		if err != nil {
			return err
		}
		for _, c := range counts {
			row.Counts = append(row.Counts, securityCountJS{Category: string(c.Category), Severity: string(c.Severity), N: c.N})
			row.Open += c.N
		}
		var last time.Time
		for _, run := range runsBy[hash] {
			row.Runs = append(row.Runs, securityRunJS{
				Driver: run.Driver, Scope: run.Scope, Outcome: run.Outcome, Reason: run.Reason, Findings: run.Findings,
				StartedAt: run.StartedAt.UTC().Format(time.RFC3339), DurationMS: run.Duration.Milliseconds(),
			})
			if run.StartedAt.After(last) {
				last = run.StartedAt
			}
		}
		if !last.IsZero() {
			row.LastScanAt = last.UTC().Format(time.RFC3339)
		}
		resp.Projects = append(resp.Projects, row)
		return nil
	}
	for _, root := range roots {
		if err := add(secposture.ProjectRootHash(root), root, true); err != nil {
			http.Error(w, "load counts: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	for _, hash := range held {
		if err := add(hash, "", false); err != nil {
			http.Error(w, "load counts: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	sort.SliceStable(resp.Projects, func(i, j int) bool {
		a, b := resp.Projects[i], resp.Projects[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.RootPath < b.RootPath
	})
	writeJSON(w, resp)
}

func moduleSignalName(m secposture.ModuleSignal) string {
	switch m {
	case secposture.ModuleActive:
		return "active"
	case secposture.ModuleInactive:
		return "inactive"
	case secposture.ModuleUnverified:
		return "unverified"
	default:
		return "no_daemon"
	}
}

// securityFindingJS is one finding on GET /api/security/findings: the
// templated message and ids only, never evidence. SessionID is the session
// the finding is attributed to (the page links it to its session detail).
// Package ("name@version") and Ecosystem are set for a dependency finding
// only (vulnerable_dependency: a public package coordinate); no other
// category's evidence is ever read for a row (store.SecDependencyEvidence).
type securityFindingJS struct {
	ID              string `json:"id"`
	ProjectRootHash string `json:"project_root_hash"`
	RuleID          string `json:"rule_id"`
	Driver          string `json:"driver"`
	Category        string `json:"category"`
	Severity        string `json:"severity"`
	Confidence      string `json:"confidence"`
	Scope           string `json:"scope"`
	Baseline        string `json:"baseline"`
	Status          string `json:"status"`
	RelPath         string `json:"rel_path"`
	StartLine       int    `json:"start_line"`
	Message         string `json:"message"`
	FirstSeen       string `json:"first_seen"`
	LastSeen        string `json:"last_seen"`
	SessionID       string `json:"session_id,omitempty"`
	Tool            string `json:"tool,omitempty"`
	Package         string `json:"package,omitempty"`
	Ecosystem       string `json:"ecosystem,omitempty"`
	// Language is the seclang id of a non-dependency finding's file ("go",
	// "yaml", "dockerfile"); empty for a dependency finding (it has an
	// ecosystem) and for a file no seclang row names.
	Language string `json:"language,omitempty"`
	// Reach and Exploit are a dependency finding's view-time ranking
	// signals (security_signals.go): the import-level reachability tier and
	// the KEV and EPSS labels. Labels only; they change nothing else.
	Reach   *securityReachJS   `json:"reach,omitempty"`
	Exploit *securityExploitJS `json:"exploit,omitempty"`
	// Live: a secret whose issuer said it still works at the last check
	// (lane S9); such a finding comes first in every order.
	Live bool `json:"live,omitempty"`
	// NoFix: a dependency finding whose advisories name no fixed version
	// yet ("no fix available yet"); it never blocks by default.
	NoFix bool `json:"no_fix,omitempty"`
	// ClosedBy says why a not_reproduced finding cleared when its close
	// named the reason: securityClosedFileRemoved (its file is in no
	// checkout of the repository any more) or securityClosedOtherCheckout
	// (its file is in a linked git worktree the scans leave out). Empty for
	// a plain rescan close and every other status.
	ClosedBy string `json:"closed_by,omitempty"`
}

// The securityFindingJS.ClosedBy values (lane sec-findings-close).
const (
	securityClosedFileRemoved   = "file_removed"
	securityClosedOtherCheckout = "other_checkout"
)

// securityClosedBy maps a closed event's detail onto its ClosedBy value.
var securityClosedBy = map[string]string{
	store.SecClosedFileRemoved:   securityClosedFileRemoved,
	store.SecClosedOtherCheckout: securityClosedOtherCheckout,
}

// applySecurityClosedBy fills ClosedBy on the not_reproduced rows from each
// one's last closed event; a failed read leaves the rows as they are (they
// read "Cleared by a rescan", which is still true).
func applySecurityClosedBy(ctx context.Context, st *store.Store, rows []securityFindingJS) {
	var ids []string
	for _, r := range rows {
		if r.Status == string(policy.FindingStatusNotReproduced) {
			ids = append(ids, r.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	details, err := st.SecLastCloseDetails(ctx, ids)
	if err != nil {
		return
	}
	for i := range rows {
		if rows[i].Status == string(policy.FindingStatusNotReproduced) {
			rows[i].ClosedBy = securityClosedBy[details[rows[i].ID]]
		}
	}
}

// securityEventWords is one event of a finding's history in plain words:
// the two file-rule closes here, every other through findingEventWords.
func securityEventWords(kind, detail string) string {
	if kind == store.SecEventClosed {
		switch detail {
		case store.SecClosedFileRemoved:
			return "the file was removed from the project"
		case store.SecClosedOtherCheckout:
			return "the file is in another checkout of the repository (a linked git worktree inside the project folder), which the project's scans leave out"
		}
	}
	return findingEventWords(kind, detail)
}

func securityFindingJSOf(f secfinding.Finding) securityFindingJS {
	js := securityFindingJS{
		ID: f.ID, ProjectRootHash: f.Project.RootHash, RuleID: f.Rule.ID, Driver: f.Engine.Driver,
		Category: string(f.Category), Severity: string(f.Severity), Confidence: string(f.Confidence),
		Scope: string(f.Scope), Baseline: string(f.Baseline), Status: string(f.Status),
		RelPath: f.Location.RelPath, StartLine: f.Location.StartLine, Message: f.Message,
		FirstSeen: f.FirstSeen.UTC().Format(time.RFC3339), LastSeen: f.LastSeen.UTC().Format(time.RFC3339),
		SessionID: f.Lineage.SessionID, Tool: f.Lineage.Tool, NoFix: f.HasNoFix(),
	}
	if f.Category != policy.FindingVulnerableDependency {
		js.Language = seclang.Language(f.Location.RelPath)
	}
	return js
}

// The findings list's paging defaults (GET /api/security/findings).
const (
	securityFindingsDefaultLimit = 50
	securityFindingsMaxLimit     = 1000 // the store's own cap; the CSV export asks for 1000
)

// securityFindingsSorts maps the list's sort parameter onto the store's
// whitelisted sorts; anything else is the default (severity). "rank" is
// the store's severity order, then the ranking rule (securityFindingsRank).
var securityFindingsSorts = map[string]string{
	"severity":           store.SecSortSeverity,
	"last_seen":          store.SecSortLastSeen,
	"first_seen":         store.SecSortFirstSeen,
	securityFindingsRank: store.SecSortSeverity,
}

// securityFindingsRank is the sort that ranks dependency findings (plan
// section 14.7): KEV-listed first, then the reachability tier, then EPSS,
// then the severity order, among the places dependency findings hold. It
// ranks the first securityFindingsMaxLimit findings of the severity order
// (the store's cap); a page past them is in plain severity order.
const securityFindingsRank = "rank"

// securityFindingsPage is GET /api/security/findings.
type securityFindingsPage struct {
	Findings []securityFindingJS `json:"findings"`
	Total    int                 `json:"total"`
	Page     int                 `json:"page"`
	Limit    int                 `json:"limit"`
	// ReachPending: some dependency row's reachability is still being
	// worked out in the background (securityReachPending), so the page asks
	// again shortly for the final labels and order.
	ReachPending bool `json:"reach_pending,omitempty"`
}

// securityListParam is a comma-separated query parameter as its values
// (trimmed, empty ones dropped). The store drops repeats and caps the list
// (store.SecFilterMaxValues).
func securityListParam(q url.Values, name string) []string {
	var out []string
	for _, v := range strings.Split(q.Get(name), ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// securityFindingsFilter is the findings filter a query names, shared by
// the list, its facets and its groups: the comma lists severity, category,
// driver, ecosystem, language, project (one root hash still works),
// baseline and fix ("now", "none": a dependency finding you can fix now or
// with no fix available yet); the exact rule (rule id), package ("name@version" of a
// dependency finding), path (project-relative) and status (empty is every
// status); and q, free text over rule, message, path and a dependency
// finding's package; cleared_since (RFC 3339) keeps the findings closed at
// or after it (a rescan's cleared list). Every value is a bound parameter
// in the store; paging and order are the caller's.
func securityFindingsFilter(q url.Values) store.SecFindingFilter {
	var closedSince time.Time
	if v := strings.TrimSpace(q.Get("cleared_since")); v != "" {
		closedSince, _ = time.Parse(time.RFC3339, v)
	}
	return store.SecFindingFilter{
		ClosedSince:       closedSince,
		ProjectRootHashes: securityListParam(q, "project"),
		Status:            secfinding.Status(q.Get("status")),
		Severities:        securityListParam(q, "severity"),
		Categories:        securityListParam(q, "category"),
		Drivers:           securityListParam(q, "driver"),
		Ecosystems:        securityListParam(q, "ecosystem"),
		Languages:         securityListParam(q, "language"),
		Baselines:         securityListParam(q, "baseline"),
		RuleID:            strings.TrimSpace(q.Get("rule")),
		Package:           strings.TrimSpace(q.Get("package")),
		RelPath:           q.Get("path"),
		Fixes:             securityListParam(q, "fix"),
		Query:             q.Get("q"),
		// ?subject_kind=host lists one kind of subject (the Infrastructure
		// security page); without it the infrastructure kinds are left out,
		// so the Code security page lists repositories and images only.
		SubjectKinds:        securityListParam(q, "subject_kind"),
		ExcludeSubjectKinds: securityExcludedKinds(q),
	}
}

// securityExcludedKinds leaves the infrastructure subjects out of a
// findings read that names no subject kind.
func securityExcludedKinds(q url.Values) []string {
	if q.Get("subject_kind") != "" {
		return nil
	}
	return secsubject.Strings(secsubject.OnPage(secsubject.PageInfrastructure))
}

// handleSecurityFindings serves GET /api/security/findings
// (?<filters>&page=<1-based>&limit=<n, default 50, at most
// 1000>&sort=<severity|last_seen|first_seen|rank>&dir=<desc|asc>, the
// filters those of securityFindingsFilter): one page of findings and the
// total the filter selects. The default order is severity descending
// (critical first), then last_seen DESC, id. sort=rank is
// securityFindingsRank (dir is ignored: most urgent first). Every
// dependency row carries its reach tier and exploit labels, every other row
// its language.
func (s *Server) handleSecurityFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = securityFindingsDefaultLimit
	}
	if limit > securityFindingsMaxLimit {
		limit = securityFindingsMaxLimit
	}
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	sortBy, ok := securityFindingsSorts[q.Get("sort")]
	if !ok {
		sortBy = store.SecSortSeverity
	}
	filter := s.securityFindingsFilterOf(r.Context(), q)
	filter.Limit, filter.Offset, filter.Sort, filter.Desc = limit, (page-1)*limit, sortBy, q.Get("dir") != "asc"
	// The rank orders the whole ranked window (the first
	// securityFindingsMaxLimit of the severity order), then pages it. A page
	// that straddles the window's end stops at it (the page's own size, 50,
	// divides the window, so it never does there).
	ranked := q.Get("sort") == securityFindingsRank && filter.Offset < securityFindingsMaxLimit
	if q.Get("sort") == securityFindingsRank {
		filter.Desc = true
	}
	window := filter
	if ranked {
		window.Offset, window.Limit = 0, securityFindingsMaxLimit
	}
	ctx := r.Context()
	st := store.New(s.db())
	total, err := st.CountSecFindings(ctx, filter)
	if err != nil {
		http.Error(w, "load findings: "+err.Error(), http.StatusInternalServerError)
		return
	}
	got, err := st.ListSecFindings(ctx, window)
	if err != nil {
		http.Error(w, "load findings: "+err.Error(), http.StatusInternalServerError)
		return
	}
	evidence := s.securityDependencyEvidence(r, st, got)
	sigs := s.securityListSignals(ctx, st, got, evidence, securityRootsOf(ctx, st))
	resp := securityFindingsPage{Total: total, Page: page, Limit: limit}
	resp.ReachPending = securityReachPending(sigs)
	live := securitySecretLive(ctx, st, got)
	if ranked {
		got = securityLiveFirst(rankSecurityFindings(got, sigs), live)
		lo := min(filter.Offset, len(got))
		got = got[lo:min(lo+limit, len(got))]
	}
	out := make([]securityFindingJS, 0, len(got))
	for _, f := range got {
		js := securityFindingJSOf(f)
		js.Package, js.Ecosystem = securityDependencyPackage(f, evidence[f.ID])
		js.Live = live[f.ID]
		out = append(out, js)
	}
	applySecuritySignals(out, sigs)
	applySecurityClosedBy(ctx, st, out)
	resp.Findings = out
	writeJSON(w, resp)
}

// securityDependencyEvidence loads the dependency evidence of the listed
// dependency findings (none is read for any other category); a failed read
// leaves the rows without a package rather than failing the page.
func (s *Server) securityDependencyEvidence(r *http.Request, st *store.Store, fs []secfinding.Finding) map[string]string {
	var ids []string
	for _, f := range fs {
		if f.Category == policy.FindingVulnerableDependency {
			ids = append(ids, f.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	ev, err := st.SecDependencyEvidence(r.Context(), ids)
	if err != nil {
		return nil
	}
	return ev
}

// securityFindingDetail is GET /api/security/findings/{id}: one finding
// with the history the list leaves out. Still no evidence: the redacted
// excerpt stays with the explain flow. The one exception is a dependency
// finding's package coordinate ("<ecosystem> <name>@<version>", public),
// which Finding.Package and Dependency show.
type securityFindingDetail struct {
	Finding   securityFindingJS `json:"finding"`
	RulePack  string            `json:"rule_pack,omitempty"`
	DriverVer string            `json:"driver_version,omitempty"`
	FixHint   string            `json:"fix_hint,omitempty"`
	// HelpURL is the rule's own documentation page (an engine's static
	// rule metadata, checked by the semantic adapter), when it names one.
	HelpURL string `json:"help_url,omitempty"`
	// Assessment is the assessment run that found the finding, for a finding the
	// assessments' own import recorded and a run record still explains
	// (security_assess_origin.go).
	Assessment  *securityFindingAssessmentJS `json:"assessment,omitempty"`
	Model       string                       `json:"model,omitempty"`
	Attribution string                       `json:"attribution,omitempty"`
	ClosedAt    string                       `json:"closed_at,omitempty"`
	ExceptionID string                       `json:"exception_id,omitempty"`
	Project     *securityProjectRefJS        `json:"project,omitempty"`
	// Subject names what the finding is about when it is not a repository
	// (lane T0): the page then offers none of a repository's actions (open
	// the file, fix with an agent, baselines, the commit check).
	Subject *securitySubjectRefJS `json:"subject,omitempty"`
	// Dependency is the view-time package, lockfile and local-advisory
	// detail of a vulnerable_dependency finding (security_depdetail.go);
	// absent for every other category.
	Dependency *securityDependencyJS `json:"dependency,omitempty"`
	// SecretCheck is the last answer of "does this secret still work"
	// (lane S9), when a person checked it; never the value.
	SecretCheck *securitySecretCheckJS `json:"secret_check,omitempty"`
	// SeenBy names every engine that reported the finding, the row's own
	// first, each with the version it last ran (store.SecFindingEngines).
	// A dependency finding two engines both report is one finding "seen
	// by osv-scalibr 0.5.3 and osv-scanner 2.6.0".
	SeenBy     []securityEngineJS        `json:"seen_by"`
	Sightings  []string                  `json:"sightings"`
	Commits    []securityFindingCommitJS `json:"commits"`
	Events     []securityFindingEventJS  `json:"events"`
	Exceptions []securityExceptionJS     `json:"exceptions"`
}

// securitySecretCheckJS is a secret finding's last check.
type securitySecretCheckJS struct {
	Issuer    string `json:"issuer"`
	Verdict   string `json:"verdict"`
	Reason    string `json:"reason"`
	CheckedAt string `json:"checked_at"`
}

// securitySubjectRefJS names the subject a finding is about.
type securitySubjectRefJS struct {
	Kind  string `json:"kind"`
	Noun  string `json:"noun"`
	Label string `json:"label"`
	Page  string `json:"page"`
}

// securityProjectRefJS names the project a finding belongs to.
type securityProjectRefJS struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	RootPath string `json:"root_path"`
}

type securityFindingCommitJS struct {
	SHA      string   `json:"sha"`
	LastSeen string   `json:"last_seen"`
	Remotes  []string `json:"remotes,omitempty"`
}

// securityEngineJS is one engine that reported a finding.
type securityEngineJS struct {
	Driver  string `json:"driver"`
	Version string `json:"version,omitempty"`
}

type securityFindingEventJS struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
	// Words is the detail in plain words, for an event whose stored detail is a
	// machine form (a close or reopen that rests on a replay or a newer test).
	// Empty when the stored detail already reads as words.
	Words string `json:"words,omitempty"`
	At    string `json:"at"`
}

// handleSecurityFinding serves GET /api/security/findings/{id}: the
// Findings tab's drawer.
func (s *Server) handleSecurityFinding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	st := store.New(s.db())
	got, err := st.ListSecFindings(ctx, store.SecFindingFilter{ID: id, Limit: 1})
	if err != nil {
		http.Error(w, "load finding: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if id == "" || len(got) == 0 {
		http.Error(w, "unknown finding", http.StatusNotFound)
		return
	}
	f := got[0]
	out := securityFindingDetail{
		Finding: securityFindingJSOf(f), RulePack: f.Rule.Pack, DriverVer: f.Engine.DriverVersion, FixHint: f.FixHint,
		HelpURL: f.References.HelpURL,
		Model:   f.Lineage.Model, Attribution: string(f.Attribution.Class), ExceptionID: f.ExceptionID,
		SeenBy: []securityEngineJS{}, Sightings: []string{}, Commits: []securityFindingCommitJS{},
		Events: []securityFindingEventJS{}, Exceptions: []securityExceptionJS{},
	}
	out.Assessment = s.securityAssessOrigin(f)
	if !f.ClosedAt.IsZero() {
		out.ClosedAt = f.ClosedAt.UTC().Format(time.RFC3339)
	}
	if index, err := securityProjectIndex(ctx, st); err == nil {
		if ref, ok := index[f.Project.RootHash]; ok {
			out.Project = &securityProjectRefJS{ID: ref.ID, Name: securityProjectName(ref), RootPath: ref.Root}
		}
	}
	if out.Project == nil {
		if sub, ok, err := st.SecSubject(ctx, f.Project.RootHash); err == nil && ok {
			info, _ := secsubject.Info(secsubject.Kind(sub.Kind))
			out.Subject = &securitySubjectRefJS{Kind: sub.Kind, Noun: securitySubjectNoun(sub.Kind), Label: sub.Label, Page: info.Page}
		}
	}
	if evidence := s.securityDependencyEvidence(r, st, got); evidence != nil {
		ev := evidence[f.ID]
		out.Finding.Package, out.Finding.Ecosystem = securityDependencyPackage(f, ev)
		root := ""
		if out.Project != nil {
			root = out.Project.RootPath
		}
		reads := s.securityDepReadsOf()
		reads.others = securityOtherPackageFindings(ctx, st, f, ev)
		if dep := securityDependencyDetail(f, ev, root, reads); dep != nil {
			out.Dependency = dep
			if dep.SuggestedVersion != "" {
				out.FixHint = securityDependencyFixHint(dep)
			}
		}
		rows := []securityFindingJS{out.Finding}
		applySecuritySignals(rows, s.securitySignals(ctx, st, got, evidence, map[string]string{f.Project.RootHash: root}))
		out.Finding = rows[0]
	}
	if c, ok, err := st.SecSecretCheck(ctx, f.ID); err == nil && ok {
		out.SecretCheck = &securitySecretCheckJS{Issuer: c.Issuer, Verdict: c.Verdict, Reason: c.Reason, CheckedAt: c.CheckedAt.UTC().Format(time.RFC3339)}
	}
	if engines, err := st.SecFindingEngines(ctx, f.ID); err == nil {
		for _, e := range engines {
			out.SeenBy = append(out.SeenBy, securityEngineJS{Driver: e.Driver, Version: e.Version})
		}
	}
	if paths, err := st.SecFindingSightings(ctx, f.ID); err == nil {
		out.Sightings = append(out.Sightings, paths...)
	}
	if commits, err := st.SecFindingCommits(ctx, f.ID); err == nil {
		for _, c := range commits {
			out.Commits = append(out.Commits, securityFindingCommitJS{SHA: c.SHA, LastSeen: c.LastSeen.UTC().Format(time.RFC3339), Remotes: c.Remotes})
		}
	}
	if events, err := st.SecFindingEvents(ctx, f.ID, 50); err == nil {
		for _, e := range events {
			out.Events = append(out.Events, securityFindingEventJS{Kind: e.Kind, Detail: e.Detail, Words: securityEventWords(e.Kind, e.Detail), At: e.At.UTC().Format(time.RFC3339)})
		}
	}
	rows := []securityFindingJS{out.Finding}
	applySecurityClosedBy(ctx, st, rows)
	out.Finding = rows[0]
	if exc, err := st.ListSecExceptions(ctx, store.SecExceptionFilter{ProjectRootHash: f.Project.RootHash}); err == nil {
		for _, e := range exc {
			if e.FindingID == f.ID {
				out.Exceptions = append(out.Exceptions, securityExceptionJSOf(e))
			}
		}
	}
	writeJSON(w, out)
}
