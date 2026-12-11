package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/costtext"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/intelligence/learn"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// cliparity_routes_evalobs.go: the T18.3 routes (cliparity_routes.go) of the
// eval and admission verbs, and of the report verbs that only printed: `eval
// run`, `eval dataset create-from-traces`, `obs admission lint / simulate /
// verify`, `report share`, `model-value`, `learn`, `loc reconcile`,
// `guidance scan` and `export`. Each handler calls the function its verb
// calls. `chart cache-share` needs no route: it draws the buckets
// GET /api/timeseries/cost already serves, and the Cost page now charts them.
// None of these verbs is guarded for an agent, so neither is its route.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, evalobsCLITwinRoutes)
	for pattern, row := range map[string]webParity{
		"POST /api/obs/eval/run":                  {Verb: "eval run", Also: []string{"obs eval run"}},
		"POST /api/obs/eval/datasets/from-traces": {Verb: "eval dataset create-from-traces", Also: []string{"obs eval dataset create-from-traces"}},
		"GET /api/obs/admission/lint":             {Verb: "obs admission lint"},
		"POST /api/obs/admission/simulate":        {Verb: "obs admission simulate"},
		"POST /api/obs/admission/verify":          {Verb: "obs admission verify"},
		"GET /api/report/share":                   {Verb: "report share"},
		"GET /api/routing/model-value":            {Verb: "model-value"},
		"POST /api/learn":                         {Verb: "learn"},
		"POST /api/loc/reconcile":                 {Verb: "loc reconcile"},
		"POST /api/projects/guidance/scan":        {Verb: "guidance scan"},
		"GET /api/export/rows":                    {Verb: "export"},
	} {
		dashboardWebParity[pattern] = row
	}
	// The Cost page's cache read share chart reads the same buckets.
	cost := dashboardWebParity["/api/timeseries/cost"]
	cost.Also = append(cost.Also, "chart cache-share")
	dashboardWebParity["/api/timeseries/cost"] = cost
}

func evalobsCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	evals := dashapi.Section("app-evals")
	return []dashapi.ExtraRoute{
		env.route("POST /api/obs/eval/run", "eval run", evals, env.evalRunHandler),
		env.route("POST /api/obs/eval/datasets/from-traces", "eval dataset create-from-traces", evals, env.evalDatasetFromTracesHandler),
		env.route("GET /api/obs/admission/lint", "obs admission lint", dashapi.SectionPolicies, env.admissionLintHandler),
		env.route("POST /api/obs/admission/simulate", "obs admission simulate", dashapi.SectionPolicies, env.admissionSimulateHandler),
		env.route("POST /api/obs/admission/verify", "obs admission verify", dashapi.SectionPolicies, env.admissionVerifyHandler),
		env.route("GET /api/report/share", "report share", dashapi.Section("cost"), env.reportShareHandler),
		env.route("GET /api/routing/model-value", "model-value", dashapi.Section("routing"), env.modelValueHandler),
		env.route("POST /api/learn", "learn", dashapi.Section("patterns"), env.learnHandler),
		env.route("POST /api/loc/reconcile", "loc reconcile", dashapi.Section("projects"), env.locReconcileHandler),
		env.route("POST /api/projects/guidance/scan", "guidance scan", dashapi.Section("projects"), env.guidanceScanHandler),
		env.route("GET /api/export/rows", "export", dashapi.Section("settings"), env.exportRowsHandler),
	}
}

// configAndDB loads the config and checks the database, answering the
// failure itself.
func (env cliTwinEnv) configAndDB(w http.ResponseWriter) (cfgOK bool, db *sql.DB, cfg config.Config) {
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return false, nil, cfg
	}
	c, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return false, nil, cfg
	}
	return true, env.DB, c
}

// obsReady is configAndDB plus the eval plane's requireObsEnabled gate (409
// while [observability] is off or compiled out).
func (env cliTwinEnv) obsReady(w http.ResponseWriter) (bool, *sql.DB, config.Config) {
	ok, db, cfg := env.configAndDB(w)
	if !ok {
		return false, nil, cfg
	}
	if err := requireObsEnabled(cfg); err != nil {
		cliTwinJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "observability_off"})
		return false, nil, cfg
	}
	return true, db, cfg
}

// costMode is the developer cost display, the seam the CLI resolves.
func (env cliTwinEnv) costMode() string {
	if env.DB == nil {
		return costtext.ModeUSD
	}
	return newCostDisplayResolver(store.New(env.DB)).Mode()
}

// cliTwinCostOK answers v shaped by the developer cost display: under token
// usage the dollar fields are left out, as the verb's costtext writer does.
func (env cliTwinEnv) cliTwinCostOK(w http.ResponseWriter, v any) {
	if !costtext.Tokens(env.costMode()) {
		cliTwinOK(w, v)
		return
	}
	raw, err := json.Marshal(v)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if shaped, ok := costtext.ShapeJSON(raw); ok {
		raw = shaped
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
}

// queryInt reads ?name= as a whole number (def when absent).
func queryInt(r *http.Request, name string, def int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a whole number", name)
	}
	return n, nil
}

// ---- eval run / create-from-traces -------------------------------------------

// evalRunBody is `eval run <dataset> --scorer ... [--name] [--judge-*]`.
type evalRunBody struct {
	Dataset        string   `json:"dataset"`
	Scorers        []string `json:"scorers"`
	Name           string   `json:"name,omitempty"`
	JudgePrompt    string   `json:"judge_prompt,omitempty"`
	JudgeModel     string   `json:"judge_model,omitempty"`
	JudgeThreshold float64  `json:"judge_threshold,omitempty"`
}

// evalRunHandler runs obsEvalRun in the request, as the verb runs it in its
// process (the dataset is scored before the answer; an llm_judge scorer makes
// one judge call per item).
func (env cliTwinEnv) evalRunHandler(w http.ResponseWriter, r *http.Request) {
	var body evalRunBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	body.Dataset = strings.TrimSpace(body.Dataset)
	scorers := make([]string, 0, len(body.Scorers))
	for _, s := range body.Scorers {
		if s = strings.TrimSpace(s); s != "" {
			scorers = append(scorers, s)
		}
	}
	if body.Dataset == "" {
		cliTwinError(w, http.StatusBadRequest, "dataset is required")
		return
	}
	if len(scorers) == 0 {
		cliTwinError(w, http.StatusBadRequest, fmt.Sprintf("at least one scorer is required (available: %s)", strings.Join(obsEvalScorerNames(), ", ")))
		return
	}
	if body.JudgeThreshold < 0 || body.JudgeThreshold > 1 {
		cliTwinError(w, http.StatusBadRequest, "judge_threshold must be between 0 and 1")
		return
	}
	ok, db, cfg := env.obsReady(w)
	if !ok {
		return
	}
	sum, err := obsEvalRun(r.Context(), cfg, db, slog.Default(), body.Dataset, scorers, strings.TrimSpace(body.Name),
		body.JudgePrompt, strings.TrimSpace(body.JudgeModel), body.JudgeThreshold)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{
		"run_id": sum.RunID, "dataset": body.Dataset, "total": sum.Total, "passed": sum.Passed,
		"pass_rate": sum.PassRate, "mean_score": sum.MeanScore,
	})
}

// evalFromTracesBody is `eval dataset create-from-traces <name> [--description] [--limit]`.
type evalFromTracesBody struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Limit       int    `json:"limit,omitempty"`
}

func (env cliTwinEnv) evalDatasetFromTracesHandler(w http.ResponseWriter, r *http.Request) {
	var body evalFromTracesBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		cliTwinError(w, http.StatusBadRequest, "name is required")
		return
	}
	limit := body.Limit
	if limit == 0 {
		limit = 200 // the verb's --limit default
	}
	if limit < 0 || limit > 10000 {
		cliTwinError(w, http.StatusBadRequest, "limit must be between 1 and 10000")
		return
	}
	ok, db, cfg := env.obsReady(w)
	if !ok {
		return
	}
	id, added, err := obsEvalCreateDatasetFromTraces(r.Context(), cfg, db, slog.Default(), name, body.Description, limit)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{"id": id, "name": name, "added": added})
}

// ---- obs admission lint / simulate / verify ------------------------------------

// admissionLintHandler is `obs admission lint`: the issues and whether any is
// fatal (the verb then exits 1).
func (env cliTwinEnv) admissionLintHandler(w http.ResponseWriter, _ *http.Request) {
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return
	}
	issues, fatal := obsAdmissionLintCLI(cfg)
	if issues == nil {
		issues = []string{}
	}
	cliTwinOK(w, map[string]any{"issues": issues, "fatal": fatal, "fatal_count": countFatal(issues)})
}

// admissionSimulateBody is `obs admission simulate [--limit N]`.
type admissionSimulateBody struct {
	Limit int `json:"limit,omitempty"`
}

// admissionSimulateHandler replays captured requests through the current
// policy (records nothing; an NL criterion makes one judge call per sample,
// hence a POST).
func (env cliTwinEnv) admissionSimulateHandler(w http.ResponseWriter, r *http.Request) {
	var body admissionSimulateBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	limit := body.Limit
	if limit == 0 {
		limit = 100 // the verb's --limit default
	}
	if limit < 0 || limit > 5000 {
		cliTwinError(w, http.StatusBadRequest, "limit must be between 1 and 5000")
		return
	}
	ok, db, cfg := env.obsReady(w)
	if !ok {
		return
	}
	res, err := obsAdmissionSimulateCLI(r.Context(), cfg, db, slog.Default(), limit)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{
		"disabled": res.Disabled, "replayed": res.Replayed, "policy_hash": res.PolicyHash,
		"judge_calls": res.JudgeCalls, "would_block": res.WouldBlock,
		"decisions": nonNilCounts(res.Decisions), "per_criterion": nonNilCounts(res.PerCriterion),
	})
}

func nonNilCounts(m map[string]int) map[string]int {
	if m == nil {
		return map[string]int{}
	}
	return m
}

// admissionVerifyHandler is `obs admission verify`: lint, a judge ping and the
// audit chain (records nothing; the judge ping is an outbound call, hence a
// POST). overall is FAIL when any check failed (the verb then exits 1).
func (env cliTwinEnv) admissionVerifyHandler(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !cliTwinWrite(w, r, &body) {
		return
	}
	ok, db, cfg := env.obsReady(w)
	if !ok {
		return
	}
	rows, fatalLint := runAdmissionVerify(r.Context(), cfg, db)
	type row struct {
		Check  string `json:"check"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	}
	out := make([]row, 0, len(rows))
	overall := "PASS"
	for _, v := range rows {
		out = append(out, row{v.Check, v.Status, v.Detail})
		if v.Status == "FAIL" {
			overall = "FAIL"
		}
	}
	if fatalLint == nil {
		fatalLint = []string{}
	}
	cliTwinOK(w, map[string]any{"checks": out, "fatal_lint": fatalLint, "overall": overall})
}

// ---- report share ---------------------------------------------------------------

// reportShareHandler is `report share --period week|month`: the Markdown
// block and the SVG card, for the page to copy or download (the verb writes
// the SVG to --out).
func (env cliTwinEnv) reportShareHandler(w http.ResponseWriter, r *http.Request) {
	ok, db, cfg := env.configAndDB(w)
	if !ok {
		return
	}
	data, p, err := reportShareData(r.Context(), cfg, db, env.costMode(), r.URL.Query().Get("period"))
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, errReportShareTokens):
			status = http.StatusConflict
		case strings.Contains(err.Error(), "--period"):
			status = http.StatusBadRequest
		}
		cliTwinError(w, status, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{
		"period": p.Label, "kind": data.PeriodKind, "total_usd": data.TotalUSD, "turn_count": data.TurnCount,
		"markdown": data.Markdown(), "svg": data.SVG(),
	})
}

// ---- model-value -------------------------------------------------------------------

// modelValueHandler is `model-value --json [--days] [--project] [--min-sample]`.
func (env cliTwinEnv) modelValueHandler(w http.ResponseWriter, r *http.Request) {
	days, err := queryInt(r, "days", 30)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	minSample, err := queryInt(r, "min_sample", 0)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	ok, db, cfg := env.configAndDB(w)
	if !ok {
		return
	}
	rep, err := buildModelValueReport(r.Context(), cfg, db, days, strings.TrimSpace(r.URL.Query().Get("project")), int64(minSample))
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	env.cliTwinCostOK(w, rep)
}

// ---- learn -------------------------------------------------------------------------

// learnBody is `learn [--project] [--days] [--min-failures] [--apply --target]`.
// The page names a project Observer knows for --apply (the verb's working
// directory fallback means nothing to the daemon), and --output-dir has no
// web form: the files land in the project root.
type learnBody struct {
	Project     string   `json:"project,omitempty"`
	Days        *int     `json:"days,omitempty"`
	MinFailures *int     `json:"min_failures,omitempty"`
	Apply       bool     `json:"apply"`
	Targets     []string `json:"targets,omitempty"`
}

func (env cliTwinEnv) learnHandler(w http.ResponseWriter, r *http.Request) {
	var body learnBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	days, minFailures := 60, 2 // the verb's defaults
	if body.Days != nil {
		days = *body.Days
	}
	if body.MinFailures != nil {
		minFailures = *body.MinFailures
	}
	if days < 0 || minFailures < 0 {
		cliTwinError(w, http.StatusBadRequest, "days and min_failures must be whole numbers")
		return
	}
	project := strings.TrimSpace(body.Project)
	if project != "" && !filepath.IsAbs(project) {
		cliTwinError(w, http.StatusBadRequest, "project must be an absolute path")
		return
	}
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return
	}
	if body.Apply {
		if project == "" {
			cliTwinError(w, http.StatusBadRequest, "apply needs a project: the rules are written into its instruction files")
			return
		}
		var one int
		if err := env.DB.QueryRowContext(r.Context(), `SELECT 1 FROM projects WHERE root_path = ?`, project).Scan(&one); err != nil {
			cliTwinError(w, http.StatusNotFound, fmt.Sprintf("project %q is not known to observer", project))
			return
		}
	}
	targets := "claude"
	if len(body.Targets) > 0 {
		targets = strings.Join(body.Targets, ",")
	}
	resolved, err := resolveRuleTargets(targets, "", project,
		learn.RenderMarkdown, learn.RenderCursorRules, " (want claude, agents, cursor, all)")
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	rules, err := learn.New(env.DB).Derive(r.Context(), learn.Options{ProjectRoot: project, Days: days, MinFailures: minFailures})
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []learn.Rule{}
	}
	resp := map[string]any{"rules": rules, "applied": false}
	if !body.Apply {
		if project != "" {
			resp["targets"] = targetPaths(resolved)
		}
		cliTwinOK(w, resp)
		return
	}
	written, err := learnApplyRules(rules, resolved, time.Now())
	resp["applied"] = true
	resp["written"] = written
	if err != nil {
		resp["error"] = err.Error()
		cliTwinJSON(w, http.StatusInternalServerError, resp)
		return
	}
	cliTwinOK(w, resp)
}

// targetPaths lists the instruction files a learn --apply would write.
func targetPaths(ts []ruleTarget[[]learn.Rule]) []string {
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		out = append(out, t.path)
	}
	return out
}

// ---- loc reconcile -------------------------------------------------------------------

// locReconcileBody is `loc reconcile --project P [--rev R]`.
type locReconcileBody struct {
	Project string `json:"project"`
	Rev     string `json:"rev,omitempty"`
}

func (env cliTwinEnv) locReconcileHandler(w http.ResponseWriter, r *http.Request) {
	var body locReconcileBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	project := strings.TrimSpace(body.Project)
	if project == "" || !filepath.IsAbs(project) {
		cliTwinError(w, http.StatusBadRequest, "project must be an absolute path")
		return
	}
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return
	}
	res, err := locReconcile(r.Context(), env.DB, project, strings.TrimSpace(body.Rev))
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case strings.Contains(err.Error(), "not known to observer"):
			status = http.StatusNotFound
		case strings.Contains(err.Error(), "is not a revision"), strings.Contains(err.Error(), "gitNumstat"):
			status = http.StatusBadRequest
		}
		cliTwinError(w, status, err.Error())
		return
	}
	cliTwinOK(w, map[string]any{
		"project": res.Project, "rev": res.Rev, "git_added": res.GitAdded, "git_deleted": res.GitDeleted,
		"counted": res.Counted, "counted_line": formatLOCStats(res.Counted),
		"note": "gross vs net: a line written then rewritten counts twice here and once in git",
	})
}

// ---- guidance scan ---------------------------------------------------------------------

// guidanceScanBody is `guidance scan --project P` or `guidance scan --all`.
type guidanceScanBody struct {
	Project string `json:"project,omitempty"`
	All     bool   `json:"all,omitempty"`
}

// guidanceScanHandler runs guidanceScanPass under the daemon's own budgets
// (a pass is bounded by [guidance] pass_timeout_minutes).
func (env cliTwinEnv) guidanceScanHandler(w http.ResponseWriter, r *http.Request) {
	var body guidanceScanBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	project := strings.TrimSpace(body.Project)
	switch {
	case body.All && project != "":
		cliTwinError(w, http.StatusBadRequest, "pass all or project, not both")
		return
	case !body.All && (project == "" || !filepath.IsAbs(project)):
		cliTwinError(w, http.StatusBadRequest, "project must be an absolute path (or set all)")
		return
	}
	ok, db, cfg := env.configAndDB(w)
	if !ok {
		return
	}
	if !cfg.Guidance.Enabled {
		cliTwinJSON(w, http.StatusConflict, map[string]string{"error": "guidance scanning is disabled ([guidance].enabled = false)", "code": "guidance_off"})
		return
	}
	var only []string
	if !body.All {
		only = []string{filepath.Clean(project)}
	}
	seams := guidanceSeamsFor(store.New(db), cfg.Guidance, newLogger(cfg.Observer.LogLevel))
	res, err := guidanceScanPass(r.Context(), seams, only)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if res.Roots == nil {
		res.Roots = []guidanceRootResult{}
	}
	cliTwinOK(w, res)
}

// ---- export -------------------------------------------------------------------------------

// exportRowsHandler is `export --table T --format F [--days N] [--project P]`:
// the same rows, as a download (the verb writes stdout or --out). Dollar
// columns follow the developer cost display, as the verb's do.
func (env cliTwinEnv) exportRowsHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opts := exportOptions{
		Format: strings.ToLower(strings.TrimSpace(q.Get("format"))), Table: strings.ToLower(strings.TrimSpace(q.Get("table"))),
		ProjectRoot: strings.TrimSpace(q.Get("project")),
	}
	if opts.Format == "" {
		opts.Format = "json"
	}
	if opts.Table == "" {
		opts.Table = "actions"
	}
	switch opts.Table {
	case "actions", "sessions", "api_turns", "failures":
	default:
		cliTwinError(w, http.StatusBadRequest, fmt.Sprintf("table %q not in {actions, sessions, api_turns, failures}", opts.Table))
		return
	}
	ext := map[string]string{"json": "jsonl", "csv": "csv"}[opts.Format]
	if ext == "" {
		cliTwinError(w, http.StatusBadRequest, fmt.Sprintf("format %q not in {json, csv}", opts.Format))
		return
	}
	days, err := queryInt(r, "days", 0)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	opts.Days = days
	if env.DB == nil {
		cliTwinError(w, http.StatusServiceUnavailable, "no database")
		return
	}
	opts.Mode = env.costMode()
	ctype := "application/x-ndjson"
	if opts.Format == "csv" {
		ctype = "text/csv; charset=utf-8"
	}
	dl := &exportDownload{w: w, ctype: ctype, name: "observer-" + opts.Table + "." + ext}
	if err := runExport(r.Context(), env.DB, dl, opts); err != nil {
		if !dl.started {
			cliTwinError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// Rows are already on the wire; the error ends the body.
		fmt.Fprintf(w, "\nexport error: %s\n", err.Error())
		return
	}
	if !dl.started {
		dl.start() // an empty export is still a file
	}
}

// exportDownload sets the download headers on the first write, so a query
// that fails before any row answers a plain JSON error instead.
type exportDownload struct {
	w           http.ResponseWriter
	ctype, name string
	started     bool
}

func (d *exportDownload) start() {
	d.started = true
	h := d.w.Header()
	h.Set("Content-Type", d.ctype)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", d.name))
	d.w.WriteHeader(http.StatusOK)
}

func (d *exportDownload) Write(p []byte) (int, error) {
	if !d.started {
		d.start()
	}
	return d.w.Write(p)
}
