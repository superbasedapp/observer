//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// cliparity_routes_security_deps.go: the T18.3 routes of the dependency
// verbs (cliparity_routes_security.go): `security deps check|import`,
// `security licenses`, `security sbom scan` and `security scan db
// refresh|import`. The long ones (the scan, the refresh, the import) run as
// jobs the page polls through GET /api/security/cli-jobs.
//
// `scan db import` is guarded (R-165, a grant verb): its route sits under the
// row /api/security/scanners/db/import in rules_selfapproval.go.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, securityDepsCLITwinRoutes)
	for pattern, row := range map[string]webParity{
		"GET /api/security/deps/check":           {Verb: "security deps check"},
		"POST /api/security/deps/import":         {Verb: "security deps import"},
		"GET /api/security/licenses":             {Verb: "security licenses"},
		"POST /api/security/licenses/record":     {Verb: "security licenses"},
		"POST /api/security/sbom/scan":           {Verb: "security sbom scan"},
		"POST /api/security/scanners/db/refresh": {Verb: "security scan db refresh"},
		"POST /api/security/scanners/db/import":  {Verb: "security scan db import"},
	} {
		dashboardWebParity[pattern] = row
	}
}

// Job timeouts: a database set is hundreds of MB.
const (
	secJobDBTimeout   = 45 * time.Minute
	secJobSBOMTimeout = 15 * time.Minute
)

func securityDepsCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	return []dashapi.ExtraRoute{
		env.route("GET /api/security/deps/check", "security deps check", securitySection, env.depsCheckHandler),
		env.route("POST /api/security/deps/import", "security deps import", securitySection, env.depsImportHandler),
		env.route("GET /api/security/licenses", "security licenses", securitySection, env.licencesHandler(false)),
		env.route("POST /api/security/licenses/record", "security licenses", securitySection, env.licencesHandler(true)),
		env.route("POST /api/security/sbom/scan", "security sbom scan", securitySection, env.sbomScanHandler),
		env.route("POST /api/security/scanners/db/refresh", "security scan db refresh", securitySection, env.scanDBRefreshHandler),
		env.route("POST /api/security/scanners/db/import", "security scan db import", securitySection, env.scanDBImportHandler),
	}
}

// ---- deps check / import --------------------------------------------------------

// depsCheckHandler is `security deps check <command>` run from ?dir (an
// absolute path; empty checks with no project scope): ?command, and
// ?online=1 for `--online` (the Check online button).
func (env cliTwinEnv) depsCheckHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	command := strings.TrimSpace(q.Get("command"))
	if command == "" {
		cliTwinError(w, http.StatusBadRequest, "command is required")
		return
	}
	if len(command) > 8<<10 {
		cliTwinError(w, http.StatusBadRequest, "command is too long")
		return
	}
	wd := ""
	if d := strings.TrimSpace(q.Get("dir")); d != "" {
		var ok bool
		if wd, ok = cliTwinAbsDir(w, d, "dir"); !ok {
			return
		}
	}
	resolved, err := config.ResolveGlobalPath(env.ConfigPath)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cliTwinOK(w, depsCheckCommand(r.Context(), resolved, command, wd, q.Get("online") == "1"))
}

func (env cliTwinEnv) depsImportHandler(w http.ResponseWriter, r *http.Request) {
	var body cliTwinDirBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	dir, ok := cliTwinAbsDir(w, body.Dir, "dir")
	if !ok {
		return
	}
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return
	}
	resolved, err := config.ResolveGlobalPath(env.ConfigPath)
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	n, err := depsImportDir(cfg, resolved, dir)
	if err != nil {
		cliTwinJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "installed": n})
		return
	}
	cliTwinOK(w, map[string]any{"installed": n, "dir": dir})
}

// ---- licenses -------------------------------------------------------------------

// licencesBody is `security licenses --project P --record`.
type licencesBody struct {
	Project string `json:"project"`
}

// licencesHandler is `security licenses --project P` (GET ?project) or,
// record, `... --record` (POST {project}).
func (env cliTwinEnv) licencesHandler(record bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project := r.URL.Query().Get("project")
		if record {
			var body licencesBody
			if !cliTwinWrite(w, r, &body) {
				return
			}
			project = body.Project
		}
		dir, ok := cliTwinAbsDir(w, project, "project")
		if !ok {
			return
		}
		root, err := securityProjectRoot(dir)
		if err != nil {
			cliTwinError(w, http.StatusBadRequest, err.Error())
			return
		}
		e, err := openDepsScanEnv(r.Context(), env.ConfigPath)
		if err != nil {
			cliTwinError(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer e.cleanup()
		p, walk, err := e.projectLicences(r.Context(), root, record)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errNoLicencePolicy) {
				status = http.StatusConflict
			}
			cliTwinError(w, status, err.Error())
			return
		}
		rep := licencesReport(p, walk, record)
		rep["root"] = root
		cliTwinOK(w, rep)
	}
}

// ---- sbom scan ------------------------------------------------------------------

// sbomScanBody is `security sbom scan <file> --project P`.
type sbomScanBody struct {
	File    string `json:"file"`
	Project string `json:"project"`
}

func (env cliTwinEnv) sbomScanHandler(w http.ResponseWriter, r *http.Request) {
	var body sbomScanBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	file, ok := cliTwinAbsFile(w, body.File, "file")
	if !ok {
		return
	}
	project := strings.TrimSpace(body.Project)
	if project == "" {
		project = filepath.Dir(file)
	}
	dir, ok := cliTwinAbsDir(w, project, "project")
	if !ok {
		return
	}
	root, err := securityProjectRoot(dir)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	configPath := env.ConfigPath
	secTwinJobStart(w, "sbom-scan", secJobSBOMTimeout, func(ctx context.Context, out io.Writer) error {
		e, err := openDepsScanEnv(ctx, configPath)
		if err != nil {
			return err
		}
		defer e.cleanup()
		return writeSBOMScan(ctx, out, e, root, file, false)
	})
}

// ---- scan db refresh / import ---------------------------------------------------

func (env cliTwinEnv) scanDBRefreshHandler(w http.ResponseWriter, r *http.Request) {
	// Again is `--again`: download the databases holding unreadable
	// advisory records again, whole (the "Download again" action).
	var body struct {
		Again bool `json:"again"`
	}
	if !cliTwinWrite(w, r, &body) {
		return
	}
	if err := requireDepsScanSelected(env.ConfigPath); err != nil {
		cliTwinError(w, http.StatusConflict, err.Error())
		return
	}
	configPath := env.ConfigPath
	secTwinJobStart(w, "osv-db-refresh", secJobDBTimeout, func(ctx context.Context, out io.Writer) error {
		e, err := openSelectedDepsScanEnv(ctx, configPath)
		if err != nil {
			return err
		}
		defer e.cleanup()
		if body.Again {
			return writeDBRedownload(ctx, out, e)
		}
		return writeDBRefresh(ctx, out, e)
	})
}

// scanDBImportHandler is `security scan db import DIR` (R-165: the person's
// call, never an agent's).
func (env cliTwinEnv) scanDBImportHandler(w http.ResponseWriter, r *http.Request) {
	var body cliTwinDirBody
	if !cliTwinWrite(w, r, &body) {
		return
	}
	dir, ok := cliTwinAbsDir(w, body.Dir, "dir")
	if !ok {
		return
	}
	if err := requireDepsScanSelected(env.ConfigPath); err != nil {
		cliTwinError(w, http.StatusConflict, err.Error())
		return
	}
	configPath := env.ConfigPath
	secTwinJobStart(w, "osv-db-import", secJobDBTimeout, func(ctx context.Context, out io.Writer) error {
		e, err := openSelectedDepsScanEnv(ctx, configPath)
		if err != nil {
			return err
		}
		defer e.cleanup()
		return runDBImport(ctx, out, e, dir)
	})
}
