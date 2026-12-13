package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/service"
)

// cliparity_routes_misc.go: the T18.3 routes of `observer org policy
// repair`, `org emit-managed-settings`, `config migrate` and `service
// status|logs` (cliparity_routes.go). Each runs the verb's own function:
// repairPolicyFamilyRecord, the emit-managed-settings command itself (in
// process, with a closed set of checked flags and never --out),
// configMigrate, runServiceLifecycle / runServiceLogs with an output capture
// in place of the terminal. None of these verbs is guarded for an agent.

func init() {
	cliTwinRouteFuncs = append(cliTwinRouteFuncs, miscCLITwinRoutes)
	for pattern, row := range map[string]webParity{
		"POST /api/enrolment/policy-families/repair": {Verb: "org policy repair"},
		"GET /api/org/managed-settings":              {Verb: "org emit-managed-settings"},
		"GET /api/config/migrate":                    {Verb: "config migrate"},
		"POST /api/config/migrate":                   {Verb: "config migrate"},
		"GET /api/service/status":                    {Verb: "service status"},
		"GET /api/service/logs":                      {Verb: "service logs"},
	} {
		dashboardWebParity[pattern] = row
	}
}

func miscCLITwinRoutes(env cliTwinEnv) []dashapi.ExtraRoute {
	settings := dashapi.Section("settings")
	enrolment, health := settings.WithSettings("enrolment"), settings.WithSettings("health")
	return []dashapi.ExtraRoute{
		env.route("POST /api/enrolment/policy-families/repair", "org policy repair", enrolment, env.orgPolicyRepairHandler),
		env.route("GET /api/org/managed-settings", "org emit-managed-settings", enrolment, env.orgManagedSettingsHandler),
		env.route("GET /api/config/migrate", "config migrate", health, env.configMigrateHandler(true)),
		env.route("POST /api/config/migrate", "config migrate", health, env.configMigrateHandler(false)),
		env.route("GET /api/service/status", "service status", health, serviceStatusHandler),
		env.route("GET /api/service/logs", "service logs", health, serviceLogsHandler),
	}
}

// ---- org policy repair ---------------------------------------------------------

func (env cliTwinEnv) orgPolicyRepairHandler(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !cliTwinWrite(w, r, &body) {
		return
	}
	cfg, err := env.config()
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, "load config: "+err.Error())
		return
	}
	moved, err := repairPolicyFamilyRecord(policyFamilyRecordPath(cfg), time.Now())
	if err != nil {
		cliTwinError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if moved == "" {
		cliTwinOK(w, map[string]any{"repaired": false, "note": "The policy family record reads fine; nothing to repair."})
		return
	}
	cliTwinOK(w, map[string]any{
		"repaired": true, "moved_to": moved,
		"note": "Set the unreadable record aside. A fresh record starts with the next decision; decline again any family you had declined.",
	})
}

// ---- org emit-managed-settings -------------------------------------------------

// emitManagedChoices are the closed values of the route's enum parameters.
var emitManagedChoices = map[string][]string{
	"provider":      {"claude-code", "codex", "cortex-code", "ibm-bob", "claude-desktop", "cursor", "devin"},
	"scope":         {"file", "server"},
	"target_os":     emitTargetOSes,
	"otlp_protocol": {"http/json", "http/protobuf", "grpc"},
}

// emitManagedBools are the switch parameters and the flag each one sets.
var emitManagedBools = []struct{ param, flag string }{
	{"no_mcp", "--no-mcp"},
	{"exclusive_mcp", "--exclusive-mcp"},
	{"no_telemetry", "--no-telemetry"},
	{"no_proxy_route", "--no-proxy-route"},
	{"enforce_managed_hooks", "--enforce-managed-hooks"},
	{"enforce_proxy_provider", "--enforce-proxy-provider"},
	{"print_mdm_base64", "--print-mdm-base64"},
	{"include_content", "--include-content"},
	{"all_os", "--all-os"},
}

// emitNPMPackage is an npm package name (optionally scoped).
var emitNPMPackage = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)

// emitManagedArgs turns the query into the verb's flags. Every value is
// checked: enums against their closed set, URLs as http(s) URLs, the package
// as an npm name. There is no --out: the route never writes a file.
func emitManagedArgs(q url.Values, configPath string) ([]string, error) {
	var args []string
	for _, p := range []string{"provider", "scope", "target_os", "otlp_protocol"} {
		v := strings.TrimSpace(q.Get(p))
		if v == "" {
			continue
		}
		ok := false
		for _, c := range emitManagedChoices[p] {
			ok = ok || v == c
		}
		if !ok {
			return nil, errors.New(p + " must be one of " + strings.Join(emitManagedChoices[p], ", "))
		}
		args = append(args, "--"+strings.ReplaceAll(p, "_", "-"), v)
	}
	for _, b := range emitManagedBools {
		switch strings.TrimSpace(q.Get(b.param)) {
		case "", "0", "false":
		case "1", "true":
			args = append(args, b.flag)
		default:
			return nil, errors.New(b.param + " must be true or false")
		}
	}
	for _, p := range []struct{ param, flag string }{{"gateway_base_url", "--gateway-base-url"}, {"otel_endpoint", "--otel-endpoint"}} {
		v := strings.TrimSpace(q.Get(p.param))
		if v == "" {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, errors.New(p.param + " must be an http or https URL")
		}
		args = append(args, p.flag, v)
	}
	if v := strings.TrimSpace(q.Get("mcp_package")); v != "" {
		if !emitNPMPackage.MatchString(v) || len(v) > 214 {
			return nil, errors.New("mcp_package must be an npm package name")
		}
		args = append(args, "--mcp-package", v)
	}
	if configPath != "" {
		args = append(args, "--config", configPath)
	}
	return args, nil
}

// emitManagedFile is one printed artifact.
type emitManagedFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// emitManagedHeader is the verb's "===== <name> =====" artifact header.
var emitManagedHeader = regexp.MustCompile(`(?m)^===== (.+?) =====$`)

// splitEmitManagedOutput splits the verb's printed artifacts into files.
func splitEmitManagedOutput(out string) []emitManagedFile {
	files := []emitManagedFile{}
	locs := emitManagedHeader.FindAllStringSubmatchIndex(out, -1)
	for i, loc := range locs {
		end := len(out)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		body := strings.TrimPrefix(out[loc[1]:end], "\n")
		files = append(files, emitManagedFile{Name: out[loc[2]:loc[3]], Content: strings.TrimSuffix(body, "\n")})
	}
	return files
}

func (env cliTwinEnv) orgManagedSettingsHandler(w http.ResponseWriter, r *http.Request) {
	args, err := emitManagedArgs(r.URL.Query(), env.ConfigPath)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	cmd := newOrgEmitManagedSettingsCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	cmd.SetContext(r.Context())
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	if err := cmd.Execute(); err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	text := out.String()
	cliTwinOK(w, map[string]any{"files": splitEmitManagedOutput(text), "text": text, "args": args})
}

// ---- config migrate ----------------------------------------------------------------

// configMigrateChange is one migrate.Change.
type configMigrateChange struct {
	Kind string `json:"kind"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	Item string `json:"item,omitempty"`
	Note string `json:"note,omitempty"`
}

// configMigrateHandler is `config migrate --dry-run` (GET, dry) and `config
// migrate` (POST). After a migration the page asks the daemon to reload
// (POST /api/config/reload), as the verb pokes a running daemon.
func (env cliTwinEnv) configMigrateHandler(dry bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !dry {
			var body struct{}
			if !cliTwinWrite(w, r, &body) {
				return
			}
		}
		path, err := config.ResolveGlobalPath(env.ConfigPath)
		if err != nil {
			cliTwinError(w, http.StatusInternalServerError, "resolve config path: "+err.Error())
			return
		}
		res, exists, err := configMigrate(path, dry)
		if err != nil {
			cliTwinError(w, http.StatusInternalServerError, err.Error())
			return
		}
		changes := make([]configMigrateChange, 0, len(res.Changes))
		for _, c := range res.Changes {
			changes = append(changes, configMigrateChange{Kind: c.Kind, From: c.From, To: c.To, Item: c.Item, Note: c.Note})
		}
		cliTwinOK(w, map[string]any{
			"path": path, "exists": exists, "dry_run": dry,
			"migrated": res.Migrated, "skipped": res.Skipped, "skip_reason": res.SkipReason,
			"from_version": res.FromVersion, "to_version": res.ToVersion, "changes": changes,
		})
	}
}

// ---- service status / logs ---------------------------------------------------------

// serviceCaptureTimeout bounds one service manager read.
const serviceCaptureTimeout = 10 * time.Second

// serviceCaptureMax caps the captured output.
const serviceCaptureMax = 1 << 20

// serviceCapture is a service manager command's output and exit code.
type serviceCapture struct {
	Command  string `json:"command"`
	Output   string `json:"output"`
	ExitCode int    `json:"exit_code"`
}

// serviceCaptureRun returns a run func for runServiceLifecycle /
// runServiceLogs that captures output instead of attaching a terminal. A
// non-zero exit is kept as the exit code, not an error: `systemctl status`
// exits 3 for a stopped unit, which is an answer.
func serviceCaptureRun(ctx context.Context, got *serviceCapture) func(service.Command) error {
	return func(c service.Command) error {
		ctx, cancel := context.WithTimeout(ctx, serviceCaptureTimeout)
		defer cancel()
		ec := exec.CommandContext(ctx, c.Name, c.Args...) //nolint:gosec // fixed program names, args from the pure builder
		var buf bytes.Buffer
		ec.Stdout, ec.Stderr = &buf, &buf
		err := ec.Run()
		got.Command = strings.TrimSpace(c.Name + " " + strings.Join(c.Args, " "))
		out := buf.String()
		if len(out) > serviceCaptureMax {
			out = out[len(out)-serviceCaptureMax:]
		}
		got.Output = out
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			got.ExitCode = exit.ExitCode()
			return nil
		}
		return err
	}
}

// serviceSystemParam reads ?system=1 (the verbs' --system).
func serviceSystemParam(r *http.Request) (bool, error) {
	switch strings.TrimSpace(r.URL.Query().Get("system")) {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	}
	return false, errors.New("system must be true or false")
}

// serviceAnswer writes a capture, or the reason the service manager could
// not be read (no systemd or launchd here, --system on macOS) as 409.
func serviceAnswer(w http.ResponseWriter, got serviceCapture, err error) {
	switch {
	case errors.Is(err, errNoSystemd), errors.Is(err, errLaunchdSystemScope):
		cliTwinJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "no_service_manager"})
	case err != nil:
		cliTwinError(w, http.StatusInternalServerError, err.Error())
	default:
		cliTwinOK(w, got)
	}
}

// serviceStatusView is GET /api/service/status: the capture, or, where
// this machine has no service manager Observer can use, available=false
// with the reason. That is a normal state for a daemon started by hand, so
// the read answers 200 and the Health card says so, instead of a 409 a
// browser logs as an error on every visit (v1.49.2 N5). The logs read, run
// only on a click, keeps the 409 refusal.
type serviceStatusView struct {
	serviceCapture
	Available bool   `json:"available"`
	Code      string `json:"code,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func serviceStatusHandler(w http.ResponseWriter, r *http.Request) {
	system, err := serviceSystemParam(r)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	var got serviceCapture
	err = runServiceLifecycle("status", system, serviceCaptureRun(r.Context(), &got))
	if errors.Is(err, errNoSystemd) || errors.Is(err, errLaunchdSystemScope) {
		cliTwinOK(w, serviceStatusView{Code: "no_service_manager", Reason: err.Error()})
		return
	}
	if err != nil {
		serviceAnswer(w, got, err)
		return
	}
	cliTwinOK(w, serviceStatusView{serviceCapture: got, Available: true})
}

// serviceLogsHandler is `service logs -n N` (never -f: a page reads the log
// again rather than holding a follow open).
func serviceLogsHandler(w http.ResponseWriter, r *http.Request) {
	system, err := serviceSystemParam(r)
	if err != nil {
		cliTwinError(w, http.StatusBadRequest, err.Error())
		return
	}
	lines := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 5000 {
			cliTwinError(w, http.StatusBadRequest, "lines must be a whole number from 1 to 5000")
			return
		}
		lines = n
	}
	var got serviceCapture
	err = runServiceLogs(system, false, lines, serviceCaptureRun(r.Context(), &got))
	serviceAnswer(w, got, err)
}
