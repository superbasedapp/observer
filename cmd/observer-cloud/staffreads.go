package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/availcompose"
)

// staffreads.go: the staff console's read screens as operator verbs (T10
// web/CLI parity, staffparity_test.go). Each verb runs the screen's own
// handler in process (api.Server.StaffOperatorHandler) through the operator's
// staff store login, the login `staff team-allowlist` and `deletions status`
// use, and prints the screen's JSON. The console's writes (availability set,
// delete, issue and cancel, an org's component toggle) are not operator verbs:
// they are attributed to a staff member with a fresh passkey by design (see
// internal/cloudserver/api/staffoperator.go), so they go through the staff
// device login instead (staffwrites.go).
//
// Exit codes: staffExitCodesHelp (staffwrites.go): the answer on stdout, the
// status on stderr.

// staffReadVerb is one read screen.
type staffReadVerb struct {
	Path  string // under `observer-cloud staff`
	Short string
	Route string // "/staff/api/..." with at most one {id}
	IDArg string
	// Query names the flags sent as query parameters (flag name = parameter).
	Query []string
}

// staffReadVerbs is every read screen without an older verb of its own.
var staffReadVerbs = []staffReadVerb{
	{Path: "log", Short: "the staff action log (console Log screen)", Route: "/staff/api/log", Query: []string{"limit", "org", "verb", "actor", "before"}},
	{Path: "availability list", Short: "the availability inputs (console Availability screen)", Route: "/staff/api/availability"},
	{Path: "availability preview", Short: "the next availability envelope and its changes (console Availability screen)", Route: "/staff/api/availability/preview"},
	{Path: "features", Short: "which staff console screens this deployment serves (console shell)", Route: "/staff/api/features"},
	{Path: "orgs list", Short: "every org's registry row (console Orgs screen)", Route: "/staff/api/orgs"},
	{Path: "orgs show", Short: "one org in full (console Orgs screen)", Route: "/staff/api/orgs/{id}", IDArg: "org-id"},
	{Path: "orgs components", Short: "an org's components and their reach (console Orgs screen)", Route: "/staff/api/orgs/{id}/components", IDArg: "org-id"},
	{Path: "assistant", Short: "the setup assistant's host reports (console Setup assistant screen)", Route: "/staff/api/assistant"},
	// The telemetry lane's screen (private fork; served while
	// SBCI_TELEMETRY_LANE=1, else 404).
	{Path: "telemetry overview", Short: "the usage-telemetry lane's installs, events by day, event mix and quarantine (console Telemetry screen)", Route: "/staff/api/telemetry/overview", Query: []string{"from", "to", "install"}},
	{Path: "telemetry models", Short: "the usage-telemetry lane's models, tokens, top tools and adapters (console Telemetry screen)", Route: "/staff/api/telemetry/models", Query: []string{"from", "to", "install"}},
	{Path: "telemetry errors", Short: "the usage-telemetry lane's errors by class, surface and day (console Telemetry screen)", Route: "/staff/api/telemetry/errors", Query: []string{"from", "to", "install"}},
	{Path: "telemetry install", Short: "one telemetry install: posture, link group, batches and events (console Telemetry screen)", Route: "/staff/api/telemetry/install", Query: []string{"from", "to", "install", "batch_page", "batch_per_page", "event_page", "event_per_page", "event"}},
}

// staffReadCall answers one read; tests replace it.
var staffReadCall = func(ctx context.Context, path string) (int, []byte, error) {
	s, err := openOperatorStaffStore(ctx)
	if err != nil {
		return 0, nil, err
	}
	defer s.Pool().Close()
	exceptReach, err := availcompose.ParseExceptReach(os.Getenv(availcompose.EnvExceptReach))
	if err != nil {
		return 0, nil, err
	}
	srv := api.New(api.Options{
		Store:                        s,
		Logger:                       slog.New(slog.NewTextHandler(io.Discard, nil)),
		StaffBaseURL:                 strings.TrimRight(strings.TrimSpace(os.Getenv(envStaffBaseURL)), "/"),
		StaffHost:                    os.Getenv(envStaffHost),
		StaffSupportIssuer:           strings.TrimSpace(os.Getenv(envStaffSupportIss)),
		StaffAvailabilityExceptReach: exceptReach,
		TelemetryLane:                telemetryLaneOn(os.Getenv),
	})
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	srv.StaffOperatorHandler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes(), nil
}

// installStaffReadVerbs adds the read verbs under staff.
func installStaffReadVerbs(staff *cobra.Command) {
	for _, v := range staffReadVerbs {
		parts := strings.Fields(v.Path)
		parent := staff
		for _, p := range parts[:len(parts)-1] {
			var next *cobra.Command
			for _, c := range parent.Commands() {
				if c.Name() == p {
					next = c
				}
			}
			if next == nil {
				next = &cobra.Command{Use: p, Short: "staff console " + p + " screens"}
				parent.AddCommand(next)
			}
			parent = next
		}
		parent.AddCommand(newStaffReadCmd(v))
	}
}

// newStaffReadCmd builds one read verb.
func newStaffReadCmd(v staffReadVerb) *cobra.Command {
	use := v.Path[strings.LastIndex(v.Path, " ")+1:]
	nargs := 0
	if v.IDArg != "" {
		use += " <" + v.IDArg + ">"
		nargs = 1
	}
	q := map[string]*string{}
	cmd := &cobra.Command{
		Use:   use,
		Short: v.Short,
		Long: v.Short + ".\n\nRuns the screen's own handler with the operator's staff database login and\n" +
			"prints its JSON.\n\n" + staffExitCodesHelp,
		Args: cobra.ExactArgs(nargs),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := v.Route
			if v.IDArg != "" {
				id := strings.TrimSpace(args[0])
				if id == "" || strings.ContainsAny(id, "/?#%") {
					return staffExit(staffExitUsage, "<%s> %q is not an id", v.IDArg, args[0])
				}
				path = strings.Replace(path, "{id}", url.PathEscape(id), 1)
			}
			vals := url.Values{}
			for _, k := range v.Query {
				if cmd.Flags().Changed(k) {
					vals.Set(k, *q[k])
				}
			}
			if enc := vals.Encode(); enc != "" {
				path += "?" + enc
			}
			status, body, err := staffReadCall(cmd.Context(), path)
			if err != nil {
				return err
			}
			printStaffJSON(cmd.OutOrStdout(), body)
			if code := staffExitForStatus(status); code != staffExitOK {
				return staffExit(code, "the staff screen answered HTTP %s", strconv.Itoa(status))
			}
			return nil
		},
	}
	for _, k := range v.Query {
		q[k] = cmd.Flags().String(k, "", "the screen's "+k+" filter")
	}
	return cmd
}

// printStaffJSON prints a JSON body indented, any other body verbatim.
func printStaffJSON(out io.Writer, b []byte) {
	var v any
	if len(bytes.TrimSpace(b)) > 0 && json.Unmarshal(b, &v) == nil {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
		return
	}
	if len(b) > 0 {
		_, _ = out.Write(b)
	}
}
