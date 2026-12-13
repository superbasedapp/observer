package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// stafftelemetry.go is the staff console's Telemetry screen (private fork,
// cloud telemetry parity 2026-12-11): the staff twin of observer_reporter's
// operator telemetry view, behind the staff passkey session instead of a
// separate operator token. Reads only, action telemetry.read (ops and admin),
// each running as sbci_staff in a READ ONLY transaction over the lane's
// usage columns, deep-disclosure events excluded (store/telemetry_ops.go,
// fork step F006's grants and its telemetry_events_staff policy).
//
//	GET /staff/api/telemetry/overview  installs, events and batches by day, event mix, quarantine
//	GET /staff/api/telemetry/models    prompt cycles by model, tokens, top tools, adapters
//	GET /staff/api/telemetry/errors    errors by class and surface, by day
//	GET /staff/api/telemetry/install   one install: posture, link group, batches, events (paged)
//
// Query: from, to (YYYY-MM-DD, UTC, both included; default the last 30
// days), install (inst-<12 hex>; required on /install), and on /install
// batch_page, batch_per_page, event_page, event_per_page, event. The routes
// mount only while the lane is on (Options.TelemetryLane), so the screen's
// feature ("telemetry") is off otherwise. The operator verbs
// `observer-cloud staff telemetry overview|models|errors|install` run the
// same handlers (staffoperator.go).

// staffTelemetryStore is the store slice the screen reads.
type staffTelemetryStore interface {
	StaffTelemetryOverview(ctx context.Context, f store.OpsFilter, now time.Time) (store.OpsOverview, error)
	StaffTelemetryModels(ctx context.Context, f store.OpsFilter, now time.Time) (store.OpsModels, error)
	StaffTelemetryErrors(ctx context.Context, f store.OpsFilter, now time.Time) (store.OpsErrors, error)
	StaffTelemetryInstall(ctx context.Context, f store.OpsFilter, o store.OpsInstallOpts, now time.Time) (store.OpsInstallPage, error)
}

// hasStaffTelemetryStore reports whether the staff store serves the screen.
func (s *Server) hasStaffTelemetryStore() bool {
	_, ok := s.staff.db.(staffTelemetryStore)
	return ok
}

func (s *Server) staffTelemetry(w http.ResponseWriter) (staffTelemetryStore, bool) {
	ts, ok := s.staff.db.(staffTelemetryStore)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "not_available", "this staff console store has no telemetry reads")
		return nil, false
	}
	return ts, true
}

// staffTelemetryFilter reads from, to and install.
func (s *Server) staffTelemetryFilter(w http.ResponseWriter, r *http.Request) (store.OpsFilter, bool) {
	q := r.URL.Query()
	f, err := store.ParseOpsFilter(q.Get("from"), q.Get("to"), strings.TrimSpace(q.Get("install")), s.now())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return f, false
	}
	return f, true
}

// staffTelemetryAnswer writes v, or the error's status.
func (s *Server) staffTelemetryAnswer(w http.ResponseWriter, v any, err error) {
	switch {
	case errors.Is(err, store.ErrOpsNoInstall):
		writeErr(w, http.StatusNotFound, "not_found", "no such telemetry install")
	case errors.Is(err, store.ErrOpsFilter):
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
	case err != nil:
		s.log.Error("cloudserver/api: staff telemetry", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not read the telemetry")
	default:
		writeJSON(w, http.StatusOK, v)
	}
}

func (s *Server) handleStaffTelemetryOverview(w http.ResponseWriter, r *http.Request) {
	ts, ok := s.staffTelemetry(w)
	if !ok {
		return
	}
	f, ok := s.staffTelemetryFilter(w, r)
	if !ok {
		return
	}
	v, err := ts.StaffTelemetryOverview(r.Context(), f, s.now())
	s.staffTelemetryAnswer(w, v, err)
}

func (s *Server) handleStaffTelemetryModels(w http.ResponseWriter, r *http.Request) {
	ts, ok := s.staffTelemetry(w)
	if !ok {
		return
	}
	f, ok := s.staffTelemetryFilter(w, r)
	if !ok {
		return
	}
	v, err := ts.StaffTelemetryModels(r.Context(), f, s.now())
	s.staffTelemetryAnswer(w, v, err)
}

func (s *Server) handleStaffTelemetryErrors(w http.ResponseWriter, r *http.Request) {
	ts, ok := s.staffTelemetry(w)
	if !ok {
		return
	}
	f, ok := s.staffTelemetryFilter(w, r)
	if !ok {
		return
	}
	v, err := ts.StaffTelemetryErrors(r.Context(), f, s.now())
	s.staffTelemetryAnswer(w, v, err)
}

func (s *Server) handleStaffTelemetryInstall(w http.ResponseWriter, r *http.Request) {
	ts, ok := s.staffTelemetry(w)
	if !ok {
		return
	}
	f, ok := s.staffTelemetryFilter(w, r)
	if !ok {
		return
	}
	if f.Install == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "install required (inst-<12 hex>)")
		return
	}
	q := r.URL.Query()
	o := store.OpsInstallOpts{
		BatchPage: telemetryAtoi(q.Get("batch_page"), 1), BatchPerPage: telemetryAtoi(q.Get("batch_per_page"), 0),
		EventPage: telemetryAtoi(q.Get("event_page"), 1), EventPerPage: telemetryAtoi(q.Get("event_per_page"), 0),
		Event: strings.TrimSpace(q.Get("event")),
	}
	v, err := ts.StaffTelemetryInstall(r.Context(), f, o, s.now())
	s.staffTelemetryAnswer(w, v, err)
}
