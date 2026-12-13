// telemetry_user.go — a person's own telemetry, read with a view token
// (fork step F006, ported from observer_reporter T27): their machines, events per day and the event mix,
// models and tools, errors, their raw events (paged), a comparison of two
// periods, and an export of their own events.
//
// SCOPE IS IN SQL. Every query in this file runs through scopedTx, which
// binds the token's hash and the request time as $1 and $2 and refuses any
// SQL that does not call telemetry_view_scope($1, $2); each query filters
// its rows by install_id IN (that function). A ViewScope can only come from
// AuthViewToken, so no handler can name an install the token may not see:
// an install filter is ANDed with the scope, and one outside it reads as
// "no such install". TestUserQueriesAreScoped holds this file to that.
//
// Every read runs in a READ ONLY transaction. Fields are contract baseline
// (counters, sizes, timings, closed-vocabulary labels); no content exists
// on the wire.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// viewScopeCall is the call every user query must contain.
const viewScopeCall = "telemetry_view_scope($1, $2)"

// errUnscoped is a programming error: a user query without the scope.
var errUnscoped = errors.New("cloudserver/store: user query without telemetry_view_scope($1, $2)")

// ErrUserExportTooLarge: the export would exceed UserExportMax events.
var ErrUserExportTooLarge = errors.New("cloudserver/store: export too large")

// UserExportMax caps one export.
const UserExportMax = 100000

// scopedTx is the only query path of this file.
type scopedTx struct {
	tx pgx.Tx
	sc ViewScope
}

func (q scopedTx) args(sql string, args []any) ([]any, error) {
	if q.sc.hash == "" || !strings.Contains(sql, viewScopeCall) {
		return nil, errUnscoped
	}
	return append([]any{q.sc.hash, q.sc.at}, args...), nil
}

func (q scopedTx) query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	a, err := q.args(sql, args)
	if err != nil {
		return nil, err
	}
	return q.tx.Query(ctx, sql, a...)
}

func (q scopedTx) scan(ctx context.Context, sql string, args []any, dest ...any) error {
	a, err := q.args(sql, args)
	if err != nil {
		return err
	}
	return q.tx.QueryRow(ctx, sql, a...).Scan(dest...)
}

// userRead runs fn in a READ ONLY transaction over sc's scope, under the
// view-token context of sc's token (fork step F006): row-level security then
// shows the telemetry tables only the installs telemetry_view_scope returns
// for the token, so the scope holds in the database as well as in each
// query's own filter.
func (s *Store) userRead(ctx context.Context, sc ViewScope, fn func(scopedTx) error) error {
	if sc.hash == "" {
		return errUnscoped
	}
	return s.withTelemetryView(ctx, sc.hash, func(ctx context.Context, tx pgx.Tx) error {
		return fn(scopedTx{tx: tx, sc: sc})
	})
}

// inScope filters by the token's installs and the optional install filter
// ($5 in every range query: $3 from, $4 end, $5 install).
func inScope(p string) string {
	return `(` + p + `install_id IN (SELECT install_id FROM ` + viewScopeCall + `) AND ($5 = '' OR ` + p + `install_id = $5))`
}

// rangeArgs are $3..$5.
func rangeArgs(f OpsFilter, extra ...any) []any {
	return append([]any{f.From, f.end(), f.Install}, extra...)
}

// checkInstall returns ErrOpsNoInstall when f names an install outside the
// scope (or one that does not exist: the two read the same).
func (q scopedTx) checkInstall(ctx context.Context, install string) error {
	if install == "" {
		return nil
	}
	var ok bool
	if err := q.scan(ctx, `SELECT EXISTS (SELECT 1 FROM `+viewScopeCall+` s WHERE s.install_id = $3)`,
		[]any{install}, &ok); err != nil {
		return err
	}
	if !ok {
		return ErrOpsNoInstall
	}
	return nil
}

// UserMachine is one machine the token may see.
type UserMachine struct {
	InstallID     string    `json:"install_id"`
	This          bool      `json:"this"` // the machine that made the token
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	ClientVersion string    `json:"client_version"`
	Tier          string    `json:"tier"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
}

// UserScopeView is who the token is: its id, scope, expiry and machines.
type UserScopeView struct {
	Token    ViewScope     `json:"token"`
	Machines []UserMachine `json:"machines"`
}

func (q scopedTx) machines(ctx context.Context) ([]UserMachine, error) {
	rows, err := q.query(ctx, `
		SELECT i.install_id, COALESCE(b.os, ''), COALESCE(b.arch, ''), COALESCE(b.client_version, ''),
		       i.tier, i.created_at, i.last_seen_at
		  FROM telemetry_installs i
		  LEFT JOIN LATERAL (
		        SELECT os, arch, client_version FROM telemetry_batches
		         WHERE install_id = i.install_id ORDER BY received_at DESC LIMIT 1) b ON true
		 WHERE i.install_id IN (SELECT install_id FROM `+viewScopeCall+`)
		 ORDER BY i.last_seen_at DESC, i.install_id`)
	if err != nil {
		return nil, fmt.Errorf("machines: %w", err)
	}
	defer rows.Close()
	out := []UserMachine{}
	for rows.Next() {
		var m UserMachine
		if err := rows.Scan(&m.InstallID, &m.OS, &m.Arch, &m.ClientVersion, &m.Tier, &m.FirstSeen, &m.LastSeen); err != nil {
			return nil, fmt.Errorf("machines: %w", err)
		}
		m.This = m.InstallID == q.sc.Install
		out = append(out, m)
	}
	return out, rows.Err()
}

// UserScope is the token and its machines.
func (s *Store) UserScope(ctx context.Context, sc ViewScope) (UserScopeView, error) {
	out := UserScopeView{Token: sc, Machines: []UserMachine{}}
	err := s.userRead(ctx, sc, func(q scopedTx) error {
		var err error
		out.Machines, err = q.machines(ctx)
		return err
	})
	if err != nil {
		return out, fmt.Errorf("cloudserver/store.UserScope: %w", err)
	}
	return out, nil
}

// UserMachineRow is one machine's activity in range.
type UserMachineRow struct {
	UserMachine
	Events     int64 `json:"events"`
	Batches    int64 `json:"batches"`
	ActiveDays int64 `json:"active_days"`
}

// UserTotals are the overview's headline numbers.
type UserTotals struct {
	Machines     int64 `json:"machines"`
	Events       int64 `json:"events"`
	Batches      int64 `json:"batches"`
	ActiveDays   int64 `json:"active_days"`
	Sessions     int64 `json:"sessions"`
	PromptCycles int64 `json:"prompt_cycles"`
	ToolCalls    int64 `json:"tool_calls"`
	Tokens       int64 `json:"tokens"`
	Errors       int64 `json:"errors"`
}

// UserOverview is the Overview page.
type UserOverview struct {
	Filter      OpsFilter        `json:"filter"`
	GeneratedAt time.Time        `json:"generated_at"`
	Totals      UserTotals       `json:"totals"`
	Machines    []UserMachineRow `json:"machines"`
	Daily       []OpsDay         `json:"daily"`
	EventMix    []OpsCount       `json:"event_mix"`
}

func (q scopedTx) totals(ctx context.Context, f OpsFilter) (UserTotals, error) {
	var t UserTotals
	err := q.scan(ctx, `
		SELECT count(DISTINCT install_id), count(*), count(DISTINCT date_trunc('day', event_ts)),
		       count(*) FILTER (WHERE event = 'session_start'),
		       count(DISTINCT fields->>'turn_id') FILTER (WHERE event = 'prompt_cycle'),
		       `+opsSumWhere(opsNum("count"), "event = 'tool_use'")+`,
		       `+opsSumWhere(opsTokens(), "event = 'token_use'")+`,
		       count(*) FILTER (WHERE event = 'error')
		  FROM telemetry_events WHERE event_ts >= $3 AND event_ts < $4 AND `+inScope(""),
		rangeArgs(f), &t.Machines, &t.Events, &t.ActiveDays, &t.Sessions, &t.PromptCycles, &t.ToolCalls, &t.Tokens, &t.Errors)
	if err != nil {
		return t, fmt.Errorf("totals: %w", err)
	}
	if err := q.scan(ctx, `SELECT count(*) FROM telemetry_batches WHERE received_at >= $3 AND received_at < $4 AND `+inScope(""),
		rangeArgs(f), &t.Batches); err != nil {
		return t, fmt.Errorf("batches: %w", err)
	}
	return t, nil
}

func (q scopedTx) counts(ctx context.Context, sql string, args []any) ([]OpsCount, error) {
	rows, err := q.query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OpsCount{}
	for rows.Next() {
		var c OpsCount
		if err := rows.Scan(&c.Key, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (q scopedTx) eventMix(ctx context.Context, f OpsFilter) ([]OpsCount, error) {
	return q.counts(ctx, `
		SELECT event, count(*) FROM telemetry_events
		 WHERE event_ts >= $3 AND event_ts < $4 AND `+inScope("")+`
		 GROUP BY event ORDER BY 2 DESC, 1`, rangeArgs(f))
}

// TelemetryUserOverview builds the Overview page for sc.
func (s *Store) TelemetryUserOverview(ctx context.Context, sc ViewScope, f OpsFilter, now time.Time) (UserOverview, error) {
	out := UserOverview{Filter: f, GeneratedAt: now.UTC(), Machines: []UserMachineRow{}, Daily: []OpsDay{}, EventMix: []OpsCount{}}
	err := s.userRead(ctx, sc, func(q scopedTx) error {
		if err := q.checkInstall(ctx, f.Install); err != nil {
			return err
		}
		ms, err := q.machines(ctx)
		if err != nil {
			return err
		}
		act := map[string]UserMachineRow{}
		rows, err := q.query(ctx, `
			SELECT i.install_id,
			       (SELECT count(*) FROM telemetry_events e WHERE e.install_id = i.install_id AND e.event_ts >= $3 AND e.event_ts < $4),
			       (SELECT count(*) FROM telemetry_batches b WHERE b.install_id = i.install_id AND b.received_at >= $3 AND b.received_at < $4),
			       (SELECT count(DISTINCT date_trunc('day', e.event_ts)) FROM telemetry_events e
			         WHERE e.install_id = i.install_id AND e.event_ts >= $3 AND e.event_ts < $4)
			  FROM telemetry_installs i WHERE `+inScope("i."), rangeArgs(f)...)
		if err != nil {
			return fmt.Errorf("machine activity: %w", err)
		}
		for rows.Next() {
			var r UserMachineRow
			if err := rows.Scan(&r.InstallID, &r.Events, &r.Batches, &r.ActiveDays); err != nil {
				rows.Close()
				return fmt.Errorf("machine activity: %w", err)
			}
			act[r.InstallID] = r
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("machine activity: %w", err)
		}
		for _, m := range ms {
			if a, ok := act[m.InstallID]; ok {
				a.UserMachine = m
				out.Machines = append(out.Machines, a)
			}
		}
		if out.Totals, err = q.totals(ctx, f); err != nil {
			return err
		}
		out.Totals.Machines = int64(len(out.Machines))
		rows, err = q.query(ctx, `
			SELECT to_char(d, 'YYYY-MM-DD'),
			       (SELECT count(*) FROM telemetry_events
			         WHERE event_ts >= d AND event_ts < d + interval '1 day' AND `+inScope("")+`),
			       (SELECT count(*) FROM telemetry_batches
			         WHERE received_at >= d AND received_at < d + interval '1 day' AND `+inScope("")+`)
			  FROM generate_series($3::timestamptz, $4::timestamptz - interval '1 day', interval '1 day') d
			 ORDER BY d`, rangeArgs(f)...)
		if err != nil {
			return fmt.Errorf("daily: %w", err)
		}
		for rows.Next() {
			var d OpsDay
			if err := rows.Scan(&d.Day, &d.Events, &d.Batches); err != nil {
				rows.Close()
				return fmt.Errorf("daily: %w", err)
			}
			out.Daily = append(out.Daily, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("daily: %w", err)
		}
		if out.EventMix, err = q.eventMix(ctx, f); err != nil {
			return fmt.Errorf("event mix: %w", err)
		}
		return nil
	})
	if err != nil {
		return out, fmt.Errorf("cloudserver/store.TelemetryUserOverview: %w", err)
	}
	return out, nil
}

func (q scopedTx) models(ctx context.Context, f OpsFilter) ([]OpsModelRow, error) {
	rows, err := q.query(ctx, `
		SELECT COALESCE(fields->>'model', ''), COALESCE(fields->>'provider', ''), count(*),
		       COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY `+opsFloat("end_to_end_duration_ms")+`), 0),
		       COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY `+opsFloat("end_to_end_duration_ms")+`), 0),
		       COALESCE(avg(`+opsFloat("input_size")+`), 0), COALESCE(avg(`+opsFloat("output_size")+`), 0),
		       COALESCE(avg(`+opsFloat("cache_percentage")+`), 0)
		  FROM telemetry_events WHERE event = 'prompt_cycle' AND event_ts >= $3 AND event_ts < $4 AND `+inScope("")+`
		 GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2`, rangeArgs(f)...)
	if err != nil {
		return nil, fmt.Errorf("models: %w", err)
	}
	defer rows.Close()
	out := []OpsModelRow{}
	for rows.Next() {
		var m OpsModelRow
		if err := rows.Scan(&m.Model, &m.Provider, &m.Cycles, &m.P50Ms, &m.P95Ms, &m.AvgInputSize, &m.AvgOutputSize, &m.AvgCachePct); err != nil {
			return nil, fmt.Errorf("models: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// TelemetryUserModels builds the Models and tools page for sc.
func (s *Store) TelemetryUserModels(ctx context.Context, sc ViewScope, f OpsFilter, now time.Time) (OpsModels, error) {
	out := OpsModels{
		Filter: f, GeneratedAt: now.UTC(), Models: []OpsModelRow{}, Tokens: []OpsTokenRow{},
		Tools: []OpsToolRow{}, Adapters: []OpsAdapterRow{},
	}
	where := `event_ts >= $3 AND event_ts < $4 AND ` + inScope("")
	err := s.userRead(ctx, sc, func(q scopedTx) error {
		if err := q.checkInstall(ctx, f.Install); err != nil {
			return err
		}
		var err error
		if out.Models, err = q.models(ctx, f); err != nil {
			return err
		}
		rows, err := q.query(ctx, `
			SELECT tier, role, n, tin, tout, cr FROM (
			  SELECT COALESCE(fields->>'model_tier', '') AS tier, COALESCE(fields->>'role', '') AS role, count(*) AS n,
			         `+opsSum(opsNum("tokens_in"))+` AS tin, `+opsSum(opsNum("tokens_out"))+` AS tout,
			         `+opsSum(opsNum("cache_read"))+` AS cr
			    FROM telemetry_events WHERE event = 'token_use' AND `+where+`
			   GROUP BY 1, 2) t
			 ORDER BY tin::numeric + tout DESC, tier, role`, rangeArgs(f)...)
		if err != nil {
			return fmt.Errorf("tokens: %w", err)
		}
		for rows.Next() {
			var t OpsTokenRow
			if err := rows.Scan(&t.ModelTier, &t.Role, &t.Events, &t.TokensIn, &t.TokensOut, &t.CacheRead); err != nil {
				rows.Close()
				return fmt.Errorf("tokens: %w", err)
			}
			out.Tokens = append(out.Tokens, t)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("tokens: %w", err)
		}
		rows, err = q.query(ctx, `
			SELECT COALESCE(fields->>'tool_name', ''), `+opsSum(opsNum("count"))+`, count(*)
			  FROM telemetry_events WHERE event = 'tool_use' AND `+where+`
			 GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT $6`, rangeArgs(f, OpsTopTools)...)
		if err != nil {
			return fmt.Errorf("tools: %w", err)
		}
		for rows.Next() {
			var t OpsToolRow
			if err := rows.Scan(&t.Tool, &t.Calls, &t.Events); err != nil {
				rows.Close()
				return fmt.Errorf("tools: %w", err)
			}
			out.Tools = append(out.Tools, t)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("tools: %w", err)
		}
		rows, err = q.query(ctx, `
			SELECT COALESCE(fields->>'adapter', ''), COALESCE(fields->>'launch', ''), count(*)
			  FROM telemetry_events WHERE event = 'session_start' AND `+where+`
			 GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2`, rangeArgs(f)...)
		if err != nil {
			return fmt.Errorf("adapters: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var a OpsAdapterRow
			if err := rows.Scan(&a.Adapter, &a.Launch, &a.Sessions); err != nil {
				return fmt.Errorf("adapters: %w", err)
			}
			out.Adapters = append(out.Adapters, a)
		}
		return rows.Err()
	})
	if err != nil {
		return out, fmt.Errorf("cloudserver/store.TelemetryUserModels: %w", err)
	}
	return out, nil
}

func (q scopedTx) errorRows(ctx context.Context, f OpsFilter) ([]OpsErrorRow, int64, error) {
	rows, err := q.query(ctx, `
		SELECT COALESCE(fields->>'error_class', ''), COALESCE(fields->>'surface', ''), count(*),
		       min(event_ts), max(event_ts)
		  FROM telemetry_events
		 WHERE event = 'error' AND event_ts >= $3 AND event_ts < $4 AND `+inScope("")+`
		 GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2`, rangeArgs(f)...)
	if err != nil {
		return nil, 0, fmt.Errorf("errors: %w", err)
	}
	defer rows.Close()
	out := []OpsErrorRow{}
	var total int64
	for rows.Next() {
		var e OpsErrorRow
		if err := rows.Scan(&e.ErrorClass, &e.Surface, &e.Count, &e.FirstSeen, &e.LastSeen); err != nil {
			return nil, 0, fmt.Errorf("errors: %w", err)
		}
		total += e.Count
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// TelemetryUserErrors builds the Errors page for sc.
func (s *Store) TelemetryUserErrors(ctx context.Context, sc ViewScope, f OpsFilter, now time.Time) (OpsErrors, error) {
	out := OpsErrors{Filter: f, GeneratedAt: now.UTC(), Rows: []OpsErrorRow{}, Daily: []OpsErrorDay{}}
	err := s.userRead(ctx, sc, func(q scopedTx) error {
		if err := q.checkInstall(ctx, f.Install); err != nil {
			return err
		}
		var err error
		if out.Rows, out.Total, err = q.errorRows(ctx, f); err != nil {
			return err
		}
		rows, err := q.query(ctx, `
			SELECT to_char(d, 'YYYY-MM-DD'), COALESCE(e.cls, ''), COALESCE(e.n, 0)
			  FROM generate_series($3::timestamptz, $4::timestamptz - interval '1 day', interval '1 day') d
			  LEFT JOIN LATERAL (
			        SELECT COALESCE(fields->>'error_class', '') AS cls, count(*) AS n FROM telemetry_events
			         WHERE event = 'error' AND event_ts >= d AND event_ts < d + interval '1 day'
			           AND `+inScope("")+`
			         GROUP BY 1) e ON true
			 ORDER BY d, 2`, rangeArgs(f)...)
		if err != nil {
			return fmt.Errorf("errors daily: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var day, cls string
			var n int64
			if err := rows.Scan(&day, &cls, &n); err != nil {
				return fmt.Errorf("errors daily: %w", err)
			}
			if len(out.Daily) == 0 || out.Daily[len(out.Daily)-1].Day != day {
				out.Daily = append(out.Daily, OpsErrorDay{Day: day, ByClass: map[string]int64{}})
			}
			d := &out.Daily[len(out.Daily)-1]
			if n > 0 {
				d.ByClass[cls] = n
				d.Total += n
			}
		}
		return rows.Err()
	})
	if err != nil {
		return out, fmt.Errorf("cloudserver/store.TelemetryUserErrors: %w", err)
	}
	return out, nil
}

// UserEvent is one stored event of one of the token's machines.
type UserEvent struct {
	InstallID  string          `json:"install_id"`
	Seq        int64           `json:"seq"`
	Event      string          `json:"event"`
	EventTS    time.Time       `json:"event_ts"`
	ReceivedAt time.Time       `json:"received_at"`
	Fields     json.RawMessage `json:"fields"`
}

// UserEventsPage is the Events page.
type UserEventsPage struct {
	Filter      OpsFilter   `json:"filter"`
	GeneratedAt time.Time   `json:"generated_at"`
	EventFilter string      `json:"event_filter"`
	EventNames  []OpsCount  `json:"event_names"`
	Events      []UserEvent `json:"events"`
	Page        OpsPage     `json:"page"`
}

// TelemetryUserEvents lists sc's events in range, newest first, paged,
// optionally of one event name.
func (s *Store) TelemetryUserEvents(ctx context.Context, sc ViewScope, f OpsFilter, event string, page, perPage int, now time.Time) (UserEventsPage, error) {
	o := OpsInstallOpts{EventPage: page, EventPerPage: perPage}
	o.norm()
	out := UserEventsPage{
		Filter: f, GeneratedAt: now.UTC(), EventFilter: event, EventNames: []OpsCount{}, Events: []UserEvent{},
		Page: OpsPage{Page: o.EventPage, PerPage: o.EventPerPage},
	}
	err := s.userRead(ctx, sc, func(q scopedTx) error {
		if err := q.checkInstall(ctx, f.Install); err != nil {
			return err
		}
		var err error
		if out.EventNames, err = q.eventMix(ctx, f); err != nil {
			return fmt.Errorf("event names: %w", err)
		}
		if err := q.scan(ctx, `
			SELECT count(*) FROM telemetry_events
			 WHERE event_ts >= $3 AND event_ts < $4 AND `+inScope("")+` AND ($6 = '' OR event = $6)`,
			rangeArgs(f, event), &out.Page.Total); err != nil {
			return fmt.Errorf("events: %w", err)
		}
		rows, err := q.query(ctx, `
			SELECT install_id, seq, event, event_ts, received_at, fields FROM telemetry_events
			 WHERE event_ts >= $3 AND event_ts < $4 AND `+inScope("")+` AND ($6 = '' OR event = $6)
			 ORDER BY event_ts DESC, install_id, seq DESC LIMIT $7 OFFSET $8`,
			rangeArgs(f, event, o.EventPerPage, (o.EventPage-1)*o.EventPerPage)...)
		if err != nil {
			return fmt.Errorf("events: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var e UserEvent
			if err := rows.Scan(&e.InstallID, &e.Seq, &e.Event, &e.EventTS, &e.ReceivedAt, &e.Fields); err != nil {
				return fmt.Errorf("events: %w", err)
			}
			out.Events = append(out.Events, e)
		}
		return rows.Err()
	})
	if err != nil {
		return out, fmt.Errorf("cloudserver/store.TelemetryUserEvents: %w", err)
	}
	return out, nil
}

// UserPeriod is one side of a comparison.
type UserPeriod struct {
	Filter   OpsFilter     `json:"filter"`
	Totals   UserTotals    `json:"totals"`
	EventMix []OpsCount    `json:"event_mix"`
	Models   []OpsModelRow `json:"models"`
	Errors   []OpsErrorRow `json:"errors"`
}

// UserCompare is the Reports page's comparison of two periods.
type UserCompare struct {
	GeneratedAt time.Time  `json:"generated_at"`
	Install     string     `json:"install,omitempty"`
	A           UserPeriod `json:"a"`
	B           UserPeriod `json:"b"`
}

// TelemetryUserCompare compares two periods of sc's telemetry (both with the
// same install filter).
func (s *Store) TelemetryUserCompare(ctx context.Context, sc ViewScope, a, b OpsFilter, now time.Time) (UserCompare, error) {
	out := UserCompare{GeneratedAt: now.UTC(), Install: a.Install}
	err := s.userRead(ctx, sc, func(q scopedTx) error {
		if err := q.checkInstall(ctx, a.Install); err != nil {
			return err
		}
		for _, p := range []struct {
			f   OpsFilter
			dst *UserPeriod
		}{{a, &out.A}, {b, &out.B}} {
			d := UserPeriod{Filter: p.f}
			var err error
			if d.Totals, err = q.totals(ctx, p.f); err != nil {
				return err
			}
			if d.EventMix, err = q.eventMix(ctx, p.f); err != nil {
				return err
			}
			if d.Models, err = q.models(ctx, p.f); err != nil {
				return err
			}
			if d.Errors, _, err = q.errorRows(ctx, p.f); err != nil {
				return err
			}
			*p.dst = d
		}
		return nil
	})
	if err != nil {
		return out, fmt.Errorf("cloudserver/store.TelemetryUserCompare: %w", err)
	}
	return out, nil
}

// userExportPage is the number of events one export page reads.
const userExportPage = 1000

// TelemetryUserExport streams sc's events in range (oldest first) to emit,
// after machines is called with the token's machines. ErrUserExportTooLarge
// when there are more than UserExportMax (nothing is emitted then).
//
// The events are read by keyset (event_ts, install_id, seq) in pages of
// userExportPage, each in a READ ONLY transaction of its own, and machines
// and emit are called with no transaction open: a slow client never holds a
// pool connection or a snapshot (v1.49.2 review). An event that arrives
// during the export is included when it sorts after the last page read;
// the export stops at UserExportMax events either way.
func (s *Store) TelemetryUserExport(ctx context.Context, sc ViewScope, f OpsFilter, event string,
	machines func([]UserMachine) error, emit func(UserEvent) error,
) error {
	var ms []UserMachine
	err := s.userRead(ctx, sc, func(q scopedTx) error {
		if err := q.checkInstall(ctx, f.Install); err != nil {
			return err
		}
		var n int64
		if err := q.scan(ctx, `
			SELECT count(*) FROM telemetry_events
			 WHERE event_ts >= $3 AND event_ts < $4 AND `+inScope("")+` AND ($6 = '' OR event = $6)`,
			rangeArgs(f, event), &n); err != nil {
			return fmt.Errorf("export count: %w", err)
		}
		if n > UserExportMax {
			return fmt.Errorf("%w: %d events in range, at most %d; choose fewer days", ErrUserExportTooLarge, n, UserExportMax)
		}
		all, err := q.machines(ctx)
		if err != nil {
			return err
		}
		for _, m := range all {
			if f.Install == "" || m.InstallID == f.Install {
				ms = append(ms, m)
			}
		}
		return nil
	})
	if err == nil {
		err = machines(ms)
	}
	var (
		after   *UserEvent // the last event emitted: the keyset cursor
		emitted int
	)
	for err == nil && emitted < UserExportMax {
		limit := min(userExportPage, UserExportMax-emitted)
		var page []UserEvent
		err = s.userRead(ctx, sc, func(q scopedTx) error {
			var (
				ts   any
				id   string
				seq  int64
				from = after != nil
			)
			if from {
				ts, id, seq = after.EventTS, after.InstallID, after.Seq
			}
			rows, err := q.query(ctx, `
				SELECT install_id, seq, event, event_ts, received_at, fields FROM telemetry_events
				 WHERE event_ts >= $3 AND event_ts < $4 AND `+inScope("")+` AND ($6 = '' OR event = $6)
				   AND (NOT $7::boolean OR (event_ts, install_id, seq) > ($8::timestamptz, $9::text, $10::bigint))
				 ORDER BY event_ts, install_id, seq LIMIT $11`, rangeArgs(f, event, from, ts, id, seq, limit)...)
			if err != nil {
				return fmt.Errorf("export: %w", err)
			}
			defer rows.Close()
			for rows.Next() {
				var e UserEvent
				if err := rows.Scan(&e.InstallID, &e.Seq, &e.Event, &e.EventTS, &e.ReceivedAt, &e.Fields); err != nil {
					return fmt.Errorf("export: %w", err)
				}
				page = append(page, e)
			}
			return rows.Err()
		})
		for k := 0; err == nil && k < len(page); k++ {
			err = emit(page[k])
		}
		if err != nil || len(page) < limit {
			break
		}
		emitted += len(page)
		after = &page[len(page)-1]
	}
	if err != nil {
		if errors.Is(err, ErrOpsNoInstall) || errors.Is(err, ErrUserExportTooLarge) {
			return err
		}
		return fmt.Errorf("cloudserver/store.TelemetryUserExport: %w", err)
	}
	return nil
}
