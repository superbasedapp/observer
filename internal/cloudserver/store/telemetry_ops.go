// telemetry_ops.go — the staff console's read-only view of the anonymous
// telemetry lane (telemetry_* tables, fork steps F001, F005 and F006; ported from
// observer_reporter's operator view): installs, events and batches over
// time, the event mix, models and tools, errors, and one install's batches,
// link group and (paged) events.
//
// Every function runs as sbci_staff in a READ ONLY transaction
// (readOnlyStaff), so neither GET /staff/api/telemetry/* nor its operator
// verbs (observer-cloud staff telemetry ...) can change a row, and the role
// reads only the lane's usage columns and never a deep-disclosure event
// (F006's column grants and its sbci_staff policies under F005's row-level
// security; telemetry_events_staff is USING (NOT deep_only)).
// Everything is an aggregate except StaffTelemetryInstall's event page,
// which lists one install's events; every field is contract baseline
// (counters, sizes, timings and closed-vocabulary labels — no content exists
// on the wire).
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// OpsDefaultDays is the window when no range is given (today and the 29
// days before it, UTC).
const OpsDefaultDays = 30

// OpsMaxDays bounds a range.
const OpsMaxDays = 366

// OpsSilentAfter is how long an install may go without a batch before the
// staff view calls it silent rather than active.
const OpsSilentAfter = 48 * time.Hour

// ErrOpsFilter is returned for an unusable filter (bad date, range, install).
var ErrOpsFilter = errors.New("cloudserver/store: bad telemetry filter")

// ErrOpsNoInstall is returned when the named install does not exist.
var ErrOpsNoInstall = errors.New("cloudserver/store: no such telemetry install")

var opsInstallRe = regexp.MustCompile(`^inst-[0-9a-f]{12}$`)

// OpsFilter selects the days (UTC, both ends included) and optionally one
// install. Events are placed by event_ts, batches and quarantine by
// received_at.
type OpsFilter struct {
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Install string    `json:"install,omitempty"`
}

// ParseOpsFilter builds a filter from YYYY-MM-DD strings ("" = default) and
// an install id ("" = all), relative to now.
func ParseOpsFilter(from, to, install string, now time.Time) (OpsFilter, error) {
	today := now.UTC().Truncate(24 * time.Hour)
	f := OpsFilter{To: today, Install: install}
	if to != "" {
		t, err := time.Parse("2006-01-02", to)
		if err != nil {
			return f, fmt.Errorf("%w: to %q is not YYYY-MM-DD", ErrOpsFilter, to)
		}
		f.To = t
	}
	f.From = f.To.AddDate(0, 0, -(OpsDefaultDays - 1))
	if from != "" {
		t, err := time.Parse("2006-01-02", from)
		if err != nil {
			return f, fmt.Errorf("%w: from %q is not YYYY-MM-DD", ErrOpsFilter, from)
		}
		f.From = t
	}
	if f.From.After(f.To) {
		return f, fmt.Errorf("%w: from is after to", ErrOpsFilter)
	}
	if f.To.Sub(f.From) > (OpsMaxDays-1)*24*time.Hour {
		return f, fmt.Errorf("%w: at most %d days", ErrOpsFilter, OpsMaxDays)
	}
	if install != "" && !opsInstallRe.MatchString(install) {
		return f, fmt.Errorf("%w: install must look like inst-<12 hex>", ErrOpsFilter)
	}
	return f, nil
}

// end is the exclusive upper bound (the day after To).
func (f OpsFilter) end() time.Time { return f.To.AddDate(0, 0, 1) }

// MarshalJSON writes the days as YYYY-MM-DD.
func (f OpsFilter) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{
		"from": f.From.Format("2006-01-02"), "to": f.To.Format("2006-01-02"), "install": f.Install,
	})
}

// UnmarshalJSON reads the YYYY-MM-DD form MarshalJSON writes.
func (f *OpsFilter) UnmarshalJSON(b []byte) error {
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	var err error
	if f.From, err = time.Parse("2006-01-02", m["from"]); err != nil {
		return err
	}
	if f.To, err = time.Parse("2006-01-02", m["to"]); err != nil {
		return err
	}
	f.Install = m["install"]
	return nil
}

// OpsInstall is one telemetry install's posture and its activity in range.
type OpsInstall struct {
	InstallID      string     `json:"install_id"`
	Tier           string     `json:"tier"`
	Status         string     `json:"status"` // active | silent | revoked
	CreatedAt      time.Time  `json:"created_at"`
	LastSeenAt     time.Time  `json:"last_seen_at"`
	RevokedAt      *time.Time `json:"revoked_at"`
	ClientVersion  string     `json:"client_version"`
	OS             string     `json:"os"`
	Arch           string     `json:"arch"`
	Events         int64      `json:"events"`
	Batches        int64      `json:"batches"`
	DroppedLatest  int64      `json:"dropped_latest"`
	DroppedInRange int64      `json:"dropped_in_range"`
	RetriesInRange int64      `json:"retries_in_range"`
	LinkGroup      string     `json:"link_group"` // first 8 hex of the group id, "" = not linked
}

// OpsDay is one day's events and batches.
type OpsDay struct {
	Day     string `json:"day"`
	Events  int64  `json:"events"`
	Batches int64  `json:"batches"`
}

// OpsCount is a label and a count.
type OpsCount struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

// OpsTotals are the overview's headline numbers.
type OpsTotals struct {
	Installs       int64 `json:"installs"`
	Active         int64 `json:"active"`
	Silent         int64 `json:"silent"`
	Revoked        int64 `json:"revoked"`
	Events         int64 `json:"events"`
	Batches        int64 `json:"batches"`
	Quarantined    int64 `json:"quarantined"`
	DroppedInRange int64 `json:"dropped_in_range"`
	RetriesInRange int64 `json:"retries_in_range"`
	LinkGroups     int64 `json:"link_groups"`
	LinkedInstalls int64 `json:"linked_installs"`
}

// OpsOverview is the Overview page.
type OpsOverview struct {
	Filter      OpsFilter    `json:"filter"`
	GeneratedAt time.Time    `json:"generated_at"`
	Totals      OpsTotals    `json:"totals"`
	Installs    []OpsInstall `json:"installs"`
	Daily       []OpsDay     `json:"daily"`
	EventMix    []OpsCount   `json:"event_mix"`
	Quarantine  []OpsCount   `json:"quarantine"`
}

// readOnlyStaff runs fn as sbci_staff (WithStaff) in a READ ONLY
// transaction: the staff console's telemetry screens and their operator
// verbs can change no row, and sbci_staff holds SELECT on the lane's usage
// columns only and reads no deep-disclosure event (fork step F006).
func (s *Store) readOnlyStaff(ctx context.Context, fn func(pgx.Tx) error) error {
	return s.WithStaff(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET TRANSACTION READ ONLY`); err != nil {
			return fmt.Errorf("read only: %w", err)
		}
		return fn(tx)
	})
}

// Every number the lane's pages read from an event's fields goes through
// opsNum, and every sum through opsSum (v1.49.2 review S1). Ingest accepts a
// counter only as an integer in [0, contract.MaxCounter] (contract 1.4.0),
// but rows stored before that bound, or a field a future contract adds, must
// not fail a page: a fractional value cast to bigint (22P02) or a sum past
// the bigint range (22003) would.

// opsNum reads a numeric contract field as numeric, clamped to
// [0, contract.MaxCounter] (NULL when absent or not a number, so one odd row
// never fails a page).
func opsNum(field string) string {
	return `(CASE WHEN jsonb_typeof(fields->'` + field + `') = 'number' THEN LEAST(GREATEST((fields->>'` + field +
		`')::numeric, 0), ` + strconv.FormatInt(contract.MaxCounter, 10) + `) END)`
}

// opsFloat is opsNum as float8, for averages and percentiles.
func opsFloat(field string) string { return `(` + opsNum(field) + `)::float8` }

// opsBigintMax is the largest bigint; sums are clamped to it.
const opsBigintMax = "9223372036854775807"

// opsSum is sum(expr) as a bigint that cannot overflow: 0 over no row,
// clamped to the bigint range (the sum itself runs in numeric).
func opsSum(expr string) string {
	return `LEAST(COALESCE(sum(` + expr + `), 0), ` + opsBigintMax + `)::bigint`
}

// opsSumWhere is opsSum over the rows that match cond.
func opsSumWhere(expr, cond string) string {
	return `LEAST(COALESCE(sum(` + expr + `) FILTER (WHERE ` + cond + `), 0), ` + opsBigintMax + `)::bigint`
}

// opsTokens is a token_use event's tokens in plus out (0 for a missing half).
func opsTokens() string {
	return `(COALESCE(` + opsNum("tokens_in") + `, 0) + COALESCE(` + opsNum("tokens_out") + `, 0))`
}

// opsInstallCond is "$3 = ” OR install_id = $3" with the column prefix p.
func opsInstallCond(p string) string { return `($3 = '' OR ` + p + `install_id = $3)` }

// TelemetryOverview builds the Overview page.
func (s *Store) StaffTelemetryOverview(ctx context.Context, f OpsFilter, now time.Time) (OpsOverview, error) {
	out := OpsOverview{
		Filter: f, GeneratedAt: now.UTC(), Installs: []OpsInstall{}, Daily: []OpsDay{},
		EventMix: []OpsCount{}, Quarantine: []OpsCount{},
	}
	err := s.readOnlyStaff(ctx, func(tx pgx.Tx) error {
		var err error
		if out.Installs, err = opsInstalls(ctx, tx, f, now); err != nil {
			return err
		}
		if f.Install != "" && len(out.Installs) == 0 {
			return ErrOpsNoInstall
		}
		for _, in := range out.Installs {
			out.Totals.Installs++
			switch in.Status {
			case "active":
				out.Totals.Active++
			case "silent":
				out.Totals.Silent++
			default:
				out.Totals.Revoked++
			}
			out.Totals.Events += in.Events
			out.Totals.Batches += in.Batches
			out.Totals.DroppedInRange += in.DroppedInRange
			out.Totals.RetriesInRange += in.RetriesInRange
			if in.LinkGroup != "" {
				out.Totals.LinkedInstalls++
			}
		}
		if err := tx.QueryRow(ctx, `
			SELECT count(DISTINCT group_id) FROM telemetry_link_members WHERE ($1 = '' OR install_id = $1)`,
			f.Install).Scan(&out.Totals.LinkGroups); err != nil {
			return fmt.Errorf("link groups: %w", err)
		}
		rows, err := tx.Query(ctx, `
			SELECT to_char(d, 'YYYY-MM-DD'),
			       (SELECT count(*) FROM telemetry_events
			         WHERE event_ts >= d AND event_ts < d + interval '1 day' AND `+opsInstallCond("")+`),
			       (SELECT count(*) FROM telemetry_batches
			         WHERE received_at >= d AND received_at < d + interval '1 day' AND `+opsInstallCond("")+`)
			  FROM generate_series($1::timestamptz, $2::timestamptz - interval '1 day', interval '1 day') d
			 ORDER BY d`, f.From, f.end(), f.Install)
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
		if out.EventMix, err = opsCounts(ctx, tx, `
			SELECT event, count(*) FROM telemetry_events
			 WHERE event_ts >= $1 AND event_ts < $2 AND `+opsInstallCond("")+`
			 GROUP BY event ORDER BY 2 DESC, 1`, f); err != nil {
			return fmt.Errorf("event mix: %w", err)
		}
		if out.Quarantine, err = opsCounts(ctx, tx, `
			SELECT reason, count(*) FROM telemetry_quarantine
			 WHERE received_at >= $1 AND received_at < $2 AND `+opsInstallCond("")+`
			 GROUP BY reason ORDER BY 2 DESC, 1`, f); err != nil {
			return fmt.Errorf("quarantine: %w", err)
		}
		for _, q := range out.Quarantine {
			out.Totals.Quarantined += q.Count
		}
		return nil
	})
	if err != nil {
		return out, fmt.Errorf("cloudserver/store.StaffTelemetryOverview: %w", err)
	}
	return out, nil
}

func opsCounts(ctx context.Context, tx pgx.Tx, q string, f OpsFilter) ([]OpsCount, error) {
	rows, err := tx.Query(ctx, q, f.From, f.end(), f.Install)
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

// opsInstalls lists every install (or the filtered one) with its posture and
// its activity in range, most recently seen first.
func opsInstalls(ctx context.Context, tx pgx.Tx, f OpsFilter, now time.Time) ([]OpsInstall, error) {
	rows, err := tx.Query(ctx, `
		SELECT i.install_id, i.tier, i.created_at, i.last_seen_at, i.revoked_at,
		       COALESCE(b.client_version, ''), COALESCE(b.os, ''), COALESCE(b.arch, ''),
		       (SELECT count(*) FROM telemetry_events e
		         WHERE e.install_id = i.install_id AND e.event_ts >= $1 AND e.event_ts < $2),
		       (SELECT count(*) FROM telemetry_batches x
		         WHERE x.install_id = i.install_id AND x.received_at >= $1 AND x.received_at < $2),
		       COALESCE((SELECT `+opsNum("dropped_count")+` FROM telemetry_events e
		         WHERE e.install_id = i.install_id AND e.event = 'batch_meta'
		         ORDER BY e.event_ts DESC, e.seq DESC LIMIT 1), 0)::bigint,
		       COALESCE(m.dropped_rise, 0)::bigint, COALESCE(m.retries, 0)::bigint,
		       COALESCE(left(lm.group_id::text, 8), '')
		  FROM telemetry_installs i
		  LEFT JOIN LATERAL (
		        SELECT client_version, os, arch FROM telemetry_batches
		         WHERE install_id = i.install_id ORDER BY received_at DESC LIMIT 1) b ON true
		  LEFT JOIN LATERAL (
		        SELECT max(`+opsNum("dropped_count")+`) - min(`+opsNum("dropped_count")+`) AS dropped_rise,
		               LEAST(sum(`+opsNum("retry_count")+`), `+opsBigintMax+`) AS retries
		          FROM telemetry_events
		         WHERE install_id = i.install_id AND event = 'batch_meta'
		           AND event_ts >= $1 AND event_ts < $2) m ON true
		  LEFT JOIN telemetry_link_members lm ON lm.install_id = i.install_id
		 WHERE `+opsInstallCond("i.")+`
		 ORDER BY i.last_seen_at DESC, i.install_id`, f.From, f.end(), f.Install)
	if err != nil {
		return nil, fmt.Errorf("installs: %w", err)
	}
	defer rows.Close()
	out := []OpsInstall{}
	for rows.Next() {
		var in OpsInstall
		if err := rows.Scan(&in.InstallID, &in.Tier, &in.CreatedAt, &in.LastSeenAt, &in.RevokedAt,
			&in.ClientVersion, &in.OS, &in.Arch, &in.Events, &in.Batches,
			&in.DroppedLatest, &in.DroppedInRange, &in.RetriesInRange, &in.LinkGroup); err != nil {
			return nil, fmt.Errorf("installs: %w", err)
		}
		switch {
		case in.RevokedAt != nil:
			in.Status = "revoked"
		case now.Sub(in.LastSeenAt) > OpsSilentAfter:
			in.Status = "silent"
		default:
			in.Status = "active"
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// OpsModelRow is prompt_cycle by model and provider.
type OpsModelRow struct {
	Model         string  `json:"model"`
	Provider      string  `json:"provider"`
	Cycles        int64   `json:"cycles"`
	P50Ms         float64 `json:"p50_ms"`
	P95Ms         float64 `json:"p95_ms"`
	AvgInputSize  float64 `json:"avg_input_size"`
	AvgOutputSize float64 `json:"avg_output_size"`
	AvgCachePct   float64 `json:"avg_cache_pct"`
}

// OpsTokenRow is token_use by model tier and role.
type OpsTokenRow struct {
	ModelTier string `json:"model_tier"`
	Role      string `json:"role"`
	Events    int64  `json:"events"`
	TokensIn  int64  `json:"tokens_in"`
	TokensOut int64  `json:"tokens_out"`
	CacheRead int64  `json:"cache_read"`
}

// OpsToolRow is tool_use by tool name.
type OpsToolRow struct {
	Tool   string `json:"tool"`
	Calls  int64  `json:"calls"`
	Events int64  `json:"events"`
}

// OpsAdapterRow is session_start by adapter and launch.
type OpsAdapterRow struct {
	Adapter  string `json:"adapter"`
	Launch   string `json:"launch"`
	Sessions int64  `json:"sessions"`
}

// OpsModels is the Models and tools page.
type OpsModels struct {
	Filter      OpsFilter       `json:"filter"`
	GeneratedAt time.Time       `json:"generated_at"`
	Models      []OpsModelRow   `json:"models"`
	Tokens      []OpsTokenRow   `json:"tokens"`
	Tools       []OpsToolRow    `json:"tools"`
	Adapters    []OpsAdapterRow `json:"adapters"`
}

// OpsTopTools caps the tool list.
const OpsTopTools = 25

// TelemetryModels builds the Models and tools page.
func (s *Store) StaffTelemetryModels(ctx context.Context, f OpsFilter, now time.Time) (OpsModels, error) {
	out := OpsModels{
		Filter: f, GeneratedAt: now.UTC(), Models: []OpsModelRow{}, Tokens: []OpsTokenRow{},
		Tools: []OpsToolRow{}, Adapters: []OpsAdapterRow{},
	}
	where := `event_ts >= $1 AND event_ts < $2 AND ` + opsInstallCond("")
	err := s.readOnlyStaff(ctx, func(tx pgx.Tx) error {
		if err := opsExists(ctx, tx, f.Install); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT COALESCE(fields->>'model', ''), COALESCE(fields->>'provider', ''), count(*),
			       COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY `+opsFloat("end_to_end_duration_ms")+`), 0),
			       COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY `+opsFloat("end_to_end_duration_ms")+`), 0),
			       COALESCE(avg(`+opsFloat("input_size")+`), 0), COALESCE(avg(`+opsFloat("output_size")+`), 0),
			       COALESCE(avg(`+opsFloat("cache_percentage")+`), 0)
			  FROM telemetry_events WHERE event = 'prompt_cycle' AND `+where+`
			 GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2`, f.From, f.end(), f.Install)
		if err != nil {
			return fmt.Errorf("models: %w", err)
		}
		for rows.Next() {
			var m OpsModelRow
			if err := rows.Scan(&m.Model, &m.Provider, &m.Cycles, &m.P50Ms, &m.P95Ms, &m.AvgInputSize, &m.AvgOutputSize, &m.AvgCachePct); err != nil {
				rows.Close()
				return fmt.Errorf("models: %w", err)
			}
			out.Models = append(out.Models, m)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("models: %w", err)
		}
		rows, err = tx.Query(ctx, `
			SELECT tier, role, n, tin, tout, cr FROM (
			  SELECT COALESCE(fields->>'model_tier', '') AS tier, COALESCE(fields->>'role', '') AS role, count(*) AS n,
			         `+opsSum(opsNum("tokens_in"))+` AS tin, `+opsSum(opsNum("tokens_out"))+` AS tout,
			         `+opsSum(opsNum("cache_read"))+` AS cr
			    FROM telemetry_events WHERE event = 'token_use' AND `+where+`
			   GROUP BY 1, 2) t
			 ORDER BY tin::numeric + tout DESC, tier, role`, f.From, f.end(), f.Install)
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
		rows, err = tx.Query(ctx, `
			SELECT COALESCE(fields->>'tool_name', ''), `+opsSum(opsNum("count"))+`, count(*)
			  FROM telemetry_events WHERE event = 'tool_use' AND `+where+`
			 GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT $4`, f.From, f.end(), f.Install, OpsTopTools)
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
		rows, err = tx.Query(ctx, `
			SELECT COALESCE(fields->>'adapter', ''), COALESCE(fields->>'launch', ''), count(*)
			  FROM telemetry_events WHERE event = 'session_start' AND `+where+`
			 GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2`, f.From, f.end(), f.Install)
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
		return out, fmt.Errorf("cloudserver/store.StaffTelemetryModels: %w", err)
	}
	return out, nil
}

// opsExists returns ErrOpsNoInstall when install is set and unknown.
func opsExists(ctx context.Context, tx pgx.Tx, install string) error {
	if install == "" {
		return nil
	}
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM telemetry_installs WHERE install_id = $1)`, install).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrOpsNoInstall
	}
	return nil
}

// OpsErrorRow is error by class and surface.
type OpsErrorRow struct {
	ErrorClass string    `json:"error_class"`
	Surface    string    `json:"surface"`
	Count      int64     `json:"count"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

// OpsErrorDay is one day's errors, in total and by class.
type OpsErrorDay struct {
	Day     string           `json:"day"`
	Total   int64            `json:"total"`
	ByClass map[string]int64 `json:"by_class"`
}

// OpsErrors is the Errors page.
type OpsErrors struct {
	Filter      OpsFilter     `json:"filter"`
	GeneratedAt time.Time     `json:"generated_at"`
	Total       int64         `json:"total"`
	Rows        []OpsErrorRow `json:"rows"`
	Daily       []OpsErrorDay `json:"daily"`
}

// TelemetryErrors builds the Errors page.
func (s *Store) StaffTelemetryErrors(ctx context.Context, f OpsFilter, now time.Time) (OpsErrors, error) {
	out := OpsErrors{Filter: f, GeneratedAt: now.UTC(), Rows: []OpsErrorRow{}, Daily: []OpsErrorDay{}}
	err := s.readOnlyStaff(ctx, func(tx pgx.Tx) error {
		if err := opsExists(ctx, tx, f.Install); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT COALESCE(fields->>'error_class', ''), COALESCE(fields->>'surface', ''), count(*),
			       min(event_ts), max(event_ts)
			  FROM telemetry_events
			 WHERE event = 'error' AND event_ts >= $1 AND event_ts < $2 AND `+opsInstallCond("")+`
			 GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2`, f.From, f.end(), f.Install)
		if err != nil {
			return fmt.Errorf("errors: %w", err)
		}
		for rows.Next() {
			var e OpsErrorRow
			if err := rows.Scan(&e.ErrorClass, &e.Surface, &e.Count, &e.FirstSeen, &e.LastSeen); err != nil {
				rows.Close()
				return fmt.Errorf("errors: %w", err)
			}
			out.Total += e.Count
			out.Rows = append(out.Rows, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("errors: %w", err)
		}
		rows, err = tx.Query(ctx, `
			SELECT to_char(d, 'YYYY-MM-DD'), COALESCE(e.cls, ''), COALESCE(e.n, 0)
			  FROM generate_series($1::timestamptz, $2::timestamptz - interval '1 day', interval '1 day') d
			  LEFT JOIN LATERAL (
			        SELECT COALESCE(fields->>'error_class', '') AS cls, count(*) AS n FROM telemetry_events
			         WHERE event = 'error' AND event_ts >= d AND event_ts < d + interval '1 day'
			           AND `+opsInstallCond("")+`
			         GROUP BY 1) e ON true
			 ORDER BY d, 2`, f.From, f.end(), f.Install)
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
		return out, fmt.Errorf("cloudserver/store.StaffTelemetryErrors: %w", err)
	}
	return out, nil
}

// OpsBatch is one received batch (no content: counts and client posture).
type OpsBatch struct {
	BatchUUID       string    `json:"batch_uuid"`
	ReceivedAt      time.Time `json:"received_at"`
	ContractVersion string    `json:"contract_version"`
	ClientVersion   string    `json:"client_version"`
	OS              string    `json:"os"`
	Arch            string    `json:"arch"`
	EventCount      int       `json:"event_count"`
}

// OpsEvent is one stored event: its closed-vocabulary name and the contract
// fields the server admitted (counters, sizes, timings, labels).
type OpsEvent struct {
	Seq        int64           `json:"seq"`
	Event      string          `json:"event"`
	EventTS    time.Time       `json:"event_ts"`
	ReceivedAt time.Time       `json:"received_at"`
	Fields     json.RawMessage `json:"fields"`
}

// OpsLinkMember is a member of the install's link group.
type OpsLinkMember struct {
	InstallID  string    `json:"install_id"`
	JoinedAt   time.Time `json:"joined_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// OpsLinkGroup is the install's link group (no code; only its hash exists).
type OpsLinkGroup struct {
	Group     string          `json:"group"` // first 8 hex of the group id
	CreatedAt time.Time       `json:"created_at"`
	CodeSetAt time.Time       `json:"code_set_at"`
	Members   []OpsLinkMember `json:"members"`
}

// OpsPage is a page request and its totals.
type OpsPage struct {
	Page    int   `json:"page"`
	PerPage int   `json:"per_page"`
	Total   int64 `json:"total"`
}

// OpsInstallPage is the per-install page's own part (its overview, models
// and errors come from the other functions with Filter.Install set).
type OpsInstallPage struct {
	Filter      OpsFilter     `json:"filter"`
	GeneratedAt time.Time     `json:"generated_at"`
	Install     OpsInstall    `json:"install"`
	LinkGroup   *OpsLinkGroup `json:"link_group"`
	Batches     []OpsBatch    `json:"batches"`
	BatchesPage OpsPage       `json:"batches_page"`
	EventFilter string        `json:"event_filter"`
	Events      []OpsEvent    `json:"events"`
	EventsPage  OpsPage       `json:"events_page"`
}

// OpsPageMax caps a page size.
const OpsPageMax = 200

// OpsInstallOpts pages the install page's lists.
type OpsInstallOpts struct {
	BatchPage, BatchPerPage int
	EventPage, EventPerPage int
	Event                   string // "" = every event name
}

func (o *OpsInstallOpts) norm() {
	clamp := func(v *int, def int) {
		if *v <= 0 {
			*v = def
		}
		if *v > OpsPageMax {
			*v = OpsPageMax
		}
	}
	clamp(&o.BatchPerPage, 25)
	clamp(&o.EventPerPage, 50)
	if o.BatchPage <= 0 {
		o.BatchPage = 1
	}
	if o.EventPage <= 0 {
		o.EventPage = 1
	}
}

// TelemetryInstall builds the per-install page: posture, link group, batches
// and events in range, newest first, paged.
func (s *Store) StaffTelemetryInstall(ctx context.Context, f OpsFilter, o OpsInstallOpts, now time.Time) (OpsInstallPage, error) {
	o.norm()
	out := OpsInstallPage{
		Filter: f, GeneratedAt: now.UTC(), Batches: []OpsBatch{}, Events: []OpsEvent{},
		EventFilter: o.Event,
		BatchesPage: OpsPage{Page: o.BatchPage, PerPage: o.BatchPerPage},
		EventsPage:  OpsPage{Page: o.EventPage, PerPage: o.EventPerPage},
	}
	if f.Install == "" {
		return out, fmt.Errorf("cloudserver/store.StaffTelemetryInstall: %w: install required", ErrOpsFilter)
	}
	err := s.readOnlyStaff(ctx, func(tx pgx.Tx) error {
		ins, err := opsInstalls(ctx, tx, f, now)
		if err != nil {
			return err
		}
		if len(ins) == 0 {
			return ErrOpsNoInstall
		}
		out.Install = ins[0]
		var gid string
		var g OpsLinkGroup
		err = tx.QueryRow(ctx, `
			SELECT g.group_id::text, g.created_at, g.code_set_at FROM telemetry_link_members m
			  JOIN telemetry_link_groups g USING (group_id) WHERE m.install_id = $1`, f.Install).
			Scan(&gid, &g.CreatedAt, &g.CodeSetAt)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return fmt.Errorf("link group: %w", err)
		default:
			g.Group = gid[:8]
			g.Members = []OpsLinkMember{}
			rows, err := tx.Query(ctx, `
				SELECT m.install_id, m.joined_at, i.last_seen_at FROM telemetry_link_members m
				  JOIN telemetry_installs i USING (install_id)
				 WHERE m.group_id = $1::uuid ORDER BY m.joined_at, m.install_id`, gid)
			if err != nil {
				return fmt.Errorf("link members: %w", err)
			}
			for rows.Next() {
				var m OpsLinkMember
				if err := rows.Scan(&m.InstallID, &m.JoinedAt, &m.LastSeenAt); err != nil {
					rows.Close()
					return fmt.Errorf("link members: %w", err)
				}
				g.Members = append(g.Members, m)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return fmt.Errorf("link members: %w", err)
			}
			out.LinkGroup = &g
		}
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM telemetry_batches WHERE install_id = $3 AND received_at >= $1 AND received_at < $2`,
			f.From, f.end(), f.Install).Scan(&out.BatchesPage.Total); err != nil {
			return fmt.Errorf("batches: %w", err)
		}
		rows, err := tx.Query(ctx, `
			SELECT batch_uuid::text, received_at, contract_version, client_version, os, arch, event_count
			  FROM telemetry_batches WHERE install_id = $3 AND received_at >= $1 AND received_at < $2
			 ORDER BY received_at DESC, batch_uuid LIMIT $4 OFFSET $5`,
			f.From, f.end(), f.Install, o.BatchPerPage, (o.BatchPage-1)*o.BatchPerPage)
		if err != nil {
			return fmt.Errorf("batches: %w", err)
		}
		for rows.Next() {
			var b OpsBatch
			if err := rows.Scan(&b.BatchUUID, &b.ReceivedAt, &b.ContractVersion, &b.ClientVersion, &b.OS, &b.Arch, &b.EventCount); err != nil {
				rows.Close()
				return fmt.Errorf("batches: %w", err)
			}
			out.Batches = append(out.Batches, b)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("batches: %w", err)
		}
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM telemetry_events
			 WHERE install_id = $3 AND event_ts >= $1 AND event_ts < $2 AND ($4 = '' OR event = $4)`,
			f.From, f.end(), f.Install, o.Event).Scan(&out.EventsPage.Total); err != nil {
			return fmt.Errorf("events: %w", err)
		}
		rows, err = tx.Query(ctx, `
			SELECT seq, event, event_ts, received_at, fields FROM telemetry_events
			 WHERE install_id = $3 AND event_ts >= $1 AND event_ts < $2 AND ($4 = '' OR event = $4)
			 ORDER BY event_ts DESC, seq DESC LIMIT $5 OFFSET $6`,
			f.From, f.end(), f.Install, o.Event, o.EventPerPage, (o.EventPage-1)*o.EventPerPage)
		if err != nil {
			return fmt.Errorf("events: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var e OpsEvent
			if err := rows.Scan(&e.Seq, &e.Event, &e.EventTS, &e.ReceivedAt, &e.Fields); err != nil {
				return fmt.Errorf("events: %w", err)
			}
			out.Events = append(out.Events, e)
		}
		return rows.Err()
	})
	if err != nil {
		return out, fmt.Errorf("cloudserver/store.StaffTelemetryInstall: %w", err)
	}
	return out, nil
}
