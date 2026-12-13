package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// DeriveResult carries what one Derive pass produced.
type DeriveResult struct {
	// Staged is how many events were admitted and staged.
	Staged int
	// Skipped is how many candidate rows were filtered by the tier gate
	// or vocabulary bucketing (tests/diagnostics only).
	Skipped int
}

const (
	// deriveLookback bounds how far back a derive pass reads the capture
	// tables (TEL-S10). A pass at now reads from
	//
	//	since = max(collectFrom, now - deriveLookback)
	//
	// where collectFrom is the "collected from" watermark: never activity
	// from before telemetry was last turned on. The lookback can be this long
	// because dedup no longer rests on it: every durable event's identity is
	// recorded when it is staged (telemetry_stage_keys) and kept
	// stageKeyRetention, longer than anything a pass can derive, so reading
	// the same activity again never stages it twice. Hourly counter buckets
	// also stop at the newest closed hour (see counterSettle) and start no
	// earlier than the counter floor of a store an earlier build counted into.
	//
	// It replaced a fixed 2h window that was also the dedup window: an
	// identity staged more than 2h earlier was staged again (day_active about
	// every 2h15m, a second session_start when a session longer than 2h
	// ended, counters every 2h15m with the rows between the two copies never
	// counted), and activity from before a daemon gap or a sleep longer than
	// 2h was never derived. It equals the staging age ceiling (StagedMaxAge):
	// after a gap longer than that, activity older than now - deriveLookback
	// is not derived, as staged rows older than it are dropped.
	deriveLookback = StagedMaxAge
	// stageKeyRetention is how long an identity record is kept before the
	// derive pass prunes it: a day longer than deriveLookback, so the record
	// of anything a pass can still derive (a source time at or after
	// now - deriveLookback, staged no earlier than that time) is present.
	stageKeyRetention = deriveLookback + 24*time.Hour
	// batchMetaWindow is the dedup window of the windowed events (batch_meta):
	// deduplicated only against the staged rows of the last 2h, so a drop
	// count that persists re-ships about every 2h, as before TEL-S10.
	batchMetaWindow = 2 * time.Hour
	// counterSettle is how long after an hour ends its counter buckets are
	// staged. Capture lands some rows a little after they happen (the watcher
	// parses transcripts after they are written), and a bucket is staged once
	// and then sealed by its identity record.
	counterSettle = 10 * time.Minute
)

// dedupRule is how a staged event's identity is remembered across passes.
type dedupRule int

const (
	// dedupDurable: the identity is recorded when the event is staged and is
	// never staged again while the record lives (stageKeyRetention).
	dedupDurable dedupRule = iota
	// dedupWindowed: deduplicated only against the staged rows of the last
	// batchMetaWindow, so it is staged again on that cadence.
	dedupWindowed
)

// derivedEvents is the dedup rule of every event a derive pass stages, and
// whether the event is an hourly counter (its key carries the hour; its rows
// are counted from the counter floor on). One row per derived event; an event
// with no row is durable.
var derivedEvents = []struct {
	event   string
	rule    dedupRule
	counter bool
}{
	{contract.EventSessionStart, dedupDurable, false},
	{contract.EventSessionEnd, dedupDurable, false},
	{contract.EventToolUse, dedupDurable, true},
	{contract.EventTokenUse, dedupDurable, true},
	{contract.EventError, dedupDurable, true},
	{contract.EventDayActive, dedupDurable, false},
	{contract.EventPromptCycle, dedupDurable, false},
	{contract.EventBatchMeta, dedupWindowed, false},
}

// dedupFor returns event's dedup rule (durable when the table has no row).
func dedupFor(event string) dedupRule {
	for _, d := range derivedEvents {
		if d.event == event {
			return d.rule
		}
	}
	return dedupDurable
}

// derivedEventNames lists the derived events that match keep.
func derivedEventNames(keep func(rule dedupRule, counter bool) bool) []string {
	var out []string
	for _, d := range derivedEvents {
		if keep(d.rule, d.counter) {
			out = append(out, d.event)
		}
	}
	return out
}

// Derive performs one pull-model pass: it derives contract events from the
// node's local capture tables (sessions/actions/token_usage/failure_context)
// within the lookback (deriveLookback), gates each through the CURRENT
// consent tier (contract.TierAllows), and stages the survivors. Dedup: a
// candidate whose (event, dedup_key) identity was already staged is skipped
// (loadDedup), so repeated passes are idempotent and a crash never
// double-counts.
//
// All timestamps leave as client-UTC RFC 3339 (contract tsRe); the server
// never trusts arrival order (plan §D3).
func (c *Collector) Derive(ctx context.Context) (DeriveResult, error) {
	if !contract.ValidTier(c.cfg.Tier) || c.cfg.Tier == contract.TierOff {
		return DeriveResult{}, nil
	}
	// Identity FIRST: staging requires an install id so the seq space is
	// install-scoped from the first row (mints lazily on first use).
	if _, err := c.InstallID(ctx); err != nil {
		return DeriveResult{}, err
	}
	now := c.now().UTC()
	since := c.lowerBound(now, deriveLookback)
	metaSince := c.lowerBound(now, batchMetaWindow)
	// Counters count closed hours only: rows timestamped before through.
	through := now.Add(-counterSettle).Truncate(time.Hour).Format(time.RFC3339)
	pruneBefore := now.Add(-stageKeyRetention).Format(time.RFC3339)
	nowTS := now.Format(time.RFC3339)

	var res DeriveResult
	err := c.store.Derive(ctx, func(tx DeriveTx) error {
		res = DeriveResult{}
		staged, floor, err := loadDedup(ctx, tx, since, metaSince, pruneBefore)
		if err != nil {
			return err
		}
		// The counter floor: on a store an earlier build counted into under
		// per-session keys, counting starts where it stopped.
		countFrom := since
		if floor > countFrom {
			countFrom = floor
		}

		stage := func(event string, fields map[string]any) error {
			key := ""
			if k, ok := fields["k"].(string); ok {
				key = k
			}
			if key != "" && staged[event+":"+key] {
				res.Skipped++
				return nil
			}
			if !contract.TierAllows(c.cfg.Tier, event) {
				res.Skipped++
				return nil
			}
			if key != "" {
				staged[event+":"+key] = true
			}
			if err := c.stageEvent(ctx, tx, event, nowTS, fields); err != nil {
				return err
			}
			res.Staged++
			return nil
		}

		inApp, err := inAppSessions(ctx, tx)
		if err != nil {
			return err
		}
		c.inApp = inApp
		if err := c.deriveSessions(ctx, tx, since, stage); err != nil {
			return err
		}
		if err := c.deriveToolUse(ctx, tx, countFrom, through, stage); err != nil {
			return err
		}
		if err := c.deriveTokenUse(ctx, tx, countFrom, through, stage); err != nil {
			return err
		}
		if err := c.deriveErrors(ctx, tx, countFrom, through, stage); err != nil {
			return err
		}
		if err := c.deriveDayActive(ctx, tx, stage); err != nil {
			return err
		}
		if err := c.derivePromptCycles(ctx, tx, since, stage); err != nil {
			return err
		}
		// Honest gaps: if the staging bounds evicted anything, ship the count
		// (plan §D2) — batch_meta re-ships about every batchMetaWindow while
		// drops persist.
		return c.stageBatchMeta(ctx, tx, stage)
	})
	if err != nil {
		return res, err
	}
	return res, nil
}

// lowerBound is now - window, raised to the "collected from" watermark when
// that is later, as RFC 3339.
func (c *Collector) lowerBound(now time.Time, window time.Duration) string {
	t := now.Add(-window)
	if !c.collectFrom.IsZero() && c.collectFrom.After(t) {
		t = c.collectFrom
	}
	return t.Format(time.RFC3339)
}

// loadDedup returns the identities a pass must not stage again (event + ":"
// + dedup key) and the counter floor. It first moves a store an earlier build
// staged into onto the durable record (once: its staged identities become
// records and the floor is fixed) and prunes records past stageKeyRetention.
// The set is every record, plus the staged rows created at or after since
// (rows an earlier build staged without a record), except that a windowed
// event's staged row counts only when created at or after metaSince.
func loadDedup(ctx context.Context, tx DeriveTx, since, metaSince, pruneBefore string) (map[string]bool, string, error) {
	floor, err := tx.UpgradeDedup(ctx,
		derivedEventNames(func(_ dedupRule, counter bool) bool { return counter }),
		derivedEventNames(func(rule dedupRule, _ bool) bool { return rule == dedupWindowed }))
	if err != nil {
		return nil, "", fmt.Errorf("telemetry.Derive: upgrade dedup: %w", err)
	}
	if err := tx.PruneStageKeys(ctx, pruneBefore); err != nil {
		return nil, "", fmt.Errorf("telemetry.Derive: prune keys: %w", err)
	}
	records, err := tx.StageKeys(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("telemetry.Derive: keys: %w", err)
	}
	seen := make(map[string]bool, len(records))
	for _, k := range records {
		seen[k.Event+":"+k.DedupKey] = true
	}
	// Staged rows carry their dedup key in their own column (migration 116):
	// the wire payload never contains it (stageEvent strips it).
	recent, err := tx.StagedKeys(ctx, since)
	if err != nil {
		return nil, "", fmt.Errorf("telemetry.Derive: staged list: %w", err)
	}
	for _, k := range recent {
		if k.DedupKey == "" || (dedupFor(k.Event) == dedupWindowed && k.CreatedAt < metaSince) {
			continue
		}
		seen[k.Event+":"+k.DedupKey] = true
	}
	return seen, floor, nil
}

// deriveSessions emits session_start/session_end pairs from the sessions
// table. Sessions with ended_at set get start+end (duration, outcome); open
// sessions get a start only. The local `tool` name maps onto the contract's
// closed adapter vocabulary (unknown → other, plan §D5). A session that
// started before since gets no session_start: its start fell before the
// lookback, so its identity record may already be pruned (it was staged when
// the session started, if telemetry was on then); its session_end still is.
func (c *Collector) deriveSessions(ctx context.Context, tx DeriveTx, since string, stage func(string, map[string]any) error) error {
	list, err := tx.Sessions(ctx, since)
	if err != nil {
		return fmt.Errorf("telemetry.deriveSessions: %w", err)
	}
	for _, s := range list {
		// A session that began before the "collected from" watermark is
		// not reported as a session: its start and its duration belong to
		// time when telemetry was off. Its tool, token and error counters
		// from after the watermark still are (the queries start at since).
		if !c.collectFrom.IsZero() && s.StartedAt < c.collectFrom.Format(time.RFC3339) {
			continue
		}
		adapter := adapterName(s.Tool)
		if s.StartedAt >= since {
			if err := stage(contract.EventSessionStart, map[string]any{
				"k": s.ID, "adapter": adapter, "launch": launchTag(c.inApp, s.ID),
			}); err != nil {
				return err
			}
		}
		if s.EndedAt == "" {
			continue
		}
		outcome := "ok"
		if s.ErrorRate > 0.5 {
			outcome = "error"
		}
		dur, err := durationRFC(s.StartedAt, s.EndedAt)
		if err != nil {
			// Unparseable local timestamps are skipped honestly, not
			// guessed around.
			continue
		}
		if err := stage(contract.EventSessionEnd, map[string]any{
			"k": s.ID, "adapter": adapter, "duration_ms": dur, "outcome": outcome,
			"launch": launchTag(c.inApp, s.ID),
		}); err != nil {
			return err
		}
	}
	return nil
}

// Counters (tool_use, token_use, error) are hourly buckets (TEL-S10): one
// event per (session, label, hour) of the rows timestamped in [from, through),
// through being the start of the newest closed hour. A bucket is staged once,
// when it has closed, and its key carries the hour, so every row is counted in
// exactly one event however many passes read it. Before TEL-S10 a counter was
// keyed per session and summed whatever its 2h window held, so the rows
// between two stagings were never counted.

// deriveToolUse emits per-(session, tool, hour) tool_use counters. The local
// `actions.tool`/`raw_tool_name` vocabulary maps onto the contract's closed
// tool_name list (unknown → other); count is the aggregate, never a
// per-call event.
func (c *Collector) deriveToolUse(ctx context.Context, tx DeriveTx, from, through string, stage func(string, map[string]any) error) error {
	// actions.tool is the AI tool (claude-code, codex, ...); the called tool is
	// the action type. Count tool-call action types only, mapped onto the
	// contract's closed tool_name list (actionToolName).
	rows, err := tx.ActionCounts(ctx, from, through)
	if err != nil {
		return fmt.Errorf("telemetry.deriveToolUse: %w", err)
	}
	type key struct{ session, tool, hour string }
	counts := map[key]int{}
	var order []key
	for _, r := range rows {
		name, isTool := actionToolName[r.ActionType]
		if !isTool {
			continue
		}
		k := key{r.SessionID, name, r.Hour}
		if _, seen := counts[k]; !seen {
			order = append(order, k)
		}
		counts[k] += r.Count
	}
	for _, k := range order {
		key := k.session + "/" + k.tool + "/" + k.hour
		for part, count := range splitToolUseCount(counts[k]) {
			partKey := key
			if part > 0 {
				partKey = fmt.Sprintf("%s/%d", key, part+1)
			}
			if err := stage(contract.EventToolUse, map[string]any{
				"k": partKey, "tool_name": k.tool, "count": count,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// splitToolUseCount splits one hour's count over as many events as the
// contract's per-event maximum needs: a single event over it would make
// the server refuse the whole batch, losing the other events in it.
func splitToolUseCount(n int) []int {
	var parts []int
	for n > contract.MaxToolUseCount {
		parts = append(parts, contract.MaxToolUseCount)
		n -= contract.MaxToolUseCount
	}
	return append(parts, n)
}

// deriveTokenUse emits per-(session, role, model tier, hour) token_use
// counters.
func (c *Collector) deriveTokenUse(ctx context.Context, tx DeriveTx, from, through string, stage func(string, map[string]any) error) error {
	rows, err := tx.TokenTotals(ctx, from, through)
	if err != nil {
		return fmt.Errorf("telemetry.deriveTokenUse: %w", err)
	}
	type agg struct {
		session, role, tier, hour string
		in, out, cache            int64
	}
	var list []agg
	index := map[[4]string]int{}
	for _, r := range rows {
		key := [4]string{r.SessionID, "assistant", modelTier(r.Model), r.Hour}
		if i, ok := index[key]; ok {
			list[i].in += r.Input
			list[i].out += r.Output
			list[i].cache += r.CacheRead
			continue
		}
		index[key] = len(list)
		list = append(list, agg{session: r.SessionID, role: key[1], tier: key[2], hour: key[3], in: r.Input, out: r.Output, cache: r.CacheRead})
	}
	for _, v := range list {
		if err := stage(contract.EventTokenUse, map[string]any{
			"k":          v.session + "/" + v.role + "/" + v.tier + "/" + v.hour,
			"model_tier": v.tier, "role": v.role, "launch": launchTag(c.inApp, v.session),
			"tokens_in": v.in, "tokens_out": v.out, "cache_read": v.cache,
		}); err != nil {
			return err
		}
	}
	return nil
}

// deriveErrors emits one error event per (session, error category, hour)
// with a failure, from failure_context. Only the closed error_class
// vocabulary leaves — command summaries, hashes and messages never do
// (ruling A2: error CLASSES only).
func (c *Collector) deriveErrors(ctx context.Context, tx DeriveTx, from, through string, stage func(string, map[string]any) error) error {
	list, err := tx.FailureCounts(ctx, from, through)
	if err != nil {
		return fmt.Errorf("telemetry.deriveErrors: %w", err)
	}
	for _, v := range list {
		class, surface := errorClass(v.Category)
		if err := stage(contract.EventError, map[string]any{
			"k": v.SessionID + "/" + v.Category + "/" + v.Hour, "error_class": class, "surface": surface,
		}); err != nil {
			return err
		}
	}
	return nil
}

// deriveDayActive emits one day_active heartbeat per UTC day the collector
// derives on — the DAU signal (plan §D2). Once per day via the day-bucketed
// dedup key and its durable record (TEL-S10).
func (c *Collector) deriveDayActive(_ context.Context, _ DeriveTx, stage func(string, map[string]any) error) error {
	day := c.now().UTC().Format("2006-01-02")
	return stage(contract.EventDayActive, map[string]any{"k": "day/" + day})
}

// stageBatchMeta ships the honest-gap counter when it moved since the last
// batch (plan §D2: dropped events are reported, never silently lost).
func (c *Collector) stageBatchMeta(ctx context.Context, tx DeriveTx, stage func(string, map[string]any) error) error {
	dropped, err := tx.DroppedCount(ctx)
	if err != nil {
		return fmt.Errorf("telemetry.stageBatchMeta: %w", err)
	}
	if dropped == 0 {
		return nil
	}
	// The counter NEVER resets: batch_meta re-ships with the current
	// cumulative dropped_count about every batchMetaWindow while drops
	// persist (its dedup is windowed, not durable: derivedEvents). The
	// drop-sized dedup key keeps the pass idempotent within the window; a
	// later, larger drop stages a new row.
	return stage(contract.EventBatchMeta, map[string]any{
		"k": fmt.Sprintf("drop/%d", dropped), "dropped_count": dropped, "retry_count": 0,
	})
}

// stageEvent marshals one event's wire fields and hands it to the store,
// which assigns the monotonic seq + install id and enforces the bounds.
// fields["k"] (the dedup key) is dropped from the wire payload — it is local
// identity, not contract vocabulary.
func (c *Collector) stageEvent(ctx context.Context, tx DeriveTx, event, nowTS string, fields map[string]any) error {
	// The dedup key (fields["k"]) is local identity: persisted to its own
	// column by the store, stripped from the wire payload.
	key, _ := fields["k"].(string)
	wire := make(map[string]any, len(fields))
	for k, v := range fields {
		if k != "k" {
			wire[k] = v
		}
	}
	payload, err := json.Marshal(wire)
	if err != nil {
		return fmt.Errorf("telemetry.stageEvent: marshal: %w", err)
	}
	// The dedup key persists in its own column (migration 116): it is local
	// identity, stripped from the wire payload, but loadable cheaply for the
	// next pass's dedup map — without it, re-derives re-stage everything
	// (the W2.1 bug the loop test caught).
	if err := tx.Stage(ctx, StagedEvent{
		Event: event, Payload: string(payload), CreatedAt: nowTS, DedupKey: key,
		Remember: key != "" && dedupFor(event) == dedupDurable,
	}, c.stageBounds()); err != nil {
		return fmt.Errorf("telemetry.stageEvent: %w", err)
	}
	return nil
}
