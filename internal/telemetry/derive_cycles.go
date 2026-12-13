package telemetry

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// Prompt cycles (contract event prompt_cycle; telemetry plan Steps 5.7, 5.6): a
// cycle runs from a prompt to the last model activity before the session's
// next prompt, and is reported as up to two segments sharing a turn_id: the
// trigger (user_prompt, or system_nudge when the local classifier recognizes
// harness-injected text) and the tool_call remainder. Sourced from the transcript-derived tables every
// adapter fills (actions.user_prompt, token_usage), so it works with or
// without the proxy. Content-free: only the model/provider FAMILY, token
// sizes, the cache share, the end-to-end time and the segment TAG leave; the
// prompt text is read locally only to classify it.

const (
	// promptDedupGap collapses the same prompt recorded twice (hook and
	// transcript) a moment apart into one cycle start.
	promptDedupGap = 2 * time.Second
	// cycleQuiet: the last cycle of a session counts as complete once the
	// session has been quiet this long; earlier it may still be running.
	cycleQuiet = 10 * time.Minute
)

type cyclePrompt struct {
	id      int64
	ts      time.Time
	segment string // user_prompt | system_nudge (classified locally)
}

type cycleTokens struct {
	ts                         time.Time
	model                      string
	in, out, cacheRead, create int64
}

// derivePromptCycles stages one prompt_cycle per completed cycle whose prompt
// falls in the lookback (Derive's since). The dedup key is the prompt action's
// id and segment index.
func (c *Collector) derivePromptCycles(ctx context.Context, tx DeriveTx, since string, stage func(string, map[string]any) error) error {
	if !contract.TierAllows(c.cfg.Tier, contract.EventPromptCycle) {
		return nil
	}
	rules := c.cfg.Nudge
	if len(rules.MarkupTags) == 0 && len(rules.Prefixes) == 0 && len(rules.TextHashes) == 0 {
		rules = DefaultNudgeRules()
	}
	// The prompt text is read only to classify it here (Step 5.6); it is
	// never staged, logged or returned.
	rows, err := tx.Prompts(ctx, since)
	if err != nil {
		return fmt.Errorf("telemetry.derivePromptCycles: prompts: %w", err)
	}
	prompts := map[string][]cyclePrompt{}
	for _, r := range rows {
		t, ok := parseTS(r.Timestamp)
		if r.SessionID == "" || !ok {
			continue
		}
		prompts[r.SessionID] = append(prompts[r.SessionID], cyclePrompt{id: r.ID, ts: t, segment: rules.Classify(r.Text)})
	}
	// Order by parsed time, not by the stored string: adapters mix
	// fractional and whole-second timestamps, and "…00.700Z" sorts before
	// "…00Z" as text. Then collapse the same prompt recorded twice.
	for sid, list := range prompts {
		sort.SliceStable(list, func(i, j int) bool { return list[i].ts.Before(list[j].ts) })
		kept := list[:0]
		for _, p := range list {
			if n := len(kept); n > 0 && p.ts.Sub(kept[n-1].ts) < promptDedupGap {
				continue
			}
			kept = append(kept, p)
		}
		prompts[sid] = kept
	}

	sessions := make([]string, 0, len(prompts))
	for sid := range prompts {
		sessions = append(sessions, sid)
	}
	sort.Strings(sessions)
	if len(sessions) == 0 {
		return nil
	}
	key, err := turnKey(ctx, tx)
	if err != nil {
		return err
	}
	now := c.now().UTC()
	for _, sid := range sessions {
		if err := c.stageSessionCycles(ctx, tx, sid, prompts[sid], now, key, stage); err != nil {
			return err
		}
	}
	return nil
}

// turnKey returns this install's turn key, minting one on first use. A reset
// install id clears it (Store.ReplaceInstallID), so the new identity starts a
// new turn id sequence.
func turnKey(ctx context.Context, tx DeriveTx) ([]byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("telemetry.derivePromptCycles: mint turn key: %w", err)
	}
	stored, err := tx.TurnKey(ctx, hex.EncodeToString(raw[:]))
	if err != nil {
		return nil, fmt.Errorf("telemetry.derivePromptCycles: turn key: %w", err)
	}
	key, err := hex.DecodeString(stored)
	if err != nil || len(key) == 0 {
		return nil, fmt.Errorf("telemetry.derivePromptCycles: stored turn key is not hex")
	}
	return key, nil
}

// turnID is the prompt_cycle turn_id of the prompt action id: a keyed hash
// under the install's turn key, so the wire never carries the local,
// monotonic action id, and the turn ids of a reset install id share nothing
// with the old one's (v1.49.2 review S5). It ties the segments of one cycle.
func turnID(key []byte, id int64) string {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(strconv.FormatInt(id, 10)))
	return "c" + hex.EncodeToString(m.Sum(nil)[:8])
}

func (c *Collector) stageSessionCycles(ctx context.Context, tx DeriveTx, sid string, ps []cyclePrompt, now time.Time, key []byte, stage func(string, map[string]any) error) error {
	first := ps[0].ts.Format(time.RFC3339Nano)
	toks, err := sessionTokens(ctx, tx, sid, first)
	if err != nil {
		return err
	}
	lastActivity, err := sessionLastActivity(ctx, tx, sid, first)
	if err != nil {
		return err
	}
	for i, p := range ps {
		var bound time.Time
		if i+1 < len(ps) {
			bound = ps[i+1].ts
		} else {
			// Last cycle: complete only once the session has gone quiet.
			if now.Sub(lastActivity) < cycleQuiet {
				continue
			}
			bound = now
		}
		segs := cycleSegments(p.ts, bound, toks, p.segment)
		turn := turnID(key, p.id)
		for i, f := range segs {
			f["turn_id"] = turn
			f["k"] = fmt.Sprintf("cycle/%d/%d", p.id, i)
			if err := stage(contract.EventPromptCycle, f); err != nil {
				return err
			}
		}
	}
	return nil
}

// cycleSegments splits the cycle [start, bound) into its segments (Step 5.6):
// the TRIGGER segment (the prompt's own tag, user_prompt or system_nudge) runs
// from the prompt to the first model response; the TOOL_CALL segment covers
// every later model call in the cycle (the ones tool results drive), from the
// first response to the last. Summing a cycle's segments (same turn_id) gives
// its full end-to-end time. No model activity: no segments.
func cycleSegments(start, bound time.Time, toks []cycleTokens, trigger string) []map[string]any {
	var in []cycleTokens
	for _, t := range toks {
		if !t.ts.Before(start) && t.ts.Before(bound) {
			in = append(in, t)
		}
	}
	if len(in) == 0 {
		return nil
	}
	sort.SliceStable(in, func(i, j int) bool { return in[i].ts.Before(in[j].ts) })
	first := in[0]
	out := []map[string]any{segmentFields(in[:1], start, first.ts, trigger)}
	if len(in) > 1 {
		out = append(out, segmentFields(in[1:], first.ts, in[len(in)-1].ts, SegmentToolCall))
	}
	return out
}

// segmentFields summarizes one segment's token rows. The model is the one
// with the most output tokens in the segment.
func segmentFields(rows []cycleTokens, from, to time.Time, segment string) map[string]any {
	var in, out, cacheRead, create int64
	byModel := map[string]int64{}
	for _, t := range rows {
		in += t.in
		out += t.out
		cacheRead += t.cacheRead
		create += t.create
		byModel[t.model] += t.out + 1 // +1: a model with zero output still counts
	}
	model, best := "", int64(-1)
	for m, n := range byModel {
		if n > best || (n == best && m < model) {
			model, best = m, n
		}
	}
	inputSize := in + cacheRead + create
	cachePct := 0
	if inputSize > 0 {
		cachePct = int(math.Round(float64(cacheRead) * 100 / float64(inputSize)))
	}
	family := modelFamily(model)
	return map[string]any{
		"model":                  family,
		"provider":               family,
		"input_size":             inputSize,
		"output_size":            out,
		"cache_percentage":       cachePct,
		"end_to_end_duration_ms": to.Sub(from).Milliseconds(),
		"segment":                segment,
	}
}

func sessionTokens(ctx context.Context, tx DeriveTx, sid, since string) ([]cycleTokens, error) {
	rows, err := tx.SessionTokens(ctx, sid, since)
	if err != nil {
		return nil, fmt.Errorf("telemetry.derivePromptCycles: tokens: %w", err)
	}
	var out []cycleTokens
	for _, r := range rows {
		t := cycleTokens{
			model: r.Model, in: r.Input, out: r.Output,
			cacheRead: r.CacheRead, create: r.CacheCreation,
		}
		var ok bool
		if t.ts, ok = parseTS(r.Timestamp); ok {
			out = append(out, t)
		}
	}
	return out, nil
}

// sessionLastActivity is the newest action or token row of the session.
func sessionLastActivity(ctx context.Context, tx DeriveTx, sid, since string) (time.Time, error) {
	a, b, err := tx.SessionLastActivity(ctx, sid, since)
	if err != nil {
		return time.Time{}, fmt.Errorf("telemetry.derivePromptCycles: last activity: %w", err)
	}
	ta, _ := parseTS(a)
	tb, _ := parseTS(b)
	if tb.After(ta) {
		return tb, nil
	}
	return ta, nil
}

// modelFamily maps a model id onto the contract's closed model/provider
// family vocabulary; anything unrecognized is "other".
func modelFamily(model string) string {
	m := strings.ToLower(model)
	switch {
	case strings.Contains(m, "claude"), strings.HasPrefix(m, "anthropic"):
		return "anthropic"
	case strings.Contains(m, "gemini"), strings.HasPrefix(m, "google"):
		return "google"
	case strings.Contains(m, "codex"):
		return "codex"
	case strings.HasPrefix(m, "gpt"), strings.HasPrefix(m, "openai"), strings.HasPrefix(m, "o1"),
		strings.HasPrefix(m, "o3"), strings.HasPrefix(m, "o4"):
		return "openai"
	default:
		return "other"
	}
}

// parseTS reads the RFC 3339 timestamps adapters write (with or without
// fractional seconds).
func parseTS(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}
