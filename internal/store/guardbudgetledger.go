package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/marmutapp/superbased-observer/internal/ledgerofrecord"
)

// GuardBudgetGatewaySplit is the part of the node's daily and monthly spend
// the ledger-of-record rule assigns to the org's AI gateway
// (internal/ledgerofrecord, AI gateway lane W2-LEDGER, gap row A23): proxy
// rows stamped gateway authority, which the gateway's reservation ledger
// already holds. Only the daily and monthly windows have a gateway twin
// (ledgerofrecord.GatewayWindowFor); the session and weekly windows keep
// counting every row.
type GuardBudgetGatewaySplit struct {
	DailyUSD      float64
	MonthlyUSD    float64
	DailyTokens   int64
	MonthlyTokens int64
	// *After* are the gateway rows stamped after the read's
	// GatewayFigureCutoff: the gateway figure the caller composes with cannot
	// contain them yet, so ledgerofrecord.ComposeNode adds them back.
	DailyAfterUSD      float64
	MonthlyAfterUSD    float64
	DailyAfterTokens   int64
	MonthlyAfterTokens int64
	// Unclassified* are the transcript rows with no path fact (ledger rule 4):
	// counted by the node, reported so the conservative double count they can
	// cause against a gateway figure is visible.
	UnclassifiedDailyUSD   float64
	UnclassifiedMonthlyUSD float64
}

// add files one priced row by the rule. dayStamp / monthStamp are the window
// starts; cutoffStamp is "" when the read named no figure cutoff.
func (g *GuardBudgetGatewaySplit) add(r guardBudgetSpendRow, usd float64, dayStamp, monthStamp, cutoffStamp string) {
	path := ledgerofrecord.ClassifyTurn(r.source == 0, r.route, r.authority)
	inDay, inMonth := r.orderedAt >= dayStamp, r.orderedAt >= monthStamp
	switch path {
	case ledgerofrecord.PathUnknown:
		if inDay {
			g.UnclassifiedDailyUSD += usd
		}
		if inMonth {
			g.UnclassifiedMonthlyUSD += usd
		}
		return
	case ledgerofrecord.PathGateway:
	default:
		return
	}
	tokens := guardBudgetRowTokens(r)
	after := cutoffStamp != "" && r.orderedAt > cutoffStamp
	if inDay {
		g.DailyUSD += usd
		g.DailyTokens += tokens
		if after {
			g.DailyAfterUSD += usd
			g.DailyAfterTokens += tokens
		}
	}
	if inMonth {
		g.MonthlyUSD += usd
		g.MonthlyTokens += tokens
		if after {
			g.MonthlyAfterUSD += usd
			g.MonthlyAfterTokens += tokens
		}
	}
}

// Session-family bounds (gap row C8): how far up the lineage the fold walks
// and how many sessions one family may hold. A lineage deeper or wider than
// this is truncated (the root-most and nearest members are kept), never an
// error: the cap still binds on what was folded.
const (
	sessionFamilyMaxDepth = 8
	sessionFamilyMaxSize  = 32
)

// sessionFamily resolves a session's lineage family: walk parent pointers up
// to the root (at most maxDepth steps, stopping at a cycle or a parent the
// node does not hold), then collect the root's descendants breadth-first
// (each at most maxDepth below the root) up to maxSize members. The requested
// session is always a member. The result is sorted. Pure: the two lookups are
// injected.
func sessionFamily(start string, parentOf func(string) (string, error), childrenOf func(string) ([]string, error), maxDepth, maxSize int) ([]string, error) {
	root := start
	seen := map[string]bool{start: true}
	for depth := 0; depth < maxDepth; depth++ {
		parent, err := parentOf(root)
		if err != nil {
			return nil, err
		}
		if parent == "" || seen[parent] {
			break
		}
		seen[parent] = true
		root = parent
	}
	// members is the family; visited is the walk down (the requested session
	// is a member from the start but its own subtree must still be walked).
	members := map[string]bool{start: true, root: true}
	visited := map[string]bool{root: true}
	frontier := []string{root}
	for depth := 0; depth < maxDepth && len(frontier) > 0; depth++ {
		var next []string
		for _, id := range frontier {
			kids, err := childrenOf(id)
			if err != nil {
				return nil, err
			}
			sort.Strings(kids)
			for _, k := range kids {
				if visited[k] {
					continue
				}
				if !members[k] && len(members) >= maxSize {
					continue
				}
				visited[k] = true
				members[k] = true
				next = append(next, k)
			}
		}
		frontier = next
	}
	out := make([]string, 0, len(members))
	for id := range members {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

// sessionParent returns a session's lineage parent ("" for none or an
// unknown session).
func (s *Store) sessionParent(ctx context.Context, id string) (string, error) {
	var parent string
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(parent_thread_id, '') FROM sessions WHERE id = ?`, id).Scan(&parent)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return parent, nil
}

// sessionChildren returns the sessions whose lineage parent is id.
func (s *Store) sessionChildren(ctx context.Context, id string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM sessions WHERE parent_thread_id = ? ORDER BY id LIMIT ?`, id, sessionFamilyMaxSize)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// familyFarFuture disables the node-wide timestamp arm of the shared usage
// statement, so a family member's read returns its lifetime rows only.
var familyFarFuture = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// sessionFamilySpend is the parent-thread fold's addend: the requested
// session's lineage family and the lifetime spend (dollars and tokens) of its
// members OTHER than the requested session. Each member is read with the same
// statement, verdicts and pricing as the main read (its session arm, the
// timestamp arm disabled), so a folded row is counted exactly as it would be
// in its own session's window. It returns nothing to add for a session with no
// lineage. It never touches the caller's result, so a failure part-way leaves
// the pre-fold total intact (review D5).
func (s *Store) sessionFamilySpend(ctx context.Context, sessionID string, pricer GuardBudgetPricer, managed bool) (family []string, usd float64, tokens int64, err error) {
	family, err = sessionFamily(sessionID,
		func(id string) (string, error) { return s.sessionParent(ctx, id) },
		func(id string) ([]string, error) { return s.sessionChildren(ctx, id) },
		sessionFamilyMaxDepth, sessionFamilyMaxSize)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("session family: %w", err)
	}
	if len(family) <= 1 {
		return nil, 0, 0, nil
	}
	now := time.Now()
	for _, member := range family {
		if member == sessionID {
			continue
		}
		mUSD, mTokens, err := s.sessionLifetimeSpend(ctx, member, now, pricer, managed)
		if err != nil {
			return nil, 0, 0, err
		}
		usd += mUSD
		tokens += mTokens
	}
	return family, usd, tokens, nil
}

// sessionLifetimeSpend reads one lineage member's lifetime spend.
func (s *Store) sessionLifetimeSpend(ctx context.Context, member string, now time.Time, pricer GuardBudgetPricer, managed bool) (usd float64, tokens int64, err error) {
	args := append(guardBudgetUsageArgs(false, member, familyFarFuture, now),
		guardBudgetUsageArgs(false, member, familyFarFuture, now)...)
	//nolint:gosec // G202: closed constant SQL; every value binds in args.
	rows, err := s.db.QueryContext(ctx, guardBudgetSpendPricedSQLWith(false, true), args...)
	if err != nil {
		return 0, 0, fmt.Errorf("session family member: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		r, err := scanGuardBudgetSpendRow(rows)
		if err != nil {
			return 0, 0, fmt.Errorf("session family member: scan: %w", err)
		}
		if r.sessionID != member {
			continue
		}
		rowUSD, _, priced, _ := priceGuardBudgetRow(r, pricer, managed)
		if priced {
			usd += rowUSD
		}
		tokens += guardBudgetRowTokens(r)
	}
	if err := rows.Err(); err != nil {
		return 0, 0, fmt.Errorf("session family member: %w", err)
	}
	return usd, tokens, nil
}
