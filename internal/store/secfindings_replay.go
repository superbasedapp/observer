//go:build !sbo_omit_security

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
)

// This file is the findings store's side of closing a finding from a replay
// and of matching it again when it returns (security gap closure plan, lane
// A6): the close with its note, the reads the assessment page needs to say
// whether a finding has a row and how it was closed, and the second-identity
// fallback the SARIF import matches a moved finding by. Nothing here changes
// what crosses to an organization: the status and closed_at columns the wire
// already carries are the only fields a close moves, and the event detail and
// context_key never leave the machine.

// SecClosedByReplay is the start of the closed-event detail of a finding a
// person closed from one replay's answer: the detail reads
// "not_reproduced:replay <replay id> run <run id> at <replay time>". It is
// reserved: MarkSecFindingFixedVerified never moves a finding closed this way
// to fixed_verified, and the reopen that follows carries SecReopenedAfterReplay.
const SecClosedByReplay = "not_reproduced:replay "

// SecReopenedAfterReplay is the start of the reopened-event detail of a finding
// that came back after a replay closed it; the rest is the close's own detail.
const SecReopenedAfterReplay = "after_replay "

// SecClosedByRerun is the start of the closed-event detail of a finding a person
// closed from a newer API access test (an Observer-run test has no stored
// requests to replay): the detail reads "not_reproduced:rerun <newer run id> run
// <the run that found it> at <the newer run's end time> [by <sender>]". It is
// reserved the way SecClosedByReplay is: the row stays not_reproduced and is never
// moved to fixed_verified, and the reopen that follows carries
// SecReopenedAfterRerun.
const SecClosedByRerun = "not_reproduced:rerun "

// SecReopenedAfterRerun is the start of the reopened-event detail of a finding
// that came back after a newer test closed it.
const SecReopenedAfterRerun = "after_rerun "

// secReopenDetail is the detail of a reopened event: SecReopenedAfterReplay and
// the close's detail when the latest close was a replay's, else none.
func secReopenDetail(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id string,
) (string, error) {
	var closed string
	err := q.QueryRowContext(ctx, `SELECT detail FROM sec_finding_events WHERE finding_id = ? AND kind = ? ORDER BY id DESC LIMIT 1`,
		id, SecEventClosed).Scan(&closed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("store.secReopenDetail: %w", err)
	}
	if rest, ok := strings.CutPrefix(closed, SecClosedByReplay); ok {
		return SecReopenedAfterReplay + rest, nil
	}
	if rest, ok := strings.CutPrefix(closed, SecClosedByRerun); ok {
		return SecReopenedAfterRerun + rest, nil
	}
	return "", nil
}

// appendSecReopened writes the reopened event of a finding a later sighting
// moved back to open, naming the replay when a replay closed it.
func appendSecReopened(ctx context.Context, tx *sql.Tx, id, rootHash, ts string) error {
	detail, err := secReopenDetail(ctx, tx, id)
	if err != nil {
		return err
	}
	return appendSecEvent(ctx, tx, id, rootHash, SecEventReopened, detail, ts)
}

// refreshSecContextKey stores the second identity (secfinding.ContextKey) a
// sighting carries, so it always describes the code the finding was last seen
// at. It is only ever a fallback (ReuseSecFindingKeys); the row's local key is
// never touched. A box commit's sighting and an empty key change nothing.
func refreshSecContextKey(ctx context.Context, tx *sql.Tx, id, contextKey string, box bool) error {
	if contextKey == "" || box {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sec_findings SET context_key = ? WHERE id = ?`, contextKey, id); err != nil {
		return fmt.Errorf("store.UpsertSecFinding: context key: %w", err)
	}
	return nil
}

// ReplayClose is the replay a closed (or reopened) event names.
type ReplayClose struct {
	// Replay and Run are the ids of the replay and of the run it belongs to;
	// At is the replay's start time as its record holds it.
	Replay, Run, At string
	// By is who sent the close as the daemon saw it (SecSenderPerson or
	// SecSenderUnknown); empty on an event written before the sender was
	// recorded.
	By string
}

// The two senders a close or a reopen records, as the daemon saw the request:
// a caller it traced to a process that is no agent's, and one it could not
// place (the owner's browser under WSL2 is often one; ledger LAUNCH-2).
const (
	SecSenderPerson  = "human_dashboard"
	SecSenderUnknown = "unknown"
)

// SecReopenedByPrefix is the start of the reopened-event detail a person's
// reopen writes: "by <sender>".
const SecReopenedByPrefix = "by "

// ParseSecReopenedBy reads the sender a person's reopen recorded. The bool is
// false for any other detail (a later test's reopen, a status change).
func ParseSecReopenedBy(detail string) (string, bool) {
	by, ok := strings.CutPrefix(detail, SecReopenedByPrefix)
	if !ok || by == "" || strings.ContainsRune(by, ' ') {
		return "", false
	}
	return by, true
}

// ParseSecClosedByReplay reads the replay a closed-event detail names
// (SecClosedByReplayDetail), also from a reopened event's detail (the same text
// after SecReopenedAfterReplay). The bool is false for any other detail.
func ParseSecClosedByReplay(detail string) (ReplayClose, bool) {
	rest, ok := strings.CutPrefix(detail, SecClosedByReplay)
	if !ok {
		rest, ok = strings.CutPrefix(detail, SecReopenedAfterReplay)
	}
	if !ok {
		return ReplayClose{}, false
	}
	parts := strings.Split(rest, " ")
	if (len(parts) != 5 && len(parts) != 7) || parts[1] != "run" || parts[3] != "at" || parts[0] == "" || parts[2] == "" {
		return ReplayClose{}, false
	}
	c := ReplayClose{Replay: parts[0], Run: parts[2], At: parts[4]}
	if len(parts) == 7 {
		if parts[5] != "by" || parts[6] == "" {
			return ReplayClose{}, false
		}
		c.By = parts[6]
	}
	return c, true
}

// RerunClose is the newer test a closed (or reopened) event names.
type RerunClose struct {
	// Run is the id of the newer test the close rests on, Of the id of the run
	// that found the finding, and At the time the newer test ended as its record
	// holds it.
	Run, Of, At string
	// By is who sent the close, as ReplayClose.By.
	By string
}

// ParseSecClosedByRerun reads the newer test a closed-event detail names
// (SecClosedByRerunDetail), also from a reopened event's detail (the same text
// after SecReopenedAfterRerun). The bool is false for any other detail.
func ParseSecClosedByRerun(detail string) (RerunClose, bool) {
	rest, ok := strings.CutPrefix(detail, SecClosedByRerun)
	if !ok {
		rest, ok = strings.CutPrefix(detail, SecReopenedAfterRerun)
	}
	if !ok {
		return RerunClose{}, false
	}
	parts := strings.Split(rest, " ")
	if (len(parts) != 5 && len(parts) != 7) || parts[1] != "run" || parts[3] != "at" || parts[0] == "" || parts[2] == "" {
		return RerunClose{}, false
	}
	c := RerunClose{Run: parts[0], Of: parts[2], At: parts[4]}
	if len(parts) == 7 {
		if parts[5] != "by" || parts[6] == "" {
			return RerunClose{}, false
		}
		c.By = parts[6]
	}
	return c, true
}

// SecClosedByRerunDetail is the closed-event detail for a newer test: its id, the
// id of the run that found the finding and the newer test's end time, then who
// sent the close, each bounded to one word the way SecClosedByReplayDetail's are.
func SecClosedByRerunDetail(newerRun, foundRun, endedAt, sender string) string {
	d := SecClosedByRerun + secWord(newerRun) + " run " + secWord(foundRun) + " at " + secWord(endedAt)
	if w := secWord(sender); w != "" {
		d += " by " + w
	}
	return d
}

// SecClosedByReplayDetail is the closed-event detail for a replay: its id, the
// run's id and the replay's start time (as the record holds it), then who sent
// the close ("by <sender>"; left off when sender is empty). Every part is
// bounded and has no space or line break, so the detail reads back.
func SecClosedByReplayDetail(replayID, runID, replayAt, sender string) string {
	d := SecClosedByReplay + secWord(replayID) + " run " + secWord(runID) + " at " + secWord(replayAt)
	if w := secWord(sender); w != "" {
		d += " by " + w
	}
	return d
}

// secWord keeps a value on an event detail to one bounded word.
func secWord(s string) string {
	s = strings.Map(func(r rune) rune {
		if r <= ' ' || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// CloseSecFindingByReplay moves an OPEN finding to not_reproduced on a
// person's click, with the closed event naming the replay it rests on
// (SecClosedByReplayDetail) and who sent it (SecSenderPerson or SecSenderUnknown,
// as the daemon saw the request). It is the one close a replay can make, and only
// from open: a finding in any other status is left alone and false is
// returned, as is a finding id the store does not hold (ErrSecFindingNotFound).
// The check and the move are one statement, so two clicks close it once.
func (s *Store) CloseSecFindingByReplay(ctx context.Context, id, replayID, runID, replayAt, sender string, now time.Time) (bool, error) {
	return s.closeSecFindingWith(ctx, "store.CloseSecFindingByReplay", id, SecClosedByReplayDetail(replayID, runID, replayAt, sender), now)
}

// CloseSecFindingByRerun is the close a newer API access test makes: the same
// move as CloseSecFindingByReplay (an open finding to not_reproduced, on a
// person's click, in one statement), with the closed event naming the newer test
// (SecClosedByRerunDetail) in place of a replay.
func (s *Store) CloseSecFindingByRerun(ctx context.Context, id, newerRun, foundRun, endedAt, sender string, now time.Time) (bool, error) {
	return s.closeSecFindingWith(ctx, "store.CloseSecFindingByRerun", id, SecClosedByRerunDetail(newerRun, foundRun, endedAt, sender), now)
}

// closeSecFindingWith is the one move both closes make: an OPEN finding to
// not_reproduced with a closed event carrying detail. caller names the public
// function for its errors.
func (s *Store) closeSecFindingWith(ctx context.Context, caller, id, detail string, now time.Time) (bool, error) {
	ts := now.UTC().Format(secTime)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("%s: %w", caller, err)
	}
	defer func() { _ = tx.Rollback() }()
	var root string
	if err := tx.QueryRowContext(ctx, `SELECT project_root_hash FROM sec_findings WHERE id = ?`, id).Scan(&root); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrSecFindingNotFound
		}
		return false, fmt.Errorf("%s: %w", caller, err)
	}
	res, err := tx.ExecContext(ctx, `UPDATE sec_findings SET status = ?, closed_at = ? WHERE id = ? AND status = ?`,
		string(policy.FindingStatusNotReproduced), ts, id, string(policy.FindingStatusOpen))
	if err != nil {
		return false, fmt.Errorf("%s: %w", caller, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if err := appendSecEvent(ctx, tx, id, root, SecEventClosed, detail, ts); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("%s: %w", caller, err)
	}
	return true, nil
}

// ReopenSecFindingByReplayClose moves a finding a replay closed back to open on
// a person's click, with a reopened event that records who sent it ("by
// <sender>"). Only a row that is not_reproduced moves; any other status is left
// alone and false is returned, as is a finding id the store does not hold
// (ErrSecFindingNotFound). The check and the move are one statement.
func (s *Store) ReopenSecFindingByReplayClose(ctx context.Context, id, sender string, now time.Time) (bool, error) {
	ts := now.UTC().Format(secTime)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store.ReopenSecFindingByReplayClose: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var root string
	if err := tx.QueryRowContext(ctx, `SELECT project_root_hash FROM sec_findings WHERE id = ?`, id).Scan(&root); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrSecFindingNotFound
		}
		return false, fmt.Errorf("store.ReopenSecFindingByReplayClose: %w", err)
	}
	res, err := tx.ExecContext(ctx, `UPDATE sec_findings SET status = ?, closed_at = '' WHERE id = ? AND status = ?`,
		string(policy.FindingStatusOpen), id, string(policy.FindingStatusNotReproduced))
	if err != nil {
		return false, fmt.Errorf("store.ReopenSecFindingByReplayClose: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	detail := SecReopenedByPrefix + secWord(sender)
	if secWord(sender) == "" {
		detail = SecReopenedByPrefix + SecSenderUnknown
	}
	if err := appendSecEvent(ctx, tx, id, root, SecEventReopened, detail, ts); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store.ReopenSecFindingByReplayClose: %w", err)
	}
	return true, nil
}

// SecRowEvent is one event of a finding as the assessment page reads it.
type SecRowEvent struct {
	Kind   string
	Detail string
	At     time.Time
}

// SecFindingState is what the assessment page reads of one finding's row: that
// it exists, its status and where it was last seen, and its latest closed and
// reopened events (zero when it has none).
type SecFindingState struct {
	ID       string
	Status   string
	RuleID   string
	RelPath  string
	Line     int
	ClosedAt string
	// LastSeen is when a scan or an import last saw the finding (the row's
	// last_seen); zero when the column holds no readable time. A person's
	// reopen does not move it.
	LastSeen time.Time
	// LastClosed and LastReopened are the latest event of each kind; a zero At
	// says there is none.
	LastClosed   SecRowEvent
	LastReopened SecRowEvent
}

// SecFindingByLocalKey reads the row a project holds under a local key. The
// bool is false when no row does (the finding is not tracked).
func (s *Store) SecFindingByLocalKey(ctx context.Context, projectRootHash, localKey string) (SecFindingState, bool, error) {
	if projectRootHash == "" || localKey == "" {
		return SecFindingState{}, false, nil
	}
	return s.secFindingState(ctx, `project_root_hash = ? AND local_key = ?`, projectRootHash, localKey)
}

// SecFindingByPlace reads the one host row a project holds for a rule, a file
// and a start line. It is how a finding is found again after the import matched
// it to an existing row by its second identity and so kept that row's own key:
// the row's place is the one the matched finding reported. The bool is false
// when no row, or more than one, stands there (a place two rows share names
// nothing).
func (s *Store) SecFindingByPlace(ctx context.Context, projectRootHash, ruleID, relPath string, line int) (SecFindingState, bool, error) {
	if projectRootHash == "" || ruleID == "" || relPath == "" || line <= 0 {
		return SecFindingState{}, false, nil
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sec_findings
		WHERE project_root_hash = ? AND rule_id = ? AND rel_path = ? AND start_line = ? AND run_id = ''`,
		projectRootHash, ruleID, relPath, line).Scan(&n); err != nil {
		return SecFindingState{}, false, fmt.Errorf("store.SecFindingByPlace: %w", err)
	}
	if n != 1 {
		return SecFindingState{}, false, nil
	}
	return s.secFindingState(ctx, `project_root_hash = ? AND rule_id = ? AND rel_path = ? AND start_line = ? AND run_id = ''`,
		projectRootHash, ruleID, relPath, line)
}

// secFindingState reads the row a where clause names (one row) and its latest
// closed and reopened events.
func (s *Store) secFindingState(ctx context.Context, where string, args ...any) (SecFindingState, bool, error) {
	var st SecFindingState
	var lastSeen string
	err := s.db.QueryRowContext(ctx, `SELECT id, status, rule_id, rel_path, start_line, closed_at, last_seen FROM sec_findings WHERE `+where, args...).
		Scan(&st.ID, &st.Status, &st.RuleID, &st.RelPath, &st.Line, &st.ClosedAt, &lastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return SecFindingState{}, false, nil
	}
	if err != nil {
		return SecFindingState{}, false, fmt.Errorf("store.secFindingState: %w", err)
	}
	st.LastSeen, _ = time.Parse(secTime, lastSeen)
	for _, e := range []struct {
		kind string
		into *SecRowEvent
	}{{SecEventClosed, &st.LastClosed}, {SecEventReopened, &st.LastReopened}} {
		var detail, at string
		err := s.db.QueryRowContext(ctx, `SELECT detail, at FROM sec_finding_events WHERE finding_id = ? AND kind = ? ORDER BY id DESC LIMIT 1`,
			st.ID, e.kind).Scan(&detail, &at)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return SecFindingState{}, false, fmt.Errorf("store.secFindingState: events: %w", err)
		}
		t, _ := time.Parse(secTime, at)
		*e.into = SecRowEvent{Kind: e.kind, Detail: detail, At: t}
	}
	return st, true, nil
}

// ReuseSecFindingKeys is the second-identity fallback of the import
// (secfinding.ContextKey): for each finding that has a context key and whose
// local key no row of the project holds, it looks for ONE host row of the same
// rule and file with the same context key and, when there is exactly one, gives
// the finding that row's local key, so the upsert that follows updates and (for
// a closed row) reopens it instead of opening a second row. It returns how many
// findings it re-keyed.
//
// It never re-keys a stored row, and it matches only when it is sure:
//   - a key a row already holds always wins (the exact match is never second
//     guessed);
//   - a candidate whose key another finding of the same import carries is not
//     used, and a candidate two findings of the import both match is used by
//     neither, so two flaws with identical surroundings in one file are never
//     swapped;
//   - box rows (a sandbox run's commits) are never candidates.
//
// The finding's context key survives: the upsert refreshes the row's with it.
func (s *Store) ReuseSecFindingKeys(ctx context.Context, projectRootHash string, fs []secfinding.Finding) (int, error) {
	if projectRootHash == "" || len(fs) == 0 {
		return 0, nil
	}
	batch := make(map[string]bool, len(fs))
	for _, f := range fs {
		batch[f.LocalKey] = true
	}
	cand := make(map[int]string)
	users := map[string]int{}
	for i, f := range fs {
		if f.ContextKey == "" || f.LocalKey == "" || f.Location.RelPath == "" {
			continue
		}
		var one int
		err := s.db.QueryRowContext(ctx, `SELECT 1 FROM sec_findings WHERE project_root_hash = ? AND local_key = ?`, projectRootHash, f.LocalKey).Scan(&one)
		if err == nil {
			continue // a row holds the key: the exact match wins
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("store.ReuseSecFindingKeys: %w", err)
		}
		rows, err := s.db.QueryContext(ctx, `SELECT local_key FROM sec_findings
			WHERE project_root_hash = ? AND rule_id = ? AND rel_path = ? AND context_key = ? AND run_id = '' LIMIT 3`,
			projectRootHash, f.Rule.ID, f.Location.RelPath, f.ContextKey)
		if err != nil {
			return 0, fmt.Errorf("store.ReuseSecFindingKeys: %w", err)
		}
		var keys []string
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				_ = rows.Close()
				return 0, fmt.Errorf("store.ReuseSecFindingKeys: %w", err)
			}
			keys = append(keys, k)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("store.ReuseSecFindingKeys: %w", err)
		}
		_ = rows.Close()
		if len(keys) != 1 || batch[keys[0]] {
			continue
		}
		cand[i] = keys[0]
		users[keys[0]]++
	}
	n := 0
	for i, k := range cand {
		if users[k] != 1 {
			continue
		}
		fs[i].LocalKey = k
		n++
	}
	return n, nil
}
