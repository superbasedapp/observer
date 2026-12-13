// telemetry_link.go — link groups over the anonymous telemetry lane (fork
// step F006, ported from observer_reporter 0007). A person links their
// machines with a link code; the group's members and anyone holding the
// current code see the group's per-machine usage summaries (counts, no
// prompts, paths or command lines).
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// LinkCodePrefix starts every link code.
const LinkCodePrefix = "sbl-"

// linkAlphabet is Crockford base32 (no I, L, O, U): easy to read aloud and
// to type from another screen.
const linkAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// LinkSummaryDays is the window of the per-machine summary.
const LinkSummaryDays = 30

var (
	// ErrLinkCodeInvalid: the code is malformed, unknown, or was replaced.
	ErrLinkCodeInvalid = errors.New("cloudserver/store: link code invalid or replaced")
	// ErrLinkNotLinked: the install is in no link group.
	ErrLinkNotLinked = errors.New("cloudserver/store: install is not linked")
	// ErrLinkNotMember: the install to remove is not in the caller's group.
	ErrLinkNotMember = errors.New("cloudserver/store: install is not in this link group")
)

// NewLinkCode returns a fresh link code: 20 Crockford base32 characters (100
// random bits) in four dashed groups after the prefix.
func NewLinkCode() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("cloudserver/store.NewLinkCode: %w", err)
	}
	var sb strings.Builder
	sb.WriteString(LinkCodePrefix)
	for i, c := range b {
		if i > 0 && i%5 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(linkAlphabet[int(c)%32])
	}
	return sb.String(), nil
}

// NormalizeLinkCode canonicalizes a pasted code (case, spaces, dashes, the
// Crockford look-alikes) and reports whether it has the code's shape.
func NormalizeLinkCode(raw string) (string, bool) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	// The prefix, however it was typed ("sbl-", "SBL ", "sbl"). "L" is not in
	// the alphabet, so no code body starts with "SBL".
	s = strings.TrimPrefix(s, "SBL")
	var body []byte
	for _, r := range s {
		switch {
		case r == '-' || r == ' ':
			continue
		case r == 'O':
			body = append(body, '0')
		case r == 'I' || r == 'L':
			body = append(body, '1')
		case r < 128 && strings.IndexByte(linkAlphabet, byte(r)) >= 0:
			body = append(body, byte(r))
		default:
			return "", false
		}
	}
	if len(body) != 20 {
		return "", false
	}
	var sb strings.Builder
	sb.WriteString(LinkCodePrefix)
	for i, c := range body {
		if i > 0 && i%5 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(c)
	}
	return sb.String(), true
}

// HashLinkCode is the stored form of a normalized code.
func HashLinkCode(code string) string {
	sum := sha256.Sum256([]byte("sbo-link.v1\n" + code))
	return hex.EncodeToString(sum[:])
}

// LinkCodeHint is a short, non-secret fingerprint of a code (8 hex of its
// hash) so a client can tell whether the code it kept is still current.
func LinkCodeHint(code string) string { return HashLinkCode(code)[:8] }

// LinkMachine is one machine of a link group: its platform and client and a
// LinkSummaryDays-day summary built from the contract events it uploaded.
type LinkMachine struct {
	InstallID     string    `json:"install_id"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	ClientVersion string    `json:"client_version"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	JoinedAt      time.Time `json:"joined_at"`
	ActiveDays    int64     `json:"active_days"`
	Sessions      int64     `json:"sessions"`
	SessionHours  float64   `json:"session_hours"`
	Tokens        int64     `json:"tokens"`
	ToolCalls     int64     `json:"tool_calls"`
	PromptCycles  int64     `json:"prompt_cycles"`
	Errors        int64     `json:"errors"`
}

// LinkGroupView is a link group as its members and code holders see it.
type LinkGroupView struct {
	Linked   bool          `json:"linked"`
	CodeHint string        `json:"code_hint,omitempty"`
	CodeSet  *time.Time    `json:"code_set_at,omitempty"`
	Days     int           `json:"days"`
	Machines []LinkMachine `json:"machines"`
}

// Every link statement runs under row-level security (fork steps F005 and
// F006): the install context of the calling install (its own membership,
// view tokens and rows) and, once the group is known, the link context of
// that group (its row and its members). A group is known only from the
// caller's own membership or from a code's hash through the definer
// sbci_telemetry_link_group, so no statement here can reach another group.

// Locking: every link write locks the group rows it touches first (in group
// id order when there are two), then the membership rows. Joins, leaves,
// removals and new codes on one group therefore queue on the group's row
// instead of deadlocking, and a join that waited behind a removal or a new
// code re-reads the code under the lock (a replaced code no longer joins).

// errLinkBusy: the install's own membership moved while a write was taking
// its locks (two writes from one install at once); the caller retries.
var errLinkBusy = errors.New("cloudserver/store: link membership changed concurrently; retry")

// IssueLinkCode gives the install's group a new code, creating the group
// (with the install as its first member) when the install is in none. The
// previous code stops working at once. Returns the RAW code; only its hash
// is stored.
func (s *Store) IssueLinkCode(ctx context.Context, installID string, now time.Time) (string, error) {
	code, err := NewLinkCode()
	if err != nil {
		return "", err
	}
	err = s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		gid, e := s.lockOwnGroup(ctx, tx)
		if e != nil {
			return e
		}
		if gid == "" {
			if e := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&gid); e != nil {
				return fmt.Errorf("new group id: %w", e)
			}
			if e := s.SetTelemetryLinkContext(ctx, tx, gid); e != nil {
				return e
			}
			if _, e := tx.Exec(ctx,
				`INSERT INTO telemetry_link_groups (group_id, code_hash, created_at, code_set_at)
				 VALUES ($1::uuid, $2, $3, $3)`,
				gid, HashLinkCode(code), now); e != nil {
				return fmt.Errorf("create group: %w", e)
			}
			if _, e := tx.Exec(ctx,
				`INSERT INTO telemetry_link_members (install_id, group_id, joined_at) VALUES ($1, $2::uuid, $3)`,
				installID, gid, now); e != nil {
				return fmt.Errorf("add member: %w", e)
			}
			return nil
		}
		return replaceLinkCode(ctx, tx, gid, code, now)
	})
	if err != nil {
		return "", fmt.Errorf("cloudserver/store.IssueLinkCode: %w", err)
	}
	return code, nil
}

// replaceLinkCode sets group gid's code (its row locked, the link context
// set to gid by lockLinkGroup).
func replaceLinkCode(ctx context.Context, tx pgx.Tx, gid, code string, now time.Time) error {
	ct, e := tx.Exec(ctx,
		`UPDATE telemetry_link_groups SET code_hash = $2, code_set_at = $3 WHERE group_id = $1::uuid`,
		gid, HashLinkCode(code), now)
	if e != nil {
		return fmt.Errorf("replace code: %w", e)
	}
	if ct.RowsAffected() != 1 {
		return errors.New("replace code: the group's row is not visible")
	}
	return nil
}

// linkGroupOf returns the group the transaction's install is a member of ("",
// nil when none), reading its own membership under the install context; with
// lock it holds the membership row for the rest of the transaction.
func linkGroupOf(ctx context.Context, tx pgx.Tx, lock bool) (string, error) {
	q := `SELECT group_id::text FROM telemetry_link_members WHERE install_id = sbci_current_telemetry_install()`
	if lock {
		q += ` FOR UPDATE`
	}
	var gid string
	e := tx.QueryRow(ctx, q).Scan(&gid)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", nil
	}
	if e != nil {
		return "", fmt.Errorf("find group: %w", e)
	}
	return gid, nil
}

// lockLinkGroup sets the link context to gid and locks the group's row,
// returning its current code hash; found is false when the group is gone.
func (s *Store) lockLinkGroup(ctx context.Context, tx pgx.Tx, gid string) (hash string, found bool, err error) {
	if e := s.SetTelemetryLinkContext(ctx, tx, gid); e != nil {
		return "", false, e
	}
	e := tx.QueryRow(ctx,
		`SELECT code_hash FROM telemetry_link_groups WHERE group_id = $1::uuid FOR UPDATE`, gid).Scan(&hash)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", false, nil
	}
	if e != nil {
		return "", false, fmt.Errorf("lock group: %w", e)
	}
	return hash, true, nil
}

// lockOwnGroup locks the install's group row and then its own membership
// row, in that order, and returns the group ("" when the install is in
// none, or was removed while it waited). The link context is left on the
// group.
func (s *Store) lockOwnGroup(ctx context.Context, tx pgx.Tx) (string, error) {
	gid, e := linkGroupOf(ctx, tx, false)
	if e != nil || gid == "" {
		return "", e
	}
	if _, _, e := s.lockLinkGroup(ctx, tx, gid); e != nil {
		return "", e
	}
	cur, e := linkGroupOf(ctx, tx, true)
	if e != nil {
		return "", e
	}
	if cur != "" && cur != gid {
		return "", errLinkBusy
	}
	return cur, nil
}

// linkGroupByCode returns the group whose current code hashes to codeHash,
// through the definer sbci_telemetry_link_group (the code holder may be in
// no group, so no context can show the row yet). ErrLinkCodeInvalid when none.
func linkGroupByCode(ctx context.Context, tx pgx.Tx, codeHash string) (string, time.Time, error) {
	var gid string
	var set time.Time
	e := tx.QueryRow(ctx, `SELECT group_id::text, code_set_at FROM sbci_telemetry_link_group($1)`, codeHash).Scan(&gid, &set)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", time.Time{}, ErrLinkCodeInvalid
	}
	if e != nil {
		return "", time.Time{}, fmt.Errorf("find group: %w", e)
	}
	return gid, set, nil
}

// JoinLinkGroup moves the install into the group whose current code is code
// (leaving any group it was in; a group left empty is deleted). The
// membership row is written under both the install's context and the
// group's link context (F006's join and move policies), so a join can only
// add the install itself to the group its code named.
func (s *Store) JoinLinkGroup(ctx context.Context, installID, rawCode string, now time.Time) error {
	code, ok := NormalizeLinkCode(rawCode)
	if !ok {
		return ErrLinkCodeInvalid
	}
	want := HashLinkCode(code)
	err := s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		gid, _, e := linkGroupByCode(ctx, tx, want)
		if e != nil {
			return e
		}
		old, e := linkGroupOf(ctx, tx, false)
		if e != nil {
			return e
		}
		if old == gid {
			return nil
		}
		groups := []string{gid}
		if old != "" {
			groups = append(groups, old)
			if old < gid {
				groups[0], groups[1] = old, gid
			}
		}
		for _, g := range groups {
			h, found, e := s.lockLinkGroup(ctx, tx, g)
			if e != nil {
				return e
			}
			// The code was replaced (a removal or a new code) or the group
			// dropped while this join waited for its row.
			if g == gid && (!found || h != want) {
				return ErrLinkCodeInvalid
			}
		}
		cur, e := linkGroupOf(ctx, tx, true)
		if e != nil {
			return e
		}
		if cur == gid {
			return nil
		}
		if cur != "" && cur != old {
			return errLinkBusy
		}
		if e := s.SetTelemetryLinkContext(ctx, tx, gid); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx,
			`INSERT INTO telemetry_link_members (install_id, group_id, joined_at) VALUES ($1, $2::uuid, $3)
			 ON CONFLICT (install_id) DO UPDATE SET group_id = EXCLUDED.group_id, joined_at = EXCLUDED.joined_at`,
			installID, gid, now); e != nil {
			return fmt.Errorf("join: %w", e)
		}
		if cur != "" {
			return s.dropEmptyGroup(ctx, tx, cur)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrLinkCodeInvalid) {
			return err
		}
		return fmt.Errorf("cloudserver/store.JoinLinkGroup: %w", err)
	}
	return nil
}

// LeaveLinkGroup removes the install from its group (a no-op when it is in
// none). The last member out deletes the group and its code.
func (s *Store) LeaveLinkGroup(ctx context.Context, installID string) error {
	err := s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		return s.leaveTx(ctx, tx, installID)
	})
	if err != nil {
		return fmt.Errorf("cloudserver/store.LeaveLinkGroup: %w", err)
	}
	return nil
}

// leaveTx removes installID's membership in a transaction under its install
// context (WithTelemetryInstall), dropping the group when it is left empty.
func (s *Store) leaveTx(ctx context.Context, tx pgx.Tx, installID string) error {
	gid, e := s.lockOwnGroup(ctx, tx)
	if e != nil || gid == "" {
		return e
	}
	if _, e := tx.Exec(ctx, `DELETE FROM telemetry_link_members WHERE install_id = $1`, installID); e != nil {
		return fmt.Errorf("leave: %w", e)
	}
	return s.dropEmptyGroup(ctx, tx, gid)
}

// dropEmptyGroup deletes group gid when it has no member left. It runs under
// gid's link context, so the emptiness check sees every member of the group
// (under the install context alone it would see none but the caller's own).
// The group's row is locked before the check, so the check (a statement of
// its own, with a fresh snapshot) sees every join that committed before it;
// a join after it waits on the row and then finds the group gone.
func (s *Store) dropEmptyGroup(ctx context.Context, tx pgx.Tx, gid string) error {
	_, found, e := s.lockLinkGroup(ctx, tx, gid)
	if e != nil || !found {
		return e
	}
	if _, e := tx.Exec(ctx,
		`DELETE FROM telemetry_link_groups g WHERE g.group_id = $1::uuid
		   AND NOT EXISTS (SELECT 1 FROM telemetry_link_members m WHERE m.group_id = g.group_id)`, gid); e != nil {
		return fmt.Errorf("drop empty group: %w", e)
	}
	return nil
}

// RemoveLinkMember removes another install from the caller's group (for a
// machine the person no longer has, or one that joined with a leaked code)
// and, in the same transaction, replaces the group's code: the removed
// install cannot rejoin with the code it knew, and neither can anyone else
// holding it. Returns the new RAW code (only its hash is stored); the other
// members learn it from the caller.
func (s *Store) RemoveLinkMember(ctx context.Context, callerID, targetID string, now time.Time) (string, error) {
	code, err := NewLinkCode()
	if err != nil {
		return "", err
	}
	err = s.WithTelemetryInstall(ctx, callerID, func(ctx context.Context, tx pgx.Tx) error {
		gid, e := s.lockOwnGroup(ctx, tx)
		if e != nil {
			return e
		}
		if gid == "" {
			return ErrLinkNotMember
		}
		ct, e := tx.Exec(ctx,
			`DELETE FROM telemetry_link_members WHERE group_id = $1::uuid AND install_id = $2`, gid, targetID)
		if e != nil {
			return fmt.Errorf("remove: %w", e)
		}
		if ct.RowsAffected() == 0 {
			return ErrLinkNotMember
		}
		return replaceLinkCode(ctx, tx, gid, code, now)
	})
	if err != nil {
		if errors.Is(err, ErrLinkNotMember) {
			return "", err
		}
		return "", fmt.Errorf("cloudserver/store.RemoveLinkMember: %w", err)
	}
	return code, nil
}

// LinkViewForInstall is the group view for one of its members (Linked false,
// no machines, when the install is in no group).
func (s *Store) LinkViewForInstall(ctx context.Context, installID string, now time.Time) (LinkGroupView, error) {
	v := LinkGroupView{Days: LinkSummaryDays, Machines: []LinkMachine{}}
	err := s.WithTelemetryInstall(ctx, installID, func(ctx context.Context, tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, `SET TRANSACTION READ ONLY`); e != nil {
			return fmt.Errorf("read only: %w", e)
		}
		gid, e := linkGroupOf(ctx, tx, false)
		if e != nil || gid == "" {
			return e
		}
		if e := s.SetTelemetryLinkContext(ctx, tx, gid); e != nil {
			return e
		}
		var hash string
		var set time.Time
		e = tx.QueryRow(ctx, `SELECT code_hash, code_set_at FROM telemetry_link_groups WHERE group_id = $1::uuid`, gid).Scan(&hash, &set)
		if e != nil {
			return fmt.Errorf("find group: %w", e)
		}
		v.Linked, v.CodeHint, v.CodeSet = true, hash[:8], &set
		v.Machines, e = linkMachines(ctx, tx, gid, now)
		return e
	})
	if err != nil {
		return LinkGroupView{}, fmt.Errorf("cloudserver/store.LinkViewForInstall: %w", err)
	}
	return v, nil
}

// LinkViewForCode is the group view for whoever holds the group's current
// code (the web page). ErrLinkCodeInvalid when no group has it. The holder
// has no install, so the transaction carries only the link context of the
// group the code's hash names.
func (s *Store) LinkViewForCode(ctx context.Context, rawCode string, now time.Time) (LinkGroupView, error) {
	code, ok := NormalizeLinkCode(rawCode)
	if !ok {
		return LinkGroupView{}, ErrLinkCodeInvalid
	}
	v := LinkGroupView{Days: LinkSummaryDays, Machines: []LinkMachine{}}
	err := s.telemetryTx(ctx, "LinkViewForCode", func(ctx context.Context, tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, `SET TRANSACTION READ ONLY`); e != nil {
			return fmt.Errorf("read only: %w", e)
		}
		gid, set, e := linkGroupByCode(ctx, tx, HashLinkCode(code))
		if e != nil {
			return e
		}
		if e := s.SetTelemetryLinkContext(ctx, tx, gid); e != nil {
			return e
		}
		v.Linked, v.CodeHint, v.CodeSet = true, LinkCodeHint(code), &set
		v.Machines, e = linkMachines(ctx, tx, gid, now)
		return e
	})
	if err != nil {
		if errors.Is(err, ErrLinkCodeInvalid) {
			return LinkGroupView{}, err
		}
		return LinkGroupView{}, fmt.Errorf("cloudserver/store.LinkViewForCode: %w", err)
	}
	return v, nil
}

// linkMachines summarizes every member of group gid over the last
// LinkSummaryDays days, from contract fields only (counts, sizes, timings).
func linkMachines(ctx context.Context, tx pgx.Tx, gid string, now time.Time) ([]LinkMachine, error) {
	since := now.Add(-LinkSummaryDays * 24 * time.Hour)
	rows, err := tx.Query(ctx, `
		SELECT i.install_id, COALESCE(b.os, ''), COALESCE(b.arch, ''), COALESCE(b.client_version, ''),
		       i.created_at, i.last_seen_at, m.joined_at,
		       COALESCE(e.active_days, 0), COALESCE(e.sessions, 0), COALESCE(e.session_ms, 0),
		       COALESCE(e.tokens, 0), COALESCE(e.tool_calls, 0), COALESCE(e.prompt_cycles, 0), COALESCE(e.errors, 0)
		  FROM telemetry_link_members m
		  JOIN telemetry_installs i ON i.install_id = m.install_id
		  LEFT JOIN LATERAL (
		        SELECT os, arch, client_version FROM telemetry_batches
		         WHERE install_id = m.install_id ORDER BY received_at DESC LIMIT 1) b ON true
		  LEFT JOIN LATERAL (
		        SELECT count(DISTINCT date_trunc('day', event_ts))                         AS active_days,
		               count(*) FILTER (WHERE event = 'session_start')                     AS sessions,
		               `+opsSumWhere(opsNum("duration_ms"), "event = 'session_end'")+`   AS session_ms,
		               `+opsSumWhere(opsTokens(), "event = 'token_use'")+`               AS tokens,
		               `+opsSumWhere(opsNum("count"), "event = 'tool_use'")+`            AS tool_calls,
		               count(DISTINCT fields->>'turn_id') FILTER (WHERE event = 'prompt_cycle') AS prompt_cycles,
		               count(*) FILTER (WHERE event = 'error')                             AS errors
		          FROM telemetry_events
		         WHERE install_id = m.install_id AND event_ts >= $2) e ON true
		 WHERE m.group_id = $1::uuid AND i.revoked_at IS NULL
		 ORDER BY i.last_seen_at DESC, i.install_id`, gid, since)
	if err != nil {
		return nil, fmt.Errorf("machines: %w", err)
	}
	defer rows.Close()
	out := []LinkMachine{}
	for rows.Next() {
		var m LinkMachine
		var ms int64
		if err := rows.Scan(&m.InstallID, &m.OS, &m.Arch, &m.ClientVersion, &m.FirstSeen, &m.LastSeen, &m.JoinedAt,
			&m.ActiveDays, &m.Sessions, &ms, &m.Tokens, &m.ToolCalls, &m.PromptCycles, &m.Errors); err != nil {
			return nil, fmt.Errorf("machines: %w", err)
		}
		m.SessionHours = float64(ms/36000) / 100 // two decimals
		out = append(out, m)
	}
	return out, rows.Err()
}
