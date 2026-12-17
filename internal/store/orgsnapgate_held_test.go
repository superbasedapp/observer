// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 SuperBased

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/loc"
	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// This file pins the gate's HELD memory (snapHeldFamilies, lane node-cpu-2):
// a big windowed family remembers across cycles what the server holds, so a
// cycle ships only the rows that changed. What it must never do is ship less
// than the server needs: every changed or new row still ships, a row the
// attribution filter dropped is not taken as delivered, and the full
// re-ship comes back when the memory is too old or the enrolment changed.

// heldRow is a synthetic held-family row with a session, keyed like a real
// session-scoped wire row.
type heldRow struct {
	SessionID string `json:"session_id"`
	Key       string `json:"key"`
	Val       string `json:"val"`
}

func init() { snapNaturalKeys[reflect.TypeFor[heldRow]()] = []string{"SessionID", "Key"} }

// useHeldPagingFamily makes the paging test family a held one for the test.
func useHeldPagingFamily(t *testing.T) {
	t.Helper()
	snapHeldFamilies[snapFamPagingTest] = true
	t.Cleanup(func() { delete(snapHeldFamilies, snapFamPagingTest) })
}

// heldTick is pagingTick for heldRow: probe, compose, and when accept apply
// the page to the fake server (dropping rows of the sessions in drop, as the
// attribution filter would) and commit.
func heldTick(t *testing.T, s *Store, now time.Time, limit int64, rows []heldRow, server map[string]heldRow, drop map[string]bool) []heldRow {
	t.Helper()
	if !s.snap.changed(context.Background(), s, snapFamPagingTest, now) {
		s.snap.commit(now)
		return nil
	}
	b := &envelopeBudget{max: limit + pushEnvelopeBudgetReserve, snapshotLimit: limit}
	kept := fitSnapshot(s, b, snapFamPagingTest, rows)
	var shipped []heldRow
	for _, r := range kept {
		if drop[r.SessionID] {
			s.snap.dropSession(r.SessionID)
			continue
		}
		shipped = append(shipped, r)
		server[r.SessionID+"|"+r.Key] = r
	}
	s.snap.commit(now)
	return shipped
}

func heldRows(n int, val string) []heldRow {
	out := make([]heldRow, n)
	for i := range out {
		out[i] = heldRow{SessionID: fmt.Sprintf("s%02d", i%5), Key: fmt.Sprintf("k%03d", i), Val: val}
	}
	return out
}

// deliverAll pages rows to the server until it holds all of them.
func deliverAll(t *testing.T, s *Store, now *time.Time, limit int64, rows []heldRow, server map[string]heldRow) int {
	t.Helper()
	pages := 0
	for tick := 0; tick < 200; tick++ {
		*now = now.Add(30 * time.Second)
		if got := heldTick(t, s, *now, limit, rows, server, nil); len(got) > 0 {
			pages++
		}
		if s.snap.entries[snapFamPagingTest] != nil && !s.snap.entries[snapFamPagingTest].open && len(server) >= len(rows) {
			return pages
		}
	}
	t.Fatalf("the family never finished delivering: server holds %d of %d", len(server), len(rows))
	return pages
}

func assertServerHolds(t *testing.T, server map[string]heldRow, rows []heldRow) {
	t.Helper()
	for _, r := range rows {
		if got := server[r.SessionID+"|"+r.Key]; got != r {
			t.Fatalf("server holds %+v for %s|%s, want %+v", got, r.SessionID, r.Key, r)
		}
	}
}

// A change after a quiet cycle ships, and ships alone: the next cycle is one
// page carrying exactly the changed and new rows, and the server ends up with
// every current row.
func TestSnapshotHeld_ChangeAfterQuietCycleShipsOnlyTheChange(t *testing.T) {
	fp := "v1"
	installPagingProbe(t, &fp)
	useHeldPagingFamily(t)
	s := &Store{snap: newSnapGate()}
	rows := heldRows(60, "old")
	const limit = 400 // a handful of rows per page
	server := map[string]heldRow{}
	now := time.Now().UTC()
	if pages := deliverAll(t, s, &now, limit, rows, server); pages < 5 {
		t.Fatalf("delivered in %d pages; the fixture must exceed the budget", pages)
	}
	assertServerHolds(t, server, rows)

	// Quiet: nothing changed, nothing ships.
	for i := 0; i < 3; i++ {
		now = now.Add(30 * time.Second)
		if got := heldTick(t, s, now, limit, rows, server, nil); len(got) != 0 {
			t.Fatalf("quiet tick %d shipped %d rows", i, len(got))
		}
	}
	// One row changes, one is new.
	rows[7].Val = "new"
	rows = append(rows, heldRow{SessionID: "s09", Key: "k999", Val: "new"})
	fp = "v2"
	now = now.Add(30 * time.Second)
	got := heldTick(t, s, now, limit, rows, server, nil)
	if len(got) != 2 {
		t.Fatalf("the cycle after a change shipped %d rows (%v), want exactly the changed and the new row", len(got), got)
	}
	assertServerHolds(t, server, rows)
	if s.snap.entries[snapFamPagingTest].open {
		t.Fatal("a cycle that shipped every change must close")
	}
	// The freshness floor re-reads the family but ships nothing it holds.
	now = now.Add(2 * snapGateDefaultMaxSkipAge)
	if got := heldTick(t, s, now, limit, rows, server, nil); len(got) != 0 {
		t.Fatalf("a floor-forced recompute of a delivered family shipped %d rows", len(got))
	}
}

// The held memory is trusted for snapHeldMaxAge only: past it the family is
// re-shipped in full, which is what heals a server that lost the rows (a
// restore from backup) without the node knowing.
func TestSnapshotHeld_OldMemoryReShipsEverything(t *testing.T) {
	fp := "v1"
	installPagingProbe(t, &fp)
	useHeldPagingFamily(t)
	s := &Store{snap: newSnapGate()}
	rows := heldRows(40, "v")
	const limit = 400
	server := map[string]heldRow{}
	now := time.Now().UTC()
	deliverAll(t, s, &now, limit, rows, server)

	lost := map[string]heldRow{} // the server lost everything
	// Inside the bound, a floor-forced recompute sends nothing.
	now = now.Add(snapGateDefaultMaxSkipAge + time.Minute)
	if got := heldTick(t, s, now, limit, rows, lost, nil); len(got) != 0 {
		t.Fatalf("a recompute inside the held bound shipped %d rows", len(got))
	}
	// Past the bound, the next cycle re-ships the whole family.
	now = now.Add(snapHeldMaxAge)
	deliverAll(t, s, &now, limit, rows, lost)
	assertServerHolds(t, lost, rows)
}

// A new audience (a new enrolment, even to the same organization) drops the
// held memory, so the family is re-shipped in full to whatever server now
// receives it.
func TestSnapshotHeld_NewAudienceReShipsEverything(t *testing.T) {
	fp := "v1"
	installPagingProbe(t, &fp)
	useHeldPagingFamily(t)
	s := &Store{snap: newSnapGate()}
	s.snap.useAudience("enrolment-1")
	rows := heldRows(40, "v")
	const limit = 400
	server := map[string]heldRow{}
	now := time.Now().UTC()
	deliverAll(t, s, &now, limit, rows, server)

	s.snap.useAudience("enrolment-1") // the same audience keeps it
	fresh := map[string]heldRow{}
	now = now.Add(2 * snapGateDefaultMaxSkipAge)
	if got := heldTick(t, s, now, limit, rows, fresh, nil); len(got) != 0 {
		t.Fatalf("the same audience re-shipped %d rows", len(got))
	}
	s.snap.useAudience("enrolment-2")
	now = now.Add(2 * snapGateDefaultMaxSkipAge)
	deliverAll(t, s, &now, limit, rows, fresh)
	assertServerHolds(t, fresh, rows)
}

// A row the attribution filter took out of the batch never reached the
// server: it must ship once its session is attributable, on the next cycle,
// not after the held bound.
func TestSnapshotHeld_DroppedSessionIsNotTakenAsDelivered(t *testing.T) {
	fp := "v1"
	installPagingProbe(t, &fp)
	useHeldPagingFamily(t)
	s := &Store{snap: newSnapGate()}
	rows := heldRows(20, "v")
	const limit = 100000 // one page
	server := map[string]heldRow{}
	now := time.Now().UTC()
	now = now.Add(30 * time.Second)
	got := heldTick(t, s, now, limit, rows, server, map[string]bool{"s03": true})
	if len(got) != 16 {
		t.Fatalf("first push shipped %d rows, want the 16 of the attributable sessions", len(got))
	}
	// The session becomes attributable; the probe moves with it (its rows
	// are re-read on the next cycle).
	fp = "v2"
	now = now.Add(30 * time.Second)
	got = heldTick(t, s, now, limit, rows, server, nil)
	if len(got) != 4 {
		t.Fatalf("the next cycle shipped %d rows, want the 4 rows of the session the filter dropped", len(got))
	}
	assertServerHolds(t, server, rows)
}

// End to end through SelectUnpushedSince on a real held family (session_loc):
// after the family is delivered and the node goes quiet, a change reaches the
// server in the next push, the server ends up with exactly what one unbounded
// push would leave, and the push carried the changed rows only.
func TestSelectUnpushedSince_HeldFamilyAfterQuietPeriodSendsEverything(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	pid, err := s.UpsertProject(ctx, "/tmp/held-proj", "git@example.com:acme/held.git")
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}
	now := time.Now().UTC()
	change := func(sid string, i int) FileChangeRow {
		return FileChangeRow{
			SessionID: sid, ProjectID: pid,
			FilePathHash: fmt.Sprintf("fh-%s-%d", sid, i), InputDigest: fmt.Sprintf("dg-%s-%d", sid, i),
			Language: "go", Category: "code",
			Actor: LOCActorAI, Confidence: "high", Source: LOCSourceEdit,
			Stats:   loc.Stats{AddedCode: 10 + i, ModifiedCode: 2, DeletedCode: 1},
			Version: loc.Version, SavedAt: now.Add(-time.Minute),
		}
	}
	addSession := func(sid string) {
		t.Helper()
		if err := s.UpsertSession(ctx, models.Session{
			ID: sid, ProjectID: pid, Tool: models.ToolClaudeCode, Model: "claude", StartedAt: now.Add(-time.Hour),
		}); err != nil {
			t.Fatalf("UpsertSession: %v", err)
		}
	}
	const sessions = 40
	var changes []FileChangeRow
	for i := 0; i < sessions; i++ {
		sid := fmt.Sprintf("held-s%03d", i)
		addSession(sid)
		changes = append(changes, change(sid, 0))
	}
	if _, err := s.InsertFileChanges(ctx, changes); err != nil {
		t.Fatalf("InsertFileChanges: %v", err)
	}
	const orgID, email = "org-1", "dev@acme.example"
	key := func(r orgcontract.SessionLOCRow) string { return r.SessionID + "|" + r.ProjectRootHash }
	want := func() map[string]string {
		t.Helper()
		rows, err := s.SelectSessionLOCSummaries(ctx, ScopeOptions{}, false)
		if err != nil {
			t.Fatalf("SelectSessionLOCSummaries: %v", err)
		}
		out := map[string]string{}
		for i := range rows {
			rows[i].OrgID, rows[i].UserEmail = orgID, email
			raw, _ := json.Marshal(rows[i])
			out[key(rows[i])] = string(raw)
		}
		return out
	}
	first := want()
	var total int64
	for _, v := range first {
		total += int64(len(v))
	}
	maxBytes := pushEnvelopeBudgetReserve + total/5
	server := map[string]string{}
	cur := PushCursor{}
	push := func() []orgcontract.SessionLOCRow {
		t.Helper()
		batch, err := s.SelectUnpushedSince(ctx, cur, maxBytes, orgID, email, ShareOptions{}, ScopeOptions{})
		if err != nil {
			t.Fatalf("SelectUnpushedSince: %v", err)
		}
		for _, r := range batch.SessionLOC {
			raw, _ := json.Marshal(r)
			server[key(r)] = string(raw)
		}
		cur = batch.Cursor
		s.CommitPushedSnapshots()
		return batch.SessionLOC
	}
	for i := 0; i < 100 && len(server) < len(first); i++ {
		push()
	}
	// Quiet pushes carry nothing.
	for i := 0; i < 3; i++ {
		if got := push(); len(got) != 0 {
			t.Fatalf("quiet push %d carried %d session_loc rows", i, len(got))
		}
	}
	// One session gains a change, one new session appears.
	addSession("held-new")
	if _, err := s.InsertFileChanges(ctx, []FileChangeRow{change("held-s003", 1), change("held-new", 0)}); err != nil {
		t.Fatalf("InsertFileChanges: %v", err)
	}
	got := push()
	if len(got) != 2 {
		t.Fatalf("the push after the change carried %d session_loc rows, want the changed and the new session only", len(got))
	}
	final := want()
	if len(server) != len(final) {
		t.Fatalf("server holds %d session_loc rows, want %d", len(server), len(final))
	}
	for k, v := range final {
		if server[k] != v {
			t.Fatalf("server row %s differs from one unbounded push", k)
		}
	}
}

// A held family that is paging keeps paging the read its cycle started from,
// even while its probe moves on every tick (a busy node), and a row that
// changed meanwhile is not lost: once the node goes quiet, the next cycle
// reads again and ships it.
func TestSnapshotHeld_PagingReusesTheCycleReadAndShipsALaterChangeNext(t *testing.T) {
	fp := "v0"
	installPagingProbe(t, &fp)
	useHeldPagingFamily(t)
	s := &Store{snap: newSnapGate()}
	current := heldRows(60, "old")
	reads := 0
	load := func(context.Context) ([]heldRow, error) {
		reads++
		return append([]heldRow(nil), current...), nil
	}
	const limit = 400
	server := map[string]heldRow{}
	now := time.Now().UTC()
	busy := true
	tick := func() []heldRow {
		t.Helper()
		now = now.Add(30 * time.Second)
		if busy {
			fp = fmt.Sprintf("v%d", now.UnixNano()) // the probe moves every tick
		}
		if !s.snap.changed(context.Background(), s, snapFamPagingTest, now) {
			s.snap.commit(now)
			return nil
		}
		rows, err := snapRowsAt(context.Background(), s, snapFamPagingTest, load, now)
		if err != nil {
			t.Fatal(err)
		}
		b := &envelopeBudget{max: limit + pushEnvelopeBudgetReserve, snapshotLimit: limit}
		kept := fitSnapshot(s, b, snapFamPagingTest, rows)
		for _, r := range kept {
			server[r.SessionID+"|"+r.Key] = r
		}
		s.snap.commit(now)
		return kept
	}
	open := func() bool { return s.snap.entries[snapFamPagingTest].open }

	// First cycle: several pages from one read. A row changes after the
	// first page.
	tick()
	if !open() {
		t.Fatal("the fixture must exceed one page")
	}
	current[0].Val = "new"
	pages := 1
	for open() {
		if pages++; pages > 100 {
			t.Fatal("the first cycle never closed")
		}
		tick()
	}
	if reads != 1 {
		t.Fatalf("the first cycle read the family %d times over %d pages, want once", reads, pages)
	}
	if got := server[current[0].SessionID+"|"+current[0].Key].Val; got != "old" {
		t.Fatalf("server holds %q for the changed row after the first cycle, want the cycle's read (old)", got)
	}

	// The node goes quiet. The next cycle reads again and ships the change,
	// and only it.
	busy = false
	shipped := tick()
	if reads != 2 {
		t.Fatalf("the next cycle read the family %d times in all, want 2", reads)
	}
	if len(shipped) != 1 || shipped[0] != current[0] {
		t.Fatalf("the next cycle shipped %+v, want only the changed row %+v", shipped, current[0])
	}
	assertServerHolds(t, server, current)
}

// A family the budget starves (the families composed before it took the
// room) keeps its read: while none of its rows fit, a busy node's moving probe
// does not make it read the same window on every tick. Once room comes the
// cycle delivers every row, and the next cycle ships a later change.
func TestSnapshotHeld_StarvedFamilyKeepsItsRead(t *testing.T) {
	fp := "v0"
	installPagingProbe(t, &fp)
	useHeldPagingFamily(t)
	s := &Store{snap: newSnapGate()}
	current := heldRows(60, "old")
	reads := 0
	load := func(context.Context) ([]heldRow, error) {
		reads++
		return append([]heldRow(nil), current...), nil
	}
	const limit = 400
	server := map[string]heldRow{}
	now := time.Now().UTC()
	room := false
	tick := func() []heldRow {
		t.Helper()
		now = now.Add(30 * time.Second)
		fp = fmt.Sprintf("v%d", now.UnixNano()) // the probe moves every tick
		if !s.snap.changed(context.Background(), s, snapFamPagingTest, now) {
			s.snap.commit(now)
			return nil
		}
		rows, err := snapRowsAt(context.Background(), s, snapFamPagingTest, load, now)
		if err != nil {
			t.Fatal(err)
		}
		b := &envelopeBudget{max: limit + pushEnvelopeBudgetReserve, snapshotLimit: limit}
		if !room {
			b.est = limit // another family took this tick's room
		}
		kept := fitSnapshot(s, b, snapFamPagingTest, rows)
		for _, r := range kept {
			server[r.SessionID+"|"+r.Key] = r
		}
		s.snap.commit(now)
		return kept
	}

	for i := 0; i < 5; i++ {
		if got := tick(); len(got) != 0 {
			t.Fatalf("a starved tick shipped %d rows", len(got))
		}
	}
	if reads != 1 {
		t.Fatalf("the starved family read its rows %d times over 5 ticks, want once", reads)
	}
	room = true
	for pages := 1; ; pages++ {
		if pages > 100 {
			t.Fatal("the cycle never closed")
		}
		tick()
		if !s.snap.entries[snapFamPagingTest].open {
			break
		}
	}
	if reads != 1 {
		t.Fatalf("the cycle read the family %d times in all, want once", reads)
	}
	assertServerHolds(t, server, current)

	current[3].Val = "new"
	shipped := tick()
	if reads != 2 {
		t.Fatalf("the next cycle read the family %d times in all, want 2", reads)
	}
	if len(shipped) != 1 || shipped[0] != current[3] {
		t.Fatalf("the next cycle shipped %+v, want only the changed row %+v", shipped, current[3])
	}
	assertServerHolds(t, server, current)
}

// A read taken under other share or scope options is never reused: a new
// audience mid-cycle reads the family again.
func TestSnapshotHeld_NewAudienceReadsAgainMidCycle(t *testing.T) {
	fp := "v0"
	installPagingProbe(t, &fp)
	useHeldPagingFamily(t)
	s := &Store{snap: newSnapGate()}
	reads := 0
	load := func(context.Context) ([]heldRow, error) {
		reads++
		return heldRows(60, "old"), nil
	}
	now := time.Now().UTC()
	tick := func(audience string) {
		t.Helper()
		now = now.Add(30 * time.Second)
		fp = fmt.Sprintf("v%d", now.UnixNano())
		s.snap.useAudience(audience)
		if !s.snap.changed(context.Background(), s, snapFamPagingTest, now) {
			t.Fatal("an open cycle must recompute")
		}
		rows, err := snapRowsAt(context.Background(), s, snapFamPagingTest, load, now)
		if err != nil {
			t.Fatal(err)
		}
		fitSnapshot(s, &envelopeBudget{max: 400 + pushEnvelopeBudgetReserve, snapshotLimit: 400}, snapFamPagingTest, rows)
		s.snap.commit(now)
	}
	tick("full content")
	tick("full content")
	if reads != 1 || !s.snap.entries[snapFamPagingTest].open {
		t.Fatalf("reads = %d, open = %v; want one read and an open cycle", reads, s.snap.entries[snapFamPagingTest].open)
	}
	tick("metadata only")
	if reads != 2 {
		t.Fatalf("reads = %d after the audience changed, want 2", reads)
	}
}
