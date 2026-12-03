//go:build !sbo_omit_benchmark

// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 SuperBased

package store

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// This file pins the daemon CPU lane's two additions to the snapshot gate
// (2026-12-02): a family that must recompute but whose probe has not moved
// reuses its last read (snapRows), and a compose with no snapshot room left
// defers every recompute instead of reading what it cannot ship. Live, the
// security posture and the codeintel dev aggregate ran on every push cycle
// because the family never committed (failed pushes, a backlog filling the
// envelope), which the change probe alone could not prevent.

// TestSnapRows_ReuseRules walks the reuse table: each row is what happens
// between two recomputes of the same family, and whether the second one
// runs the loader again.
func TestSnapRows_ReuseRules(t *testing.T) {
	cases := []struct {
		name string
		// between runs after the first read and before the second compose.
		between  func(g *snapGate, fp *string, perr *error, now *time.Time)
		wantRead bool
	}{
		{"failed push, probe unchanged: reuse", func(*snapGate, *string, *error, *time.Time) {}, false},
		{"probe moved: read", func(_ *snapGate, fp *string, _ *error, _ *time.Time) { *fp = "v2" }, true},
		{"past the freshness floor: read", func(g *snapGate, _ *string, _ *error, now *time.Time) {
			*now = now.Add(g.effectiveMaxSkipAgeLocked())
		}, true},
		{"probe failing: read", func(_ *snapGate, _ *string, perr *error, _ *time.Time) { *perr = errors.New("probe down") }, true},
		{"open page (accepted, not complete): reuse", func(g *snapGate, _ *string, _ *error, _ *time.Time) {
			g.entries[snapFamTest].open = true
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fp, perr := "v1", error(nil)
			installStubProbe(t, &fp, &perr)
			s := &Store{snap: newSnapGate()}
			ctx := context.Background()
			var reads int
			load := func(context.Context) ([]orgcontract.CodeintelDevRow, error) {
				reads++
				return []orgcontract.CodeintelDevRow{{ProjectHash: "p", Language: "go", Files: 3}}, nil
			}
			now := time.Now().UTC()
			if !s.snap.changed(ctx, s, snapFamTest, now) {
				t.Fatal("first sight must recompute")
			}
			if _, err := snapRowsAt(ctx, s, snapFamTest, load, now); err != nil {
				t.Fatal(err)
			}
			// No commit: the push failed (or the family was truncated).
			tc.between(s.snap, &fp, &perr, &now)
			s.snap.beginCompose(nil)
			if !s.snap.changed(ctx, s, snapFamTest, now) {
				t.Fatal("an undelivered family must recompute")
			}
			rows, err := snapRowsAt(ctx, s, snapFamTest, load, now)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].Files != 3 {
				t.Fatalf("rows = %+v, want the one loaded row", rows)
			}
			if got := reads == 2; got != tc.wantRead {
				t.Fatalf("loader ran %d times; want second read = %v", reads, tc.wantRead)
			}
		})
	}
}

// TestSnapRows_CallerCopyNeverWritesTheCache pins that stamping identity on
// the returned rows (what every caller does) leaves the cached read intact.
func TestSnapRows_CallerCopyNeverWritesTheCache(t *testing.T) {
	fp, perr := "v1", error(nil)
	installStubProbe(t, &fp, &perr)
	s := &Store{snap: newSnapGate()}
	ctx := context.Background()
	load := func(context.Context) ([]orgcontract.CodeintelDevRow, error) {
		return []orgcontract.CodeintelDevRow{{ProjectHash: "p"}}, nil
	}
	now := time.Now().UTC()
	s.snap.changed(ctx, s, snapFamTest, now)
	first, _ := snapRowsAt(ctx, s, snapFamTest, load, now)
	first[0].OrgID = "org-a"
	s.snap.beginCompose(nil)
	s.snap.changed(ctx, s, snapFamTest, now)
	second, _ := snapRowsAt(ctx, s, snapFamTest, load, now)
	if second[0].OrgID != "" {
		t.Fatalf("cached row carries a caller's stamp %q", second[0].OrgID)
	}

	// Nested fields (review finding 6, 2026-12-02): a caller that writes
	// INTO a nested slice, a map or a pointer target (what StripSecurityRaw
	// and the normalizers do) must not reach the cache either.
	t.Run("nested", func(t *testing.T) {
		fp, perr := "v1", error(nil)
		installStubProbe(t, &fp, &perr)
		s := &Store{snap: newSnapGate()}
		type inner struct{ Tags []string }
		type nestedRow struct {
			Posture orgcontract.SecurityPostureRow
			Finding orgcontract.SecurityFindingRow
			ByName  map[string]inner
			Ptr     *inner
			Any     any
		}
		fresh := func() []nestedRow {
			return []nestedRow{{
				Posture: orgcontract.SecurityPostureRow{
					Findings:  []orgcontract.SecurityPostureCount{{Category: "secret", Count: 2}},
					Detectors: []string{"security.deps"},
				},
				Finding: orgcontract.SecurityFindingRow{CWE: []string{"CWE-79"}, PathAliases: []string{"a/b.go"}},
				ByName:  map[string]inner{"k": {Tags: []string{"t"}}},
				Ptr:     &inner{Tags: []string{"p"}},
				Any:     []string{"i"},
			}}
		}
		load := func(context.Context) ([]nestedRow, error) { return fresh(), nil }
		now := time.Now().UTC()
		mutate := func(r []nestedRow) {
			r[0].Posture.Findings[0].Count = 99
			r[0].Posture.Detectors[0] = "mutated"
			r[0].Finding.CWE[0] = "mutated"
			r[0].Finding.PathAliases[0] = "mutated"
			r[0].ByName["k"].Tags[0] = "mutated"
			r[0].ByName["new"] = inner{}
			r[0].Ptr.Tags[0] = "mutated"
			r[0].Any.([]string)[0] = "mutated"
		}
		s.snap.changed(ctx, s, snapFamTest, now)
		first, err := snapRowsAt(ctx, s, snapFamTest, load, now)
		if err != nil {
			t.Fatal(err)
		}
		mutate(first) // the fresh read's rows: the cache holds its own copy
		for i := 0; i < 2; i++ {
			s.snap.beginCompose(nil)
			s.snap.changed(ctx, s, snapFamTest, now)
			got, err := snapRowsAt(ctx, s, snapFamTest, load, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, reuses, _ := s.snap.rowCounters(); reuses[string(snapFamTest)] != int64(i+1) {
				t.Fatalf("reuse %d: the cache was not read (reuses %d)", i, reuses[string(snapFamTest)])
			}
			if !reflect.DeepEqual(got, fresh()) {
				t.Fatalf("reuse %d: cached rows were written through a caller's copy:\n got  %+v\n want %+v", i, got, fresh())
			}
			mutate(got) // a cached read's copy: the next reuse must not see it
		}
	})
}

// TestSnapRows_ReusedReadIsNeverMoreThanOneFloorStale pins review finding 4
// (2026-12-02): a read reused across failed pushes is dated from the READ,
// so once it is finally delivered the freshness floor forces a fresh read
// one floor after the read, not one floor after the push.
func TestSnapRows_ReusedReadIsNeverMoreThanOneFloorStale(t *testing.T) {
	fp, perr := "v1", error(nil)
	installStubProbe(t, &fp, &perr)
	s := &Store{snap: newSnapGate()}
	ctx := context.Background()
	reads := 0
	load := func(context.Context) ([]orgcontract.CodeintelDevRow, error) {
		reads++
		return []orgcontract.CodeintelDevRow{{ProjectHash: "p", Files: int64(reads)}}, nil
	}
	floor := s.snap.effectiveMaxSkipAgeLocked()
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

	// The read, then pushes that fail until just inside the floor.
	s.snap.changed(ctx, s, snapFamTest, t0)
	if _, err := snapRowsAt(ctx, s, snapFamTest, load, t0); err != nil {
		t.Fatal(err)
	}
	late := t0.Add(floor - time.Minute)
	s.snap.beginCompose(nil)
	if !s.snap.changed(ctx, s, snapFamTest, late) {
		t.Fatal("an undelivered family must recompute")
	}
	if _, err := snapRowsAt(ctx, s, snapFamTest, load, late); err != nil {
		t.Fatal(err)
	}
	if reads != 1 {
		t.Fatalf("reads = %d, want the t0 read reused", reads)
	}
	s.snap.commit(late) // this push lands: the org now holds the t0 read

	// One floor after the READ the family must be read again, though only a
	// minute has passed since the push and the probe has not moved.
	due := t0.Add(floor)
	s.snap.beginCompose(nil)
	if !s.snap.changed(ctx, s, snapFamTest, due) {
		t.Fatal("one floor after the read, the family was skipped: the org would keep a read older than the floor")
	}
	if _, err := snapRowsAt(ctx, s, snapFamTest, load, due); err != nil {
		t.Fatal(err)
	}
	if reads != 2 {
		t.Fatalf("reads = %d, want a fresh read at the floor", reads)
	}

	// A delivered family's cache is dropped: the next recompute reads.
	s.snap.commit(due)
	if e := s.snap.entries[snapFamTest]; e.rows != nil {
		t.Fatal("a delivered family kept its cached read")
	}
}

// TestSnapRows_OpenCycleDatesFromItsOldestPage: when an open cycle's pages
// come from two reads, the committed fingerprint is dated from the older.
func TestSnapRows_OpenCycleDatesFromItsOldestPage(t *testing.T) {
	fp, perr := "v1", error(nil)
	installStubProbe(t, &fp, &perr)
	s := &Store{snap: newSnapGate()}
	ctx := context.Background()
	load := func(context.Context) ([]orgcontract.CodeintelDevRow, error) {
		return []orgcontract.CodeintelDevRow{{ProjectHash: "p"}}, nil
	}
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	// Page one: read at t0, accepted, the cycle still open.
	s.snap.changed(ctx, s, snapFamTest, t0)
	if _, err := snapRowsAt(ctx, s, snapFamTest, load, t0); err != nil {
		t.Fatal(err)
	}
	s.snap.mu.Lock()
	e := s.snap.entries[snapFamTest]
	e.tick = []snapStaged{{id: "k1"}}
	e.complete, e.committable = false, false
	s.snap.mu.Unlock()
	s.snap.commit(t0.Add(time.Minute))
	if !s.snap.entries[snapFamTest].open {
		t.Fatal("fixture: the cycle did not stay open")
	}
	// Page two: a fresh read (the probe moved), complete.
	fp = "v2"
	t1 := t0.Add(10 * time.Minute)
	s.snap.beginCompose(nil)
	s.snap.changed(ctx, s, snapFamTest, t1)
	if _, err := snapRowsAt(ctx, s, snapFamTest, load, t1); err != nil {
		t.Fatal(err)
	}
	s.snap.commit(t1.Add(time.Minute))
	if got := s.snap.entries[snapFamTest].committedAt; !got.Equal(t0) {
		t.Fatalf("committedAt = %v, want the oldest page's read %v", got, t0)
	}
}

// TestSnapGate_DefersWithNoSnapshotRoom walks the room table: a compose
// whose snapshot budget cannot place even "{}" defers the family without
// touching its state; any room recomputes as before.
func TestSnapGate_DefersWithNoSnapshotRoom(t *testing.T) {
	cases := []struct {
		name      string
		remaining int64
		want      bool
	}{
		{"cursor rows overran the snapshot limit", -48 << 10, false},
		{"exactly spent", 0, false},
		{"one byte", 1, false},
		{"room for {}", snapMinRoomBytes, true},
		{"plenty", 1 << 20, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fp, perr := "v1", error(nil)
			installStubProbe(t, &fp, &perr)
			s := &Store{snap: newSnapGate()}
			b := &envelopeBudget{max: 1 << 20, snapshotLimit: 1 << 20}
			b.est = b.snapshotLimit - tc.remaining
			s.snap.beginCompose(b)
			got := s.snap.changed(context.Background(), s, snapFamTest, time.Now().UTC())
			if got != tc.want {
				t.Fatalf("changed = %v, want %v", got, tc.want)
			}
			if !tc.want {
				// Deferred, not delivered: the commit changes nothing and the
				// family recomputes as soon as a compose has room.
				s.snap.commit(time.Now().UTC())
				s.snap.beginCompose(nil)
				if !s.snap.changed(context.Background(), s, snapFamTest, time.Now().UTC()) {
					t.Fatal("a deferred family was treated as delivered")
				}
				_, _, deferred := s.snap.rowCounters()
				if deferred[string(snapFamTest)] != 1 {
					t.Fatalf("deferred tally = %d, want 1", deferred[string(snapFamTest)])
				}
			}
		})
	}
}

// countingSecurityProviders wraps the envelope fixture's security providers
// with read counters.
func countingSecurityProviders(posture, findings *atomic.Int64) SecurityOrgProviders {
	p := stubEnvelopeSecurityProviders()
	inner, innerF := p.Posture, p.Findings
	p.Posture = func(ctx context.Context, day string, sc SecurityScope) (orgcontract.SecurityPostureRow, bool, error) {
		posture.Add(1)
		return inner(ctx, day, sc)
	}
	p.Findings = func(ctx context.Context, n int, sc SecurityScope) ([]orgcontract.SecurityFindingRow, error) {
		findings.Add(1)
		return innerF(ctx, n, sc)
	}
	return p
}

// TestSelectUnpushedSince_FailedPushesReadAggregatesOnce is the counting test
// of the live defect: five composes whose pushes all fail (no commit) used to
// run the security posture, the findings read and the codeintel dev
// aggregate five times each; with the row cache each runs once, and every
// compose still carries the rows.
func TestSelectUnpushedSince_FailedPushesReadAggregatesOnce(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	seedEveryWireFamily(t, s)
	var posture, findings atomic.Int64
	s.SetSecurityOrgProviders(countingSecurityProviders(&posture, &findings))
	share := envelopeShareOptions()
	const wide = 64 << 20

	const composes = 5
	for i := 0; i < composes; i++ {
		b, err := s.SelectUnpushedSince(ctx, PushCursor{}, wide, "org-1", "dev@acme.example", share, ScopeOptions{})
		if err != nil {
			t.Fatalf("compose %d: %v", i, err)
		}
		if len(b.CodeintelDevRows) == 0 {
			t.Fatalf("compose %d dropped the codeintel dev rows of an undelivered family", i)
		}
		if posture.Load() > 0 && len(b.SecurityPosture) == 0 {
			t.Fatalf("compose %d dropped the security posture of an undelivered family", i)
		}
		// No CommitPushedSnapshots: every push failed.
	}
	reads, reuses, _ := s.snap.rowCounters()
	if got := reads[string(snapFamCodeintelDev)]; got != 1 {
		t.Errorf("codeintel dev aggregate read %d times over %d failed pushes, want 1", got, composes)
	}
	if got := reuses[string(snapFamCodeintelDev)]; got != composes-1 {
		t.Errorf("codeintel dev reuses = %d, want %d", got, composes-1)
	}
	if posture.Load() > 0 {
		if got := posture.Load(); got != 1 {
			t.Errorf("security posture read %d times over %d failed pushes, want 1", got, composes)
		}
		if got := findings.Load(); got != 1 {
			t.Errorf("security findings read %d times over %d failed pushes, want 1", got, composes)
		}
	}
}

// TestSelectUnpushedSince_FullEnvelopeDefersAggregates pins the backlog
// case: when the cursor rows fill the envelope, no snapshot aggregate is
// read at all, and the families recompute on the first compose with room.
func TestSelectUnpushedSince_FullEnvelopeDefersAggregates(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	seedEveryWireFamily(t, s)
	var posture, findings atomic.Int64
	s.SetSecurityOrgProviders(countingSecurityProviders(&posture, &findings))
	share := envelopeShareOptions()

	// Just above the reserve: the first cursor row alone spends the snapshot
	// room (snapshotLimit = maxBytes - pushEnvelopeBudgetReserve).
	tight := int64(pushEnvelopeBudgetReserve + 64)
	b, err := s.SelectUnpushedSince(ctx, PushCursor{}, tight, "org-1", "dev@acme.example", share, ScopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if b.RowCount() == 0 {
		t.Fatal("fixture shipped no cursor row; the deferral assertion would be vacuous")
	}
	reads, _, deferred := s.snap.rowCounters()
	if reads[string(snapFamCodeintelDev)] != 0 || posture.Load() != 0 || findings.Load() != 0 {
		t.Fatalf("aggregates read with no snapshot room: codeintel_dev=%d posture=%d findings=%d",
			reads[string(snapFamCodeintelDev)], posture.Load(), findings.Load())
	}
	if deferred[string(snapFamCodeintelDev)] == 0 {
		t.Fatal("codeintel dev was not recorded as deferred")
	}
	s.CommitPushedSnapshots()

	wide, err := s.SelectUnpushedSince(ctx, PushCursor{}, 64<<20, "org-1", "dev@acme.example", share, ScopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(wide.CodeintelDevRows) == 0 {
		t.Fatal("a deferred family did not recompute once the envelope had room")
	}
}
