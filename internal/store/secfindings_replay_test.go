//go:build !sbo_omit_security

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
)

// assessFinding is an imported assessment finding: rule, file, line, key and
// the second identity.
func assessFinding(root, key, rule, rel string, line int, ctxKey string) secfinding.Finding {
	f := secFinding(root, key)
	f.Rule.ID = rule
	f.Location = secfinding.Location{RelPath: rel, StartLine: line, EndLine: line}
	f.ContextKey = ctxKey
	return f
}

func rowKey(t *testing.T, s *Store, id string) (key, status string, line int) {
	t.Helper()
	if err := s.db.QueryRowContext(context.Background(), `SELECT local_key, status, start_line FROM sec_findings WHERE id = ?`, id).Scan(&key, &status, &line); err != nil {
		t.Fatal(err)
	}
	return key, status, line
}

func secRowCount(t *testing.T, s *Store, root string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sec_findings WHERE project_root_hash = ?`, root).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestReuseSecFindingKeysMovedLine: a finding whose key no row holds (its line
// moved) is given the key of the one row of the same rule and file whose
// context key matches, so the upsert reopens that row instead of adding a
// second; the row itself is never re-keyed.
func TestReuseSecFindingKeysMovedLine(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	const root, rule, ctxA = "p1", "other/assess.pt.cwe-89", "ctx-a"
	id, _, err := s.UpsertSecFinding(ctx, assessFinding(root, "key-l431", rule, "server.py", 431, ctxA), t0)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.CloseSecFindingByReplay(ctx, id, "rp1", "run1", "2026-12-01T09:01:00Z", SecSenderPerson, t0.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("close: %v %v", ok, err)
	}
	// Later: the same flaw at line 440, so its key differs.
	in := []secfinding.Finding{assessFinding(root, "key-l440", rule, "server.py", 440, ctxA)}
	n, err := s.ReuseSecFindingKeys(ctx, root, in)
	if err != nil || n != 1 || in[0].LocalKey != "key-l431" {
		t.Fatalf("reuse: n=%d err=%v key=%q, want the first row's key", n, err, in[0].LocalKey)
	}
	id2, created, err := s.UpsertSecFinding(ctx, in[0], t0.Add(time.Hour))
	if err != nil || created || id2 != id {
		t.Fatalf("upsert: %q created=%v err=%v, want the same row", id2, created, err)
	}
	key, status, line := rowKey(t, s, id)
	if key != "key-l431" || status != "open" || line != 440 || secRowCount(t, s, root) != 1 {
		t.Fatalf("row after the return: key=%q status=%q line=%d rows=%d", key, status, line, secRowCount(t, s, root))
	}
	st, ok, err := s.SecFindingByLocalKey(ctx, root, "key-l431")
	if err != nil || !ok {
		t.Fatalf("state: %v %v", ok, err)
	}
	c, isReplay := ParseSecClosedByReplay(st.LastReopened.Detail)
	if !isReplay || c.Replay != "rp1" || c.Run != "run1" || !strings.HasPrefix(st.LastReopened.Detail, SecReopenedAfterReplay) {
		t.Fatalf("the reopened event reads %q (%+v)", st.LastReopened.Detail, c)
	}
	// The row now stands where the later finding reported it.
	if by, ok, _ := s.SecFindingByPlace(ctx, root, rule, "server.py", 440); !ok || by.ID != id {
		t.Fatalf("by place: %+v %v", by, ok)
	}
}

// TestReuseSecFindingKeysIsCareful: every case that could pair a finding with
// the wrong row, or move a stored row, leaves things as they were.
func TestReuseSecFindingKeysIsCareful(t *testing.T) {
	t.Parallel()
	const root, rule = "p1", "other/assess.pt.cwe-89"
	seed := func(t *testing.T) *Store {
		s, _ := newTestStore(t)
		ctx := context.Background()
		t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
		for _, f := range []secfinding.Finding{
			assessFinding(root, "k-a", rule, "server.py", 10, "ctx-a"),
			assessFinding(root, "k-b", rule, "server.py", 50, "ctx-b"),
			assessFinding(root, "k-twin1", rule, "twin.py", 10, "ctx-twin"),
			assessFinding(root, "k-twin2", rule, "twin.py", 90, "ctx-twin"),
			assessFinding(root, "k-old", rule, "server.py", 70, ""), // written before the context key existed
		} {
			if _, _, err := s.UpsertSecFinding(ctx, f, t0); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}
	cases := []struct {
		name string
		in   []secfinding.Finding
		want []string // the keys after the pre-pass, in order
	}{
		{
			"a key a row holds wins, whatever the context says",
			[]secfinding.Finding{assessFinding(root, "k-a", rule, "server.py", 10, "ctx-b")},
			[]string{"k-a"},
		},
		{
			"another rule is another finding",
			[]secfinding.Finding{assessFinding(root, "k-new", "other/assess.pt.cwe-79", "server.py", 20, "ctx-a")},
			[]string{"k-new"},
		},
		{
			"another file is another finding",
			[]secfinding.Finding{assessFinding(root, "k-new", rule, "other.py", 20, "ctx-a")},
			[]string{"k-new"},
		},
		{
			"no context key: nothing to match by",
			[]secfinding.Finding{assessFinding(root, "k-new", rule, "server.py", 20, "")},
			[]string{"k-new"},
		},
		{
			"a row with no context key is never matched",
			[]secfinding.Finding{assessFinding(root, "k-new", rule, "server.py", 75, "ctx-unseen")},
			[]string{"k-new"},
		},
		{
			"two rows share the context: ambiguous, no match",
			[]secfinding.Finding{assessFinding(root, "k-new", rule, "twin.py", 33, "ctx-twin")},
			[]string{"k-new"},
		},
		{
			"two findings of the batch want one row: neither gets it",
			[]secfinding.Finding{assessFinding(root, "k-new1", rule, "server.py", 20, "ctx-a"), assessFinding(root, "k-new2", rule, "server.py", 30, "ctx-a")},
			[]string{"k-new1", "k-new2"},
		},
		{
			"the row's key is carried by another finding of the batch: that one is the exact match",
			[]secfinding.Finding{assessFinding(root, "k-new", rule, "server.py", 20, "ctx-a"), assessFinding(root, "k-a", rule, "server.py", 10, "ctx-a")},
			[]string{"k-new", "k-a"},
		},
		{
			"two findings, each matching its own row",
			[]secfinding.Finding{assessFinding(root, "k-new1", rule, "server.py", 20, "ctx-a"), assessFinding(root, "k-new2", rule, "server.py", 60, "ctx-b")},
			[]string{"k-a", "k-b"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := seed(t)
			before := secRowCount(t, s, root)
			if _, err := s.ReuseSecFindingKeys(context.Background(), root, c.in); err != nil {
				t.Fatal(err)
			}
			for i, f := range c.in {
				if f.LocalKey != c.want[i] {
					t.Errorf("finding %d has key %q, want %q", i, f.LocalKey, c.want[i])
				}
			}
			// The pre-pass reads only: no row was added, removed or re-keyed.
			if secRowCount(t, s, root) != before {
				t.Error("the pre-pass changed the row count")
			}
			for _, k := range []string{"k-a", "k-b", "k-twin1", "k-twin2", "k-old"} {
				if _, ok, _ := s.SecFindingByLocalKey(context.Background(), root, k); !ok {
					t.Errorf("row %s lost its key", k)
				}
			}
		})
	}
}

// TestCloseSecFindingByReplay: only an open row closes, once, with the
// replay's id, run and time in the event; and the fix observation loop never
// promotes that close to fixed_verified.
func TestCloseSecFindingByReplay(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	id, _, err := s.UpsertSecFinding(ctx, secFinding("p1", "k1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CloseSecFindingByReplay(ctx, "no-such-row", "rp", "run", "t", SecSenderPerson, t0); !errors.Is(err, ErrSecFindingNotFound) {
		t.Fatalf("unknown row: %v", err)
	}
	if ok, err := s.CloseSecFindingByReplay(ctx, id, "rp1", "run1", "2026-12-01T09:00:30Z", SecSenderUnknown, t0.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("close: %v %v", ok, err)
	}
	if ok, err := s.CloseSecFindingByReplay(ctx, id, "rp2", "run1", "2026-12-01T09:05:00Z", SecSenderPerson, t0.Add(2*time.Minute)); err != nil || ok {
		t.Fatalf("a second close: %v %v, want refused", ok, err)
	}
	st, _, _ := s.SecFindingByLocalKey(ctx, "p1", "k1")
	if st.Status != string(policy.FindingStatusNotReproduced) || st.ClosedAt == "" {
		t.Fatalf("state after the close: %+v", st)
	}
	if want := SecClosedByReplayDetail("rp1", "run1", "2026-12-01T09:00:30Z", SecSenderUnknown); st.LastClosed.Detail != want {
		t.Fatalf("closed detail %q, want %q", st.LastClosed.Detail, want)
	}
	ok, err := s.MarkSecFindingFixedVerified(ctx, id, "observed test command", secfinding.FixObservations{TestCommandObserved: true}, t0.Add(time.Hour))
	if err != nil || ok {
		t.Fatalf("fixed_verified over a replay's close: %v %v, want refused", ok, err)
	}
	if _, status, _ := rowKey(t, s, id); status != "not_reproduced" {
		t.Fatalf("status %s", status)
	}
	// A row that is not open is not closed by a replay.
	id2, _, _ := s.UpsertSecFinding(ctx, secFinding("p1", "k2"), t0)
	if err := s.SetSecFindingStatus(ctx, id2, policy.FindingStatusAcceptedRisk, "", t0); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.CloseSecFindingByReplay(ctx, id2, "rp1", "run1", "t", SecSenderPerson, t0); ok {
		t.Fatal("an accepted row was closed by a replay")
	}
}

func TestParseSecClosedByReplay(t *testing.T) {
	t.Parallel()
	d := SecClosedByReplayDetail("rp1", "run 1\n", "2026-12-01T09:00:30Z", SecSenderPerson)
	c, ok := ParseSecClosedByReplay(d)
	if !ok || c.Replay != "rp1" || c.Run != "run1" || c.At != "2026-12-01T09:00:30Z" || c.By != SecSenderPerson {
		t.Fatalf("round trip: %q -> %+v %v", d, c, ok)
	}
	// An event written before the sender was recorded reads with no sender, and an
	// unidentified one says so.
	old := strings.TrimSuffix(d, " by "+SecSenderPerson)
	if c0, ok := ParseSecClosedByReplay(old); !ok || c0.By != "" || c0.Replay != "rp1" {
		t.Fatalf("a close with no sender: %q -> %+v %v", old, c0, ok)
	}
	if cu, ok := ParseSecClosedByReplay(SecClosedByReplayDetail("rp1", "run1", "t", SecSenderUnknown)); !ok || cu.By != SecSenderUnknown {
		t.Fatalf("an unidentified sender: %+v %v", cu, ok)
	}
	if c2, ok := ParseSecClosedByReplay(SecReopenedAfterReplay + strings.TrimPrefix(d, SecClosedByReplay)); !ok || c2 != c {
		t.Fatalf("a reopened detail reads %+v %v", c2, ok)
	}
	for _, bad := range []string{"", "not_reproduced:", "fixed_verified:observed", SecClosedByReplay + "rp1 run run1", SecClosedByReplay + "a b c d e"} {
		if _, ok := ParseSecClosedByReplay(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

// TestReopenSecFindingByReplayClose: a person's reopen moves only a row a replay
// closed (not_reproduced) back to open, records who sent it, and leaves any
// other row alone.
func TestReopenSecFindingByReplayClose(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	id, _, err := s.UpsertSecFinding(ctx, secFinding("p1", "k1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ReopenSecFindingByReplayClose(ctx, id, SecSenderPerson, t0); err != nil || ok {
		t.Fatalf("reopen of an open row: %v %v, want refused", ok, err)
	}
	if ok, err := s.CloseSecFindingByReplay(ctx, id, "rp1", "run1", "2026-12-01T09:00:30Z", SecSenderUnknown, t0.Add(time.Minute)); err != nil || !ok {
		t.Fatalf("close: %v %v", ok, err)
	}
	if ok, err := s.ReopenSecFindingByReplayClose(ctx, id, SecSenderUnknown, t0.Add(2*time.Minute)); err != nil || !ok {
		t.Fatalf("reopen: %v %v", ok, err)
	}
	st, _, _ := s.SecFindingByLocalKey(ctx, "p1", "k1")
	if st.Status != string(policy.FindingStatusOpen) || st.ClosedAt != "" {
		t.Fatalf("state after the reopen: %+v", st)
	}
	if by, ok := ParseSecReopenedBy(st.LastReopened.Detail); !ok || by != SecSenderUnknown || st.LastReopened.Kind != SecEventReopened {
		t.Fatalf("reopened event %+v: sender %q %v, want unknown", st.LastReopened, by, ok)
	}
	if _, ok := ParseSecReopenedBy(SecReopenedAfterReplay + "rp1 run run1 at t"); ok {
		t.Error("a later test's reopen read as a person's")
	}
	if _, err := s.ReopenSecFindingByReplayClose(ctx, "no-such-row", SecSenderPerson, t0); !errors.Is(err, ErrSecFindingNotFound) {
		t.Fatalf("missing row: %v", err)
	}
}

// TestSecFindingByPlaceNeedsOneRow: two rows at one place name nothing.
func TestSecFindingByPlaceNeedsOneRow(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for _, k := range []string{"k1", "k2"} {
		if _, _, err := s.UpsertSecFinding(ctx, assessFinding("p1", k, "r", "a.py", 5, ""), t0); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, _ := s.SecFindingByPlace(ctx, "p1", "r", "a.py", 5); ok {
		t.Fatal("two rows at one place were read as one")
	}
	if _, ok, _ := s.SecFindingByPlace(ctx, "p1", "r", "a.py", 0); ok {
		t.Fatal("line 0 names no place")
	}
}

// TestCloseSecFindingByRerun: a newer API access test closes an open finding to
// not_reproduced, once, with an event that names the newer test; the row never
// moves to fixed_verified after it; a later sighting reopens the row and says it
// came back after a newer test.
func TestCloseSecFindingByRerun(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	const root, rule = "p1", "other/assess.pt.cwe-306"
	id, _, err := s.UpsertSecFinding(ctx, assessFinding(root, "k-api", rule, "openapi.yaml", 12, "ctx-api"), t0)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := s.CloseSecFindingByRerun(ctx, id, "run-2", "run-1", "2026-12-01T09:30:00Z", SecSenderPerson, t0.Add(time.Hour))
	if err != nil || !ok {
		t.Fatalf("close: %v %v", ok, err)
	}
	if again, err := s.CloseSecFindingByRerun(ctx, id, "run-3", "run-1", "2026-12-01T09:40:00Z", SecSenderPerson, t0.Add(2*time.Hour)); err != nil || again {
		t.Fatalf("a second close moved the row: %v %v", again, err)
	}
	if _, err := s.CloseSecFindingByRerun(ctx, "no-such-row", "a", "b", "c", SecSenderPerson, t0); !errors.Is(err, ErrSecFindingNotFound) {
		t.Fatalf("a row the store does not hold: %v", err)
	}
	st, found, err := s.SecFindingByLocalKey(ctx, root, "k-api")
	if err != nil || !found || st.Status != string(policy.FindingStatusNotReproduced) {
		t.Fatalf("state: %+v %v %v", st, found, err)
	}
	c, isRerun := ParseSecClosedByRerun(st.LastClosed.Detail)
	if !isRerun || c.Run != "run-2" || c.Of != "run-1" || c.At != "2026-12-01T09:30:00Z" || c.By != SecSenderPerson {
		t.Fatalf("the closed event reads %q (%+v)", st.LastClosed.Detail, c)
	}
	if _, isReplay := ParseSecClosedByReplay(st.LastClosed.Detail); isReplay {
		t.Error("a close from a newer test reads as a replay's")
	}
	// A fix that follows is not a second look: the row stays not_reproduced.
	if moved, err := s.MarkSecFindingFixedVerified(ctx, id, "observed test command", secfinding.FixObservations{RuleNoLongerFires: true, TestCommandObserved: true}, t0.Add(3*time.Hour)); err != nil || moved {
		t.Fatalf("a close from a newer test was moved to fixed_verified: %v %v", moved, err)
	}
	// The flaw is found again: the row opens and the event names the newer test.
	if _, created, err := s.UpsertSecFinding(ctx, assessFinding(root, "k-api", rule, "openapi.yaml", 12, "ctx-api"), t0.Add(4*time.Hour)); err != nil || created {
		t.Fatalf("upsert: created=%v err=%v", created, err)
	}
	back, _, err := s.SecFindingByLocalKey(ctx, root, "k-api")
	if err != nil || back.Status != "open" {
		t.Fatalf("after the return: %+v %v", back, err)
	}
	r, isRerun := ParseSecClosedByRerun(back.LastReopened.Detail)
	if !isRerun || r.Run != "run-2" || !strings.HasPrefix(back.LastReopened.Detail, SecReopenedAfterRerun) {
		t.Fatalf("the reopened event reads %q (%+v)", back.LastReopened.Detail, r)
	}
}

// TestParseSecClosedByRerun: only the grammar the writer makes is read back.
func TestParseSecClosedByRerun(t *testing.T) {
	good := SecClosedByRerunDetail("r2", "r1", "2026-12-01T09:30:00Z", SecSenderUnknown)
	if c, ok := ParseSecClosedByRerun(good); !ok || c.By != SecSenderUnknown {
		t.Errorf("%q does not read back: %+v %v", good, c, ok)
	}
	noBy := SecClosedByRerunDetail("r2", "r1", "t", "")
	if c, ok := ParseSecClosedByRerun(noBy); !ok || c.By != "" {
		t.Errorf("%q does not read back: %+v %v", noBy, c, ok)
	}
	for _, bad := range []string{"", "not_reproduced:replay rp run r at t", SecClosedByRerun + "r2", SecClosedByRerun + "r2 run r1 at t by", SecClosedByRerun + " run r1 at t", SecClosedByRerun + "r2 run r1 at t extra words here"} {
		if _, ok := ParseSecClosedByRerun(bad); ok {
			t.Errorf("%q was read as a close from a newer test", bad)
		}
	}
	if _, ok := ParseSecClosedByReplay(good); ok {
		t.Error("a replay parser read a newer test's close")
	}
}
