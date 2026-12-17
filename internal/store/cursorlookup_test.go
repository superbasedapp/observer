package store

import (
	"context"
	"testing"
)

// TestGetCursorPreparesItsLookupOnceAndSeesEveryChange checks that
// GetCursor keeps one prepared statement across calls, and that the
// statement is not a cache: each change to the cursor between two calls is
// in the next answer.
func TestGetCursorPreparesItsLookupOnceAndSeesEveryChange(t *testing.T) {
	t.Parallel()
	s, _ := newTestStore(t)
	ctx := context.Background()
	const path = "/home/u/.claude/projects/p/s.jsonl"

	steps := []struct {
		name   string
		change func() error
		want   int64
	}{
		{"no row yet", func() error { return nil }, 0},
		{"set", func() error { return s.SetCursor(ctx, path, 120) }, 120},
		{"advance", func() error { return s.SetCursor(ctx, path, 480) }, 480},
		{"rewind", func() error { return s.RewindCursor(ctx, path, 64) }, 64},
		{"delete", func() error { return s.DeleteCursor(ctx, path) }, 0},
		{"set again", func() error { return s.SetCursor(ctx, path, 7) }, 7},
	}
	var first any
	for _, st := range steps {
		if err := st.change(); err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		got, err := s.GetCursor(ctx, path)
		if err != nil {
			t.Fatalf("%s: GetCursor: %v", st.name, err)
		}
		if got != st.want {
			t.Errorf("%s: GetCursor = %d, want %d", st.name, got, st.want)
		}
		stmt := s.cursorLookup.stmt.Load()
		if stmt == nil {
			t.Fatalf("%s: GetCursor left no prepared statement", st.name)
		}
		if first == nil {
			first = stmt
		} else if any(stmt) != first {
			t.Errorf("%s: GetCursor prepared its lookup again", st.name)
		}
	}
}

// TestGetCursorOnAStructLiteralStore keeps the zero value usable: a Store
// built without New prepares its lookup on first use too.
func TestGetCursorOnAStructLiteralStore(t *testing.T) {
	t.Parallel()
	_, db := newTestStore(t)
	s := &Store{db: db}
	ctx := context.Background()
	if err := s.SetCursor(ctx, "/x.jsonl", 9); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCursor(ctx, "/x.jsonl")
	if err != nil || got != 9 {
		t.Fatalf("GetCursor = %d, %v; want 9, nil", got, err)
	}
}
