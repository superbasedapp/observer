package codex

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestParseAtEndOfRolloutDoesNoWork pins the caught-up return: a rollout
// parsed from its own size (the watcher's safety-net scan meets every
// rollout this way) yields an empty result at the same offset without
// rebuilding the resume prefix, and the bytes appended afterwards are
// still parsed. Without the return the parse rebuilt the prefix and cached
// it for the path.
func TestParseAtEndOfRolloutDoesNoWork(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "codex", "rollout-gen-timing-real.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ends := recordEnds(body)
	half := ends[len(ends)/2]
	path := filepath.Join(t.TempDir(), "rollout-2026-12-15T10-00-00-0199aaaa-bbbb-7ccc-8ddd-eeeeeeeeeee1.jsonl")
	if err := os.WriteFile(path, body[:half], 0o600); err != nil {
		t.Fatal(err)
	}
	a := New()

	res, err := a.ParseSessionFile(context.Background(), path, half)
	if err != nil {
		t.Fatal(err)
	}
	if res.NewOffset != half || len(res.ToolEvents) != 0 || len(res.TokenEvents) != 0 || len(res.Warnings) != 0 ||
		len(res.SessionLineages) != 0 || len(res.SessionSurfaces) != 0 || len(res.SessionToolVersions) != 0 {
		t.Fatalf("parse at the end of the rollout = %+v, want an empty result at offset %d", res, half)
	}
	resumePrefixes.mu.Lock()
	_, cached := resumePrefixes.entries[path]
	resumePrefixes.mu.Unlock()
	if cached {
		t.Fatal("a parse at the end of the rollout rebuilt and cached the resume prefix")
	}

	// The rollout grows: the new records are parsed as before.
	af, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := af.Write(body[half:]); err != nil {
		t.Fatal(err)
	}
	af.Close()
	grown, err := a.ParseSessionFile(context.Background(), path, half)
	if err != nil {
		t.Fatal(err)
	}
	if grown.NewOffset != int64(len(body)) {
		t.Fatalf("grown rollout parsed to %d, want %d", grown.NewOffset, len(body))
	}
	if len(grown.ToolEvents)+len(grown.TokenEvents) == 0 {
		t.Fatal("grown rollout parsed no events")
	}
}
