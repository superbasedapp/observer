//go:build !sbo_omit_isolation

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/govern/sidecar"
	"github.com/marmutapp/superbased-observer/internal/sandbox"
)

// Only a build with the sandbox writes the placeholder: with isolation
// compiled out, isSandboxPlaceholder is always false and the file is an
// ordinary stray (guardorglock_sandbox_omit.go).

// TestGovernanceCopyLeavesTheSandboxPlaceholder: the empty-object placeholder
// a sandboxed terminal's host helper creates for a missing exceptions file is
// neither reported nor removed (the helper removes it on exit, and it lifts
// no pin), while any other content still is.
func TestGovernanceCopyLeavesTheSandboxPlaceholder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, config.GovernanceSidecarFilename)
	c := newGovernanceCopy(path)
	file := sidecar.File{Schema: 1, State: "applied", EffectiveHash: "h1", Pinned: map[string]any{"guard.mode": "enforce"}}
	c.write(func() ([]byte, []byte, bool) {
		raw, err := writeGovernanceSidecar(path, file)
		return raw, nil, err == nil
	})
	exPath := sidecar.ExceptionsPath(path)
	placeholder := sandbox.PlaceholderContent(exPath)
	if ex, _ := sidecar.ReadExceptionsBytes(placeholder, "h1"); len(ex) != 0 {
		t.Fatalf("the placeholder lifts pins: %v", ex)
	}
	writeFileT(t, exPath, string(placeholder))
	if repaired := c.repair(); len(repaired) != 0 {
		t.Fatalf("the sandbox placeholder was reported: %v", repaired)
	}
	if _, err := os.Stat(exPath); err != nil {
		t.Fatalf("the sandbox placeholder was removed: %v", err)
	}
	writeFileT(t, exPath, `{"schema":1,"effective_hash":"h1","exceptions":{}}`)
	if repaired := c.repair(); len(repaired) != 1 {
		t.Fatalf("a non-placeholder exceptions file was not reported: %v", repaired)
	}
	if _, err := os.Stat(exPath); !os.IsNotExist(err) {
		t.Fatal("a non-placeholder exceptions file survived")
	}
}
