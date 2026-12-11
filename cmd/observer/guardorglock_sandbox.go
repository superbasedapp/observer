//go:build !sbo_omit_isolation

package main

import (
	"bytes"

	"github.com/marmutapp/superbased-observer/internal/sandbox"
)

// isSandboxPlaceholder reports whether disk is the placeholder a sandboxed
// terminal's host helper writes at path to keep the tool inside from creating
// that file. It is accepted from any writer, with or without a live
// sandboxed run: the placeholder is inert (no schema, so it lifts no pin;
// TestGovernanceCopyLeavesTheSandboxPlaceholder), so leaving it in place
// grants nothing (ledger SANDHOLD-CLI-1).
func isSandboxPlaceholder(disk []byte, path string) bool {
	return bytes.Equal(disk, sandbox.PlaceholderContent(path))
}
