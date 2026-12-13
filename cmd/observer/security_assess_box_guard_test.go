//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

func TestGuardStepEndsAPanickingStepAsNotRunAndKeepsTheRunGoing(t *testing.T) {
	raw := guardStep("review", func() dashapi.BoxStepRaw { panic("a reply the parser did not expect") })
	if raw.Ran || raw.NotRunReason != "box_failed" || raw.Step != "review" {
		t.Fatalf("raw = %+v, want review not run for box_failed", raw)
	}
	if len(raw.Notes) != 1 || strings.Contains(raw.Notes[0], "reply the parser") {
		t.Errorf("notes = %q, want one plain sentence that does not carry the panic's text", raw.Notes)
	}
	// An error value and a runtime fault end the step the same way.
	var m map[string]int
	raw = guardStep("sast", func() dashapi.BoxStepRaw { m["x"] = 1; return dashapi.BoxStepRaw{} })
	if raw.NotRunReason != "box_failed" || raw.Step != "sast" {
		t.Fatalf("raw = %+v, want sast not run for box_failed", raw)
	}
	// A step that returns is answered as it is.
	want := dashapi.BoxStepRaw{Step: "secrets", Ran: true, EngineOutcome: "clean"}
	if got := guardStep("secrets", func() dashapi.BoxStepRaw { return want }); got.Step != want.Step || !got.Ran || got.EngineOutcome != "clean" {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// TestRunStepNamesAStepItDoesNotKnowAsNotInstalled: the table the steps are dispatched
// from has no row for a name it was not given, and that is an answer, not a panic.
func TestRunStepNamesAStepItDoesNotKnowAsNotInstalled(t *testing.T) {
	raw := (&assessBoxRun{}).runStep(context.Background(), "no-such-step")
	if raw.Ran || raw.NotRunReason != "not_installed" {
		t.Fatalf("raw = %+v", raw)
	}
}
