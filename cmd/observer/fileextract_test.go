package main

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/diag"
	"github.com/marmutapp/superbased-observer/internal/docextractproc"
)

// TestFileExtractionDoctorCheckInProcess (v1.49 r6): doctor names the
// extraction mode; in process is a warning naming the switch. (The child
// mode cannot run here: its child would be this test binary.)
func TestFileExtractionDoctorCheckInProcess(t *testing.T) {
	if _, mode, err := docextractproc.Extractor(func(string) string { return docextractproc.ModeInProcess }); mode != docextractproc.ModeInProcess || err != nil {
		t.Fatalf("mode %q, err %v", mode, err)
	}
	c := fileExtractionDoctorCheck()
	if c.Name != "files.extraction" || c.Status != diag.StatusWarn || !strings.Contains(c.Message, docextractproc.ModeEnv+"="+docextractproc.ModeInProcess) {
		t.Fatalf("doctor line %+v", c)
	}
}
