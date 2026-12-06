package main

import (
	"fmt"
	"os"

	"github.com/marmutapp/superbased-observer/internal/diag"
	"github.com/marmutapp/superbased-observer/internal/docextractproc"
	"github.com/marmutapp/superbased-observer/internal/promptturn"
)

// installFileExtraction sets how this process reads attached files
// (docs/admission-setup.md "Out-of-process extraction"): each file in a
// resource-limited child of this binary by default, in process only under
// OBSERVER_FILE_EXTRACTION=in_process; perTenant is the file-read slots
// one tenant may hold of promptturn.MaxConcurrentFileReads.
func installFileExtraction(perTenant int) {
	promptturn.SetFileReadSlots(promptturn.MaxConcurrentFileReads, perTenant)
	extract, _, err := docextractproc.Extractor(os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "file extraction: the child process cannot be used (%v); reading attached files in process\n", err)
	}
	promptturn.SetFileExtractor(extract)
	// The child's start-up check runs where this binary reads files (the
	// node proxy's admission, obs_wire_proxy.go), never in a hook or a
	// launcher start.
}

// fileExtractionDoctorCheck is the doctor's line for how this binary
// reads attached files, with the child's start-up check run now (v1.49 r6
// D-1).
func fileExtractionDoctorCheck() diag.Check {
	const name = "files.extraction"
	st := docextractproc.CurrentStatus()
	switch {
	case st.Mode == docextractproc.ModeProcess:
		if err := docextractproc.SelfCheck(); err != nil {
			return diag.Check{
				Name: name, Status: diag.StatusFail,
				Message: "attached files: the child process failed its start-up check, so attached files are reported unread",
				Details: []string{err.Error(), "set " + docextractproc.ModeEnv + "=" + docextractproc.ModeInProcess + " in the daemon's environment to read them in process (no OS limits)"},
			}
		}
		return diag.Check{Name: name, Status: diag.StatusOK, Message: "attached files are read in a resource-limited child process (start-up check passed)"}
	case st.Fallback != "":
		return diag.Check{Name: name, Status: diag.StatusWarn, Message: "attached files are read in process: the child process cannot be used", Details: []string{st.Fallback}}
	default:
		return diag.Check{Name: name, Status: diag.StatusWarn, Message: "attached files are read in process (" + docextractproc.ModeEnv + "=" + docextractproc.ModeInProcess + "): the per-document meter alone bounds a hostile file"}
	}
}
