package main

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secscan/osvrecord"
)

// osvRepairedDir is the state subdirectory holding this run's repaired
// inputs (scratch: only publishOSVSet reads them, and the next run
// rewrites them).
const osvRepairedDir = "repaired"

// repairOSVInputs checks every record of each input with the reader
// released agents run and, for an input with records that reader refuses
// as written, points the input at a repaired copy in which only those
// records are rewritten (osvrecord). The upstream object an input came
// from (its source) is unchanged: it is what the base was derived from. An
// input with records that still cannot be read refuses the run, naming
// every such artifact and its count, unless o.AllowUnreadable.
func repairOSVInputs(o osvExportOptions, spec osvSetSpec, inputs []osvInput) ([]osvInput, error) {
	work := filepath.Join(o.State, osvRepairedDir)
	if err := os.MkdirAll(work, 0o700); err != nil {
		return nil, fmt.Errorf("vendorsign %s: %w", spec.verb, err)
	}
	out := make([]osvInput, 0, len(inputs))
	var refused []string
	for _, in := range inputs {
		fixed, err := repairOSVInput(in, filepath.Join(work, spec.baseName(in.key)))
		if err != nil {
			return nil, fmt.Errorf("vendorsign %s: %s: %w", spec.verb, in.key, err)
		}
		if fixed.fix.Unreadable > 0 {
			refused = append(refused, fmt.Sprintf("%s: %d of %d records cannot be read by released agents (%s)",
				spec.baseName(in.key), fixed.fix.Unreadable, fixed.fix.Records, strings.Join(fixed.fix.Examples, ", ")))
		}
		out = append(out, fixed)
	}
	if len(refused) > 0 && !o.AllowUnreadable {
		return nil, fmt.Errorf("vendorsign %s: nothing published, the last output stays; check the records, then publish them with -allow-unreadable if they are as upstream means them:\n  %s",
			spec.verb, strings.Join(refused, "\n  "))
	}
	return out, nil
}

// repairOSVInput checks one input; when a record needs repair it writes the
// repaired export to dst (temp + rename) and returns the input pointing at
// it, with dst's digest.
func repairOSVInput(in osvInput, dst string) (osvInput, error) {
	zr, err := zip.OpenReader(in.path)
	if err != nil {
		return in, fmt.Errorf("%s does not open as a zip: %w", filepath.Base(in.path), err)
	}
	defer func() { _ = zr.Close() }()
	rep, err := osvrecord.CheckExport(&zr.Reader)
	if err != nil {
		return in, err
	}
	in.fix = rep.Stats
	if !rep.NeedsRewrite() {
		return in, nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".*.part")
	if err != nil {
		return in, err
	}
	name := tmp.Name()
	err = osvrecord.WriteRepaired(&zr.Reader, rep, tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, dst)
	}
	if err != nil {
		_ = os.Remove(name)
		return in, fmt.Errorf("repair: %w", err)
	}
	sum, err := hashOSVFile(dst)
	if err != nil {
		return in, err
	}
	in.path, in.sum = dst, sum
	return in, nil
}
