package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	extrunhost "github.com/marmutapp/superbased-observer/internal/extrun/host"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secrulepack"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/opengrep"
)

// The rules' own samples, relative to the repository root: per rule, small
// vulnerable samples ("ruleid:") and safe look-alikes ("ok:"). The
// cross-function ones run only when the pack declares taint_intrafile.
var (
	samplesDir          = filepath.Join("internal", "secrulepack", "testdata", "fixtures")
	samplesIntrafileDir = filepath.Join("internal", "secrulepack", "testdata", "fixtures-intrafile")
)

// sampleKey is one annotated line.
type sampleKey struct {
	rule, file string
	line       int
}

// readSampleMarks reads every sample file of dir into one flat project
// root (root) and returns its marks.
func readSampleMarks(dir, root string) (samples, lookAlikes map[sampleKey]bool, err error) {
	samples, lookAlikes = map[sampleKey]bool{}, map[sampleKey]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(filepath.Join(root, e.Name()), b, 0o600); err != nil {
			return nil, nil, err
		}
		s, l := secrulepack.SampleMarks(e.Name(), b)
		for _, m := range s {
			samples[sampleKey{m.Rule, m.File, m.Line}] = true
		}
		for _, m := range l {
			lookAlikes[sampleKey{m.Rule, m.File, m.Line}] = true
		}
	}
	return samples, lookAlikes, nil
}

// checkSamples runs every rule's own samples through the product's driver
// (the pinned engine at bin, the pack's engine flags, the canary) and
// records each rule's SampleCheck in pack.json. It is not a precision
// figure and never touches one. A result on a line no annotation names is
// an error: the samples must say what each result is.
func checkSamples(p paths, bin string, jobs int, date string) error {
	if bin == "" {
		return fmt.Errorf("samples: -opengrep is required")
	}
	if date == "" {
		date = time.Now().UTC().Format("2006-01-02")
	}
	if _, err := time.Parse("2006-01-02", date); err != nil {
		return fmt.Errorf("samples: -date %q is not YYYY-MM-DD", date)
	}
	abs, err := filepath.Abs(bin)
	if err != nil {
		return err
	}
	if filepath.Base(abs) != "opengrep" {
		return fmt.Errorf("samples: the binary must be named opengrep (got %s)", filepath.Base(abs))
	}
	if err := os.Setenv("PATH", filepath.Dir(abs)+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
		return err
	}
	pack, err := secrulepack.Floor()
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "seccorpus-samples-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	packDir, root, out := filepath.Join(work, "pack"), filepath.Join(work, "samples"), filepath.Join(work, "out")
	for _, d := range []string{root, out} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if err := writePack(pack, packDir); err != nil {
		return err
	}
	dirs := []string{samplesDir}
	if pack.Manifest.TaintIntrafile {
		dirs = append(dirs, samplesIntrafileDir)
	}
	samples, lookAlikes := map[sampleKey]bool{}, map[sampleKey]bool{}
	for _, d := range dirs {
		s, l, err := readSampleMarks(d, root)
		if err != nil {
			return fmt.Errorf("samples: %w", err)
		}
		for k := range s {
			samples[k] = true
		}
		for k := range l {
			lookAlikes[k] = true
		}
	}
	d := opengrep.New(opengrep.Env{
		Runner: extrunhost.NewRunner(extrunhost.Options{}),
		Pack:   pack, PackDir: packDir, CacheDir: filepath.Join(work, "engine"), OutDir: out,
		State: &memState{}, ReadFile: readCapped, Jobs: jobs, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
	})
	res, _, err := d.ScanFiles(context.Background(), secscan.Target{ProjectRoot: root, Scope: policy.FindingScopeManual})
	if err != nil {
		return fmt.Errorf("samples: the scan failed: %w", err)
	}
	if o := res.Coverage.Outcome; o != secscan.OutcomeFindings {
		return fmt.Errorf("samples: the scan ended %s (%s), not with findings: nothing is recorded", o, res.Coverage.Reason)
	}
	engine := "opengrep " + res.Engine.Version
	if res.Engine.Version == "" {
		return fmt.Errorf("samples: the driver reported no engine version")
	}
	got := map[sampleKey]bool{}
	var unexplained []string
	for _, f := range res.Findings {
		k := sampleKey{f.Rule.ID, f.Location.RelPath, f.Location.StartLine}
		got[k] = true
		if !samples[k] && !lookAlikes[k] {
			unexplained = append(unexplained, fmt.Sprintf("%s at %s:%d", k.rule, k.file, k.line))
		}
	}
	if len(unexplained) > 0 {
		sort.Strings(unexplained)
		return fmt.Errorf("samples: %d results on lines no annotation names (say what each is): %s", len(unexplained), strings.Join(unexplained, "; "))
	}
	checks := map[string]*secrulepack.SampleCheck{}
	for k := range samples {
		c := checks[k.rule]
		if c == nil {
			c = &secrulepack.SampleCheck{Date: date, Engine: engine}
			checks[k.rule] = c
		}
		c.Samples++
		if got[k] {
			c.Fired++
		}
	}
	for k := range lookAlikes {
		c := checks[k.rule]
		if c == nil {
			c = &secrulepack.SampleCheck{Date: date, Engine: engine}
			checks[k.rule] = c
		}
		c.LookAlikes++
		if !got[k] {
			c.Quiet++
		}
	}
	failed := 0
	err = editManifest(p, func(man *secrulepack.Manifest) error {
		for i := range man.Rules {
			r := &man.Rules[i]
			c := checks[r.ID]
			if c == nil || c.Samples == 0 || c.LookAlikes == 0 {
				// No sample or no look-alike: no record, never a pass.
				r.SampleCheck = nil
				fmt.Printf("%-40s no own sample or no look-alike: not recorded\n", r.ID)
				failed++
				continue
			}
			r.SampleCheck = c
			if !c.Passed() {
				failed++
			}
			fmt.Printf("%-40s fired %d of %d samples, quiet on %d of %d look-alikes\n", r.ID, c.Fired, c.Samples, c.Quiet, c.LookAlikes)
		}
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Printf("%s, %d rules; %d did not fire on every sample or stay quiet on every look-alike\n", engine, len(pack.Manifest.Rules), failed)
	return nil
}
