package secassess

import (
	"encoding/json"
	"strconv"
	"strings"
)

// box_known.go keeps a box assessment's dependency and infrastructure findings from
// being added twice when the same finding is already held from a local scan of the
// project (osv-scanner, the linked SCALIBR driver or Trivy run on this machine).
// The comparison is on what the two scans report in the same words: the advisory or
// check id and the file (and, for an infrastructure finding, the line). It runs at
// import time over the findings file the run wrote, so a local scan run before or
// after the assessment is compared with all the same.

// BoxKnown is a finding a local scan already holds, as the import compares it.
type BoxKnown struct {
	// Step is BoxSCA for a vulnerable dependency, BoxIaC for an infrastructure finding.
	Step BoxStep
	// RuleID is the advisory id or the check id; Path the project-relative file; Line
	// the line of an infrastructure finding (a dependency finding is compared on file
	// and advisory only).
	RuleID string
	Path   string
	Line   int
}

// boxKnownStepOfTool is the step a SARIF run's tool name belongs to.
var boxKnownStepOfTool = map[string]BoxStep{"osv-scanner": BoxSCA, "trivy": BoxIaC}

func boxKnownKey(step BoxStep, rule, path string, line int) string {
	k := string(step) + "\x00" + rule + "\x00" + path
	if step == BoxIaC {
		k += "\x00" + strconv.Itoa(max(line, 1))
	}
	return k
}

// BoxDropKnown removes from a findings file (BoxSARIF's own shape) the dependency and
// infrastructure results a local scan already holds, and says how many it removed. A
// run left with no result is removed with them; when nothing is left the file is nil.
// A file that is not in BoxSARIF's shape, a step other than those two and a result
// with no match are returned as they were.
func BoxDropKnown(sarif []byte, known []BoxKnown) ([]byte, int) {
	if len(known) == 0 {
		return sarif, 0
	}
	have := make(map[string]bool, len(known))
	for _, k := range known {
		if k.Step == BoxSCA || k.Step == BoxIaC {
			have[boxKnownKey(k.Step, k.RuleID, k.Path, k.Line)] = true
		}
	}
	var log boxSarifLog
	if err := json.Unmarshal(sarif, &log); err != nil {
		return sarif, 0
	}
	dropped := 0
	runs := log.Runs[:0]
	for _, run := range log.Runs {
		step, ok := boxKnownStepOfTool[strings.ToLower(run.Tool.Driver.Name)]
		if !ok {
			runs = append(runs, run)
			continue
		}
		results := run.Results[:0]
		for _, r := range run.Results {
			path, line := "", 0
			if len(r.Locations) > 0 {
				path = r.Locations[0].Physical.Artifact.URI
				if reg := r.Locations[0].Physical.Region; reg != nil {
					line = reg.StartLine
				}
			}
			if have[boxKnownKey(step, r.RuleID, path, line)] {
				dropped++
				continue
			}
			results = append(results, r)
		}
		if len(results) == 0 {
			continue
		}
		run.Results = results
		runs = append(runs, run)
	}
	if dropped == 0 {
		return sarif, 0
	}
	if len(runs) == 0 {
		return nil, dropped
	}
	log.Runs = runs
	out, err := json.Marshal(log)
	if err != nil {
		return sarif, 0
	}
	return out, dropped
}
