//go:build !sbo_omit_security

package secassesssvc

import (
	"sort"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
)

// api_rerun.go is the service half of closing an API access test's finding from
// a newer test (security assessments, F7). The requests of such a test are
// Observer's own, so there is nothing to replay; what a person can do instead is
// run the test again once the app is fixed, and the newer run's own result for
// the same operation and check is the evidence. This file reads the stored runs
// and results and fills secassess.RerunFacts; the rules that decide are the
// close table in secassess (DecideClose with CloseBasisRerun), not here.

// RerunSource is one finished API access test as a close reads it: the run
// record and its results file.
type RerunSource struct {
	Run     Run
	Results secassessapi.ResultsFile
	Info    APIInfo
	Ended   time.Time
}

// IsAPITest says the run is an API access test.
func (r Run) IsAPITest() bool { return r.Runner != nil && r.Runner.API != nil }

// RerunSourceOf reads one API access test's results and record. ok is false for
// a run that is not an API access test, that did not finish, or whose results
// cannot be read.
func RerunSourceOf(side *SideData, run Run) (RerunSource, bool) {
	if !run.IsAPITest() || run.Runner.Phase != string(secassess.RunnerEnded) || run.Runner.EndedAt.IsZero() {
		return RerunSource{}, false
	}
	f, ok := ReadAPIResults(side, run.ID)
	if !ok {
		return RerunSource{}, false
	}
	return RerunSource{Run: run, Results: f, Info: *run.Runner.API, Ended: run.Runner.EndedAt}, true
}

// RerunSources reads the finished API access tests of a project, oldest first.
func RerunSources(runs []Run, side *SideData, projectRootHash string) []RerunSource {
	var out []RerunSource
	for _, r := range runs {
		if r.ProjectRootHash != projectRootHash {
			continue
		}
		if s, ok := RerunSourceOf(side, r); ok {
			out = append(out, s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Ended.Before(out[j].Ended) })
	return out
}

// checkOf finds the operation and check a finding came from in a results file:
// the one result that names the finding. ok is false when none does.
func checkOf(f secassessapi.ResultsFile, finding string) (op, check string, ok bool) {
	if finding == "" {
		return "", "", false
	}
	for _, r := range f.Results {
		if r.Finding == finding && r.Op != "" && r.Check != "" {
			return r.Op, r.Check, true
		}
	}
	return "", "", false
}

// rowOf is the result a run holds for an operation and check. When it has none
// for the check, the operation's own row (the one that stands for the whole
// operation: skipped as a whole, or not reached) speaks for it.
func rowOf(f secassessapi.ResultsFile, op, check string) (secassessapi.Result, bool) {
	var whole *secassessapi.Result
	for i := range f.Results {
		r := &f.Results[i]
		if r.Op != op {
			continue
		}
		if r.Check == check {
			return *r, true
		}
		if r.Check == secassessapi.CheckAll {
			whole = r
		}
	}
	if whole != nil {
		return *whole, true
	}
	return secassessapi.Result{}, false
}

// lackingAccount names the first account slot a check needs that the run did not
// have, in words; "" when it had them all.
func lackingAccount(info APIInfo, op, check string) string {
	have := map[string]bool{}
	for _, a := range info.Accounts {
		have[a.Slot] = true
	}
	for _, slot := range secassessapi.CheckSlots(check, secassessapi.SafeMethod(secassessapi.OpMethod(op))) {
		if !have[slot] {
			return secassessapi.SlotWords(slot)
		}
	}
	return ""
}

// RerunFactsFor fills the facts of a close of finding (the id the run that found
// it gave it) from a newer test. found is that run; all are the finished API
// access tests of the project; since is the later of the finding's last sighting
// and its last reopening (zero when neither is readable). The newer test is the
// latest of the same file and address that ended after since and after the run
// that found the finding.
func RerunFactsFor(finding string, found RerunSource, all []RerunSource, since time.Time) secassess.RerunFacts {
	op, check, known := checkOf(found.Results, finding)
	out := secassess.RerunFacts{Known: known}
	if !known {
		return out
	}
	var newer *RerunSource
	for i := range all {
		c := &all[i]
		if c.Run.ID == found.Run.ID || c.Info.Spec != found.Info.Spec || c.Info.Base != found.Info.Base {
			continue
		}
		if !c.Ended.After(found.Ended) || (!since.IsZero() && !c.Ended.After(since)) {
			continue
		}
		if newer == nil || c.Ended.After(newer.Ended) {
			newer = c
		}
	}
	if newer == nil {
		return out
	}
	out.Newer, out.Run, out.EndedAt = true, newer.Run.ID, newer.Ended.UTC().Format(time.RFC3339)
	row, ok := rowOf(newer.Results, op, check)
	if !ok {
		out.Missing = true
		return out
	}
	out.State, out.Code, out.Words = row.State, row.Code, row.Words
	// What the check needed and was given is read only where it decides the
	// reading: a call that was skipped or does not apply needed nothing.
	out.SameRecord = true
	if row.State == secassessapi.StateClear || row.State == secassessapi.StateNotChecked {
		out.Lacking = lackingAccount(newer.Info, op, check)
		out.SameRecord = found.Info.Records[op] == newer.Info.Records[op]
	}
	return out
}
