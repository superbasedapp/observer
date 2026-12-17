package secreach

import "strings"

// affected.go is the function-list half of the tier for npm and PyPI: an
// affected-functions record (internal/secaffected) lists the functions an
// app calls to reach an advisory's flaw, and the matcher
// (internal/secaffectedmatch) follows the app's own imports to them. Its
// runs are stored beside the Go symbol checks (SymbolRun, Source
// SourceAffectedFunctions) and combined here by their own table, which
// differs from applyRules in one way that matters: it only ever raises a
// finding's order. A list can leave a function out, so "imported, no call
// found" is never "not called", and nothing here closes, hides or lowers a
// finding.

// SourceAffectedFunctions: the affected-functions matcher over the app's
// own files, one run per lockfile or manifest (Target).
const SourceAffectedFunctions = "affected-functions"

// VerdictNoCallFound: the app imports the package but no call to a listed
// function was found. Never read as "not called" or "not affected".
const VerdictNoCallFound SymbolVerdict = "no_call_found"

// The function list's "not checked" reasons (SymbolRecord.Reason,
// SymbolRun.Reason on an affected-functions run).
const (
	// ReasonNoUsefulList: the record says no function list helps for this
	// advisory (configuration, install-time or whole-package flaws).
	ReasonNoUsefulList Reason = "no_useful_list"
	// ReasonCouldNotTell: the reviewers did not agree on a list.
	ReasonCouldNotTell Reason = "could_not_tell"
	// ReasonListStale: the advisory on this machine changed after the list
	// was made.
	ReasonListStale Reason = "list_stale"
	// ReasonPackageNotImported: no app file imports the package or a
	// listed module, so no call was looked for.
	ReasonPackageNotImported Reason = "package_not_imported"
	// ReasonAppFilesIncomplete: not every app file could be read or parsed
	// (a size bound, a parse failure).
	ReasonAppFilesIncomplete Reason = "app_files_incomplete"
	// ReasonParserUnavailable: the parser could not start on this machine.
	ReasonParserUnavailable Reason = "parser_unavailable"
	// ReasonNotInBuild: this build leaves code intelligence out
	// (-tags sbo_omit_codeintel), so it has no parser to read the app.
	ReasonNotInBuild Reason = "not_in_build"
)

func init() {
	reasonText[ReasonNoUsefulList] = "the advisory has no useful function list"
	reasonText[ReasonCouldNotTell] = "the reviewers could not agree on a list"
	reasonText[ReasonListStale] = "the advisory changed after the list was made"
	reasonText[ReasonPackageNotImported] = "the app's own files do not import it"
	reasonText[ReasonAppFilesIncomplete] = "not every app file could be read"
	reasonText[ReasonParserUnavailable] = "the parser could not start"
	reasonText[ReasonNotInBuild] = "the parser is not part of this build"
}

// maxLooked bounds the functions a label names.
const maxLooked = 6

// affectedAnswer is one covered path's answer from an affected-functions
// run.
type affectedAnswer struct {
	run SymbolRun
	rec SymbolRecord
}

// affectedFacts are what affectedRules read.
type affectedFacts struct {
	answers []affectedAnswer
}

func (a affectedFacts) first(when func(SymbolRecord) bool) (affectedAnswer, bool) {
	for _, x := range a.answers {
		if when(x.rec) {
			return x, true
		}
	}
	return affectedAnswer{}, false
}

// affectedRule is one row of the function-list combination table. Make
// builds the tier the answer stands for; the caller keeps the base when
// that would rank lower.
type affectedRule struct {
	Name string
	When func(SymbolRecord) bool
	Make func(base Tier, x affectedAnswer) Tier
}

func calledBy(test bool) func(SymbolRecord) bool {
	return func(r SymbolRecord) bool { return r.Verdict == VerdictCalled && r.TestsOnly == test }
}

// affectedRules is walked top-down (one test case per row in
// affected_test.go).
var affectedRules = []affectedRule{
	{
		Name: "your app calls this",
		When: calledBy(false),
		Make: func(_ Tier, x affectedAnswer) Tier { return calledTier(x) },
	},
	{
		Name: "only tests call it",
		When: calledBy(true),
		Make: func(_ Tier, x affectedAnswer) Tier { return calledTier(x) },
	},
	{
		Name: "imported, no call found",
		When: func(r SymbolRecord) bool { return r.Verdict == VerdictNoCallFound },
		Make: func(_ Tier, x affectedAnswer) Tier {
			return Tier{
				Level: Imported, Source: SourceAffectedFunctions, Target: x.run.Target, TestsOnly: x.rec.TestsOnly,
				Match: x.rec.Module, NoCallFound: true, Looked: lookedList(x.rec.Looked), Credit: x.rec.Credit,
			}
		},
	},
	{
		Name: "not checked",
		When: func(r SymbolRecord) bool { return r.Verdict == VerdictUnknown },
		Make: func(base Tier, x affectedAnswer) Tier {
			base.FunctionNote = x.rec.Reason
			return base
		},
	},
}

func calledTier(x affectedAnswer) Tier {
	return Tier{
		Level: Called, Source: SourceAffectedFunctions, Target: x.run.Target, TestsOnly: x.rec.TestsOnly,
		Match: x.rec.Symbol, At: x.rec.At, In: x.rec.In, Credit: x.rec.Credit,
	}
}

// applyAffected combines a finding's tier with the affected-functions
// runs that covered it. It never returns a tier that ranks below base
// (SortRank) and never NotCalled: an answer that would rank lower is kept
// as a note on base instead.
func applyAffected(base Tier, q SymbolQuery, runs []SymbolRun) Tier {
	ids := make(map[string]bool, len(q.IDs))
	for _, id := range q.IDs {
		ids[id] = true
	}
	var a affectedFacts
	for _, p := range q.Paths {
		for _, r := range runs {
			if r.Target != p {
				continue
			}
			if r.Reason != "" {
				a.answers = append(a.answers, affectedAnswer{run: r, rec: SymbolRecord{Verdict: VerdictUnknown, Reason: r.Reason}})
				continue
			}
			for _, rec := range r.Records {
				if !ids[rec.ID] || rec.Module != q.Module || (q.Version != "" && rec.Version != "" && rec.Version != q.Version) {
					continue
				}
				a.answers = append(a.answers, affectedAnswer{run: r, rec: rec})
			}
		}
	}
	for _, rule := range affectedRules {
		x, ok := a.first(rule.When)
		if !ok {
			continue
		}
		t := rule.Make(base, x)
		if (t.Level != NotCalled || base.Level == NotCalled) && t.SortRank() >= base.SortRank() {
			return t
		}
		return withAnswer(base, rule.Name, t)
	}
	return base
}

// withAnswer keeps base's place and says what the list found.
func withAnswer(base Tier, answer string, t Tier) Tier {
	base.FunctionAnswer = answer
	if t.Level == Called {
		base.FunctionMatch, base.At, base.In = t.Match, t.At, t.In
	}
	base.Looked, base.Credit = t.Looked, t.Credit
	return base
}

// isAffectedRun reports a run of the affected-functions matcher.
func isAffectedRun(r SymbolRun) bool { return r.Source == SourceAffectedFunctions }

// functionText is the function list's part of a label.
func (t Tier) functionText() string {
	var b strings.Builder
	switch {
	case t.Source == SourceAffectedFunctions && t.NoCallFound:
		b.WriteString(lookedText(t.Looked))
	case t.FunctionAnswer != "":
		b.WriteString("; function list: " + t.FunctionAnswer)
		if t.FunctionMatch != "" {
			b.WriteString(": " + whereText(t.FunctionMatch, t.At, t.In))
		}
		b.WriteString(lookedText(t.Looked))
	case t.FunctionNote != "":
		if txt, ok := reasonText[t.FunctionNote]; ok {
			b.WriteString("; function list not checked: " + txt)
		} else {
			b.WriteString("; function list not checked")
		}
	}
	if t.Credit != "" && (t.Source == SourceAffectedFunctions || t.FunctionAnswer != "") {
		b.WriteString("; list from " + t.Credit)
	}
	return b.String()
}

func lookedText(looked string) string {
	if looked == "" {
		return ""
	}
	return "; looked for " + looked
}

// lookedList is the functions looked for as one bounded phrase.
func lookedList(looked []string) string {
	if len(looked) > maxLooked {
		return strings.Join(looked[:maxLooked], ", ") + " and others"
	}
	return strings.Join(looked, ", ")
}

// whereText is "yaml.load at app.py:4, in load_config".
func whereText(match, at, in string) string {
	s := match
	if at != "" {
		s += " at " + at
	}
	if in != "" {
		s += ", in " + in
	}
	return s
}
