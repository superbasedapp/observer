package secassess

// The words of a result that depend on who made the run. A run an agent wrote is
// the agent's claims set beside what Observer checked; a run Observer made itself
// (the API access test) has no agent to quote, no basis to set beside the
// evidence and no file an agent could have written. ONE value, the run's Maker
// (Kind.Maker, from the kind's launch shape), picks a whole row of this table, and
// every export and reading takes its sentences from that row. No renderer asks
// which kind it is writing: the table is the only place the two voices differ.
// The web's MAKER_WORDS (web/src/lib/secAssessMaker.ts) says the same sentences
// for the page; maker_words_test.go pins the two together.

// MakerText is the sentences of one maker.
type MakerText struct {
	// Provenance writes the provenance paragraph of the Markdown export.
	Provenance func(run, when string, anyway bool) string
	// SharedLimit says whether the first shared limit (l1, about an agent's file)
	// follows the provenance.
	SharedLimit bool
	// Generator is the lead of the line naming who wrote the file; empty leaves
	// the line out (Observer's own file names Observer, which the provenance says).
	Generator string

	// Summary and method leads of the pen test summary.
	Summary, Method string
	// BandNote is the sentence that says what a band is.
	BandNote string
	// RatingTail follows the two numbers of a rating.
	RatingTail string

	// Target block.
	TargetIntro, Address, StartCommand, StartSource, Started, Health string

	// Coverage matrix.
	CoverageIntro string
	// CoverageHead is the table head of the matrix; the maker with no claim to
	// show (CoverageClaim false) has no claim column.
	CoverageHead  []string
	CoverageClaim bool
	// CoverageLine is the line that says what the run covered, the head of its
	// counts, and the reading of a result with no finding.
	CoverageLine, CoverageCountsHead, ReadingWho string

	// Findings.
	FindingsIntro                                                     string
	Basis                                                             bool
	Route, CWE, Indicator, Evidence, Status, Impact, Fix, CVSS, Repro string

	// Limits written by the maker itself, under their heading.
	LimitsHeading, LimitsLead string

	// RefTally is the lead of the references tally.
	RefTally string
	// JSONNote is the note of the JSON envelope.
	JSONNote string
}

// makerText is the table: the agent's row and Observer's row.
var makerText = map[Maker]MakerText{
	MakerAgent: {
		Provenance: func(run, when string, anyway bool) string {
			s := "Observer wrote this report from the checked copy of " + run + " that it kept. It is not the agent's own report: " +
				"the agent's prose is not carried over, and each sentence of the agent's that appears below is marked as the agent's. " +
				"It was validated " + when + "."
			if anyway {
				s += " It was validated before the run ended, so the agent may not have finished writing the model."
			}
			return s
		},
		SharedLimit: true,
		Generator:   "The agent's file names its generator as: ",
		Summary:     "The agent says: ",
		Method:      "The method the agent says it followed: ",
		BandNote:    "A band is computed by Observer from the agent's likelihood and impact ratings, each from 1 to 5. It is an ordinal heuristic, not a probability and not a CVSS score.",
		RatingTail:  " (the agent's ratings); ",

		TargetIntro:  "Everything here is the agent's account of its own target. Observer does not see the target.",
		Address:      "Address, as the agent says: ",
		StartCommand: "Start command, as the agent says: ",
		StartSource:  "Where the agent found the start command: ",
		Started:      "The agent says the target started: ",
		Health:       "Health check the agent says it used: ",

		CoverageIntro:      "The matrix is the agent's claim for each category, and the word beside it is how Observer reads that claim. It is not a trace of what was tested. ",
		CoverageHead:       []string{"Category", "The agent's claim", "Observer's reading", "Reason, as the agent says"},
		CoverageClaim:      true,
		CoverageLine:       "Covered by the agent: %s.",
		CoverageCountsHead: "%d of %d categories claimed, %d with a logged request",
		ReadingWho:         "The agent wrote",

		FindingsIntro: "Every finding in the model, highest score first and then by id. The basis, the evidence ids and the probe ids are the agent's claims, and this export carries no request log.",
		Basis:         true,
		Route:         "Route, as the agent says: ",
		CWE:           "CWE, as the agent lists them: ",
		Indicator:     "Probe ids of the attack and its control, as the agent names them: ",
		Evidence:      "Evidence ids, as the agent lists them: ",
		Status:        "Status, as the agent says: ",
		Impact:        "The agent says, about the impact: ",
		Fix:           "The agent says, about the fix: ",
		CVSS:          "CVSS 4.0 base vector, as the agent wrote it: ",
		Repro:         "Reproduction steps, as the agent wrote them:",

		LimitsHeading: "The agent's own limits",
		LimitsLead:    "Limits, as the agent wrote them:",
		RefTally:      "The references the agent cited, by what Observer found when it looked at each:",
		JSONNote:      exportNote,
	},
	MakerObserver: {
		Provenance: func(run, when string, _ bool) string {
			return "This test was run by Observer itself, with no agent, and Observer wrote this report from the checked copy of " + run + " that it kept. It was validated " + when + "."
		},
		SharedLimit: false,
		Generator:   "",
		Summary:     "Summary of the run: ",
		Method:      "The method of this run: ",
		BandNote:    "A band is computed by Observer from the likelihood and impact ratings the check gives this kind of mistake, each from 1 to 5. It is an ordinal heuristic, not a probability and not a CVSS score.",
		RatingTail:  " (the check's ratings for this kind of mistake); ",

		TargetIntro:  "The requests went from this machine to the address below. The app was already running; Observer did not start it.",
		Address:      "Address: ",
		StartCommand: "Start command: ",
		StartSource:  "How the app was running: ",
		Started:      "The app answered the run's requests: ",
		Health:       "Health check: ",

		CoverageIntro:      "The matrix is Observer's record of what the run checked, and the word beside it is how Observer reads that record. A check that came out with no mistake in the recorded answers is not a clearance. ",
		CoverageHead:       []string{"Category", "Observer's reading", "Reason"},
		CoverageClaim:      false,
		CoverageLine:       "Covered by this run: %s.",
		CoverageCountsHead: "%d of %d categories tested, %d with a logged request",
		ReadingWho:         "This run recorded",

		FindingsIntro: "Every finding in the model, highest score first and then by id. The request ids are the ones in the run's own request log, which this export does not carry.",
		Basis:         false,
		Route:         "Route: ",
		CWE:           "CWE: ",
		Indicator:     "Request ids of the attack and its control: ",
		Evidence:      "Request ids: ",
		Status:        "Status: ",
		Impact:        "Impact: ",
		Fix:           "Fix: ",
		CVSS:          "CVSS 4.0 base vector: ",
		Repro:         "Reproduction steps, as Observer recorded them:",

		LimitsHeading: "What this test did not do",
		LimitsLead:    "Limits:",
		RefTally:      "The places in the file the run cites, by what Observer found when it looked at each:",
		JSONNote:      "The model is the checked copy of the results of a run Observer made itself, with no agent, as shown here, with recognised secrets hidden while redaction.on is true. redaction.hidden counts what hiding found while this file was made; redaction.markers counts every marker of a hidden secret the file holds, including those hidden when the copy was stored. A token is never kept: a request header that carries one holds its name only.",
	},
}

// maker is the Maker the row belongs to.
func (t MakerText) maker() Maker {
	if t.SharedLimit {
		return MakerAgent
	}
	return MakerObserver
}

// MakerTextOf is the sentences of a maker; anything that is not Observer's reads
// as the agent's, so a run Observer cannot vouch for as its own never speaks as
// Observer.
func MakerTextOf(m Maker) MakerText {
	if t, ok := makerText[m]; ok {
		return t
	}
	return makerText[MakerAgent]
}
