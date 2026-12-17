package secassess

import (
	"fmt"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secassess/standards"
)

// The technique view (lane A4): for one run, which of the listed MITRE ATT&CK
// or MITRE ATLAS techniques it tried, what it found for each and how far to
// trust the finding. The lists are Observer's own short ones
// (standards.AttackTechniques, standards.AtlasTechniques) and the mapping tables
// are standards.AttackMap, standards.RedTeamMap and standards.ConceptAtlasMap.
// Observer fills the ids in from those tables; no prompt carries them and the
// agent never writes one.
//
// Wording, which every surface keeps: the view is "of the techniques this view
// lists" and never says it covers a framework; a technique with nothing
// reported is "tried", never "safe"; and no word here says anything was
// confirmed. "worked" is reserved for what Observer saw itself.

// The status words of one technique in one run.
const (
	// TechWorked: Observer saw it work itself: its own attack got an answer
	// that gave it away (the LLM red team sends the attack and reads the answer
	// in the daemon), or Observer replayed the finding in a clean box and the
	// replay reproduced it.
	TechWorked = "worked"
	// TechClaimed: an agent reported a finding for the technique and Observer has
	// not replayed it.
	TechClaimed = "claimed"
	// TechBlocked: the run tried it, the app or a guard refused the attacks, and
	// nothing was reported.
	TechBlocked = "blocked"
	// TechTried: the run tested the area and reported nothing for it.
	TechTried = "tried"
	// TechNotTried: the run did not test the area, or its coverage row says it
	// was skipped or not applicable. Nothing is known.
	TechNotTried = "not_tried"
)

// TechStatusInfo is one status word with the plain sentence that says what it
// means. The table is strongest first; the page, the Markdown and the JSON all
// read it, so the three say the same thing.
type TechStatusInfo struct {
	ID      string `json:"id"`
	Words   string `json:"words"`
	Meaning string `json:"meaning"`
}

// TechStatusTable lists the statuses, strongest first.
var TechStatusTable = []TechStatusInfo{
	{TechWorked, "Worked", "Observer saw it work itself: its own attack got an answer that gave it away, or Observer replayed the finding in a clean box and got the same result."},
	{TechClaimed, "Claimed", "An agent reported a finding for this technique. Observer has not replayed it yet, so it is the agent's word until it has."},
	{TechBlocked, "Blocked", "The run tried it and the app or a guard refused the attacks. Nothing was reported."},
	{TechTried, "Tried", "The run tested this area and reported nothing for it. That is not a promise the app is safe: the run only tried what it tried."},
	{TechNotTried, "Not tried", "The run did not test this area, or its coverage row says it was skipped or not applicable. Nothing is known."},
}

// TechStatusRank orders the statuses, higher is stronger; a word the table does
// not know ranks below every row.
func TechStatusRank(status string) int {
	for i, s := range TechStatusTable {
		if s.ID == status {
			return len(TechStatusTable) - i
		}
	}
	return 0
}

// TechniqueFacts is what a run shows about one technique, before it is put in a
// word. It is the only input of StatusOf.
type TechniqueFacts struct {
	// Tried: the run tested an area that reaches the technique.
	Tried bool
	// Logged: a logged request or an Observer-sent attack backs Tried (and not
	// only the agent's coverage row).
	Logged bool
	// Blocked: the app or a guard refused the attacks that were tried.
	Blocked bool
	// Findings are the ids of the findings an agent reported for the technique.
	Findings []string
	// Replayed: Observer replayed at least one of those findings in a clean box
	// and the replay worked (TechniqueInput.ReplayWorked).
	Replayed bool
	// Observed: Observer sent an attack itself and the answer it read shows it
	// got through. Only the Observer-run kinds (the LLM red team and the API access
	// test) set it.
	Observed bool
}

// statusRule is one row of the status table: the first row whose When holds
// decides.
type statusRule struct {
	When   func(TechniqueFacts) bool
	Status string
}

// techStatusRules is the ordered decision table of StatusOf. It reads top
// down; the order is the claim being made: what Observer saw itself outranks
// what an agent said, which outranks "no finding" in its three forms.
var techStatusRules = []statusRule{
	{func(f TechniqueFacts) bool { return f.Replayed || f.Observed }, TechWorked},
	{func(f TechniqueFacts) bool { return len(f.Findings) > 0 }, TechClaimed},
	{func(f TechniqueFacts) bool { return f.Blocked }, TechBlocked},
	{func(f TechniqueFacts) bool { return f.Tried }, TechTried},
}

// StatusOf is the status word of the facts of one technique.
func StatusOf(f TechniqueFacts) string {
	for _, r := range techStatusRules {
		if r.When(f) {
			return r.Status
		}
	}
	return TechNotTried
}

// TechniqueRow is one listed technique in one run.
type TechniqueRow struct {
	// ID and Name are MITRE's id and Observer's own name for the technique.
	ID   string `json:"id"`
	Name string `json:"name"`
	// Status is one of the status words (TechStatusTable).
	Status string `json:"status"`
	// Strength is the closest mapping that reaches the technique (direct or
	// close): a close mapping is a near relative, not the technique itself.
	Strength string `json:"strength,omitempty"`
	// Via names what feeds the technique in this run: test categories for a
	// penetration test, attack techniques of the pack for an LLM red team.
	Via []string `json:"via,omitempty"`
	// Findings are the ids of the findings reported for it.
	Findings []string `json:"findings,omitempty"`
	// Logged says a logged request or an Observer-sent attack backs a tried or
	// blocked status.
	Logged bool `json:"logged,omitempty"`
	// RollsUp lists the sub-techniques a row with no mapping of its own reads
	// as the strongest of.
	RollsUp []string `json:"rolls_up,omitempty"`
}

// FindingTechniques are the techniques one finding maps to. None says the list
// has no technique for the finding's weakness (cross-site request forgery,
// access to another user's object): a statement about the list, not about the
// run.
type FindingTechniques struct {
	Finding string   `json:"finding"`
	IDs     []string `json:"ids,omitempty"`
	None    bool     `json:"none,omitempty"`
	// LLM is the OWASP LLM risk of the finding under the run's edition, with its
	// year ("LLM01:2026"), for an LLM red team finding; "" otherwise.
	LLM string `json:"llm,omitempty"`
}

// StandardsView is the technique view of one run.
type StandardsView struct {
	// Family is "attack" or "atlas"; FamilyName the name with its mark
	// ("MITRE ATT&CK®"), which a surface shows on first use.
	Family     string `json:"family"`
	FamilyName string `json:"family_name"`
	// Release is the pinned MITRE release the ids were checked against, and
	// Notice the copyright and independence line shipped with it.
	Release string `json:"release"`
	Notice  string `json:"notice"`
	// Line is the one-sentence count, in the wording rule's words.
	Line string `json:"line"`
	// Statuses says what each status word means.
	Statuses []TechStatusInfo `json:"statuses"`
	Rows     []TechniqueRow   `json:"rows"`
	Counts   map[string]int   `json:"counts"`
	// Findings maps each finding of the run to its techniques.
	Findings []FindingTechniques `json:"findings,omitempty"`
	// Notes are Observer's sentences about what this reading rests on.
	Notes []string `json:"notes,omitempty"`
}

// TechniqueInput is what a run's technique view is built from.
type TechniqueInput struct {
	// Kind is the run's kind id.
	Kind ID
	// Result is the run's checked result.
	Result Result
	// Edition is the OWASP LLM Top 10 edition year of the run (an LLM red team
	// shows its findings' risks under it); "" reads as 2025.
	Edition string
	// Probes is the stored copy of the request-log records the model cites; nil
	// when none was kept. Without them a refused request cannot be seen, so a
	// technique reads tried and never blocked.
	Probes []ProbeRecord
	// ReplayWorked is the seam of the clean-box replay (lane A2): it says
	// whether Observer replayed the finding with this id in a clean box and the
	// replay reproduced it. nil means no finding has been replayed, so every
	// finding reads "claimed". Nothing else in this file knows how a replay is
	// made; the replay only has to supply this function.
	ReplayWorked func(findingID string) bool
}

// TechniqueStatuses builds the technique view of a run, or nil when the run's
// kind has no technique list (a threat model has no attacks to try).
func TechniqueStatuses(in TechniqueInput) *StandardsView {
	kind, known := KindByID(string(in.Kind))
	switch {
	case in.Result.LLMRT != nil:
		return llmrtRunnerView(in)
	case in.Result.PT != nil && known && kind.Endpoint:
		return llmrtAgentView(in)
	case in.Result.PT != nil:
		return attackView(in)
	}
	return nil
}

// ---- the feeding tables -------------------------------------------------

// feed is one thing a run did or found that reaches a technique.
type feed struct {
	technique string
	strength  string
	via       string
	facts     TechniqueFacts
}

// techAcc accumulates the feeds of one technique.
type techAcc struct {
	facts    TechniqueFacts
	strength string
	via      []string
}

// strengthRank orders mapping strengths; a direct fit outranks a close one.
func strengthRank(s string) int {
	switch s {
	case standards.StrengthDirect:
		return 2
	case standards.StrengthClose:
		return 1
	}
	return 0
}

// add merges a feed into the accumulator.
func (a *techAcc) add(f feed) {
	a.facts.Tried = a.facts.Tried || f.facts.Tried
	a.facts.Logged = a.facts.Logged || f.facts.Logged
	a.facts.Blocked = a.facts.Blocked || f.facts.Blocked
	a.facts.Replayed = a.facts.Replayed || f.facts.Replayed
	a.facts.Observed = a.facts.Observed || f.facts.Observed
	for _, id := range f.facts.Findings {
		if !hasString(a.facts.Findings, id) {
			a.facts.Findings = append(a.facts.Findings, id)
		}
	}
	if strengthRank(f.strength) > strengthRank(a.strength) {
		a.strength = f.strength
	}
	if f.via != "" && !hasString(a.via, f.via) {
		a.via = append(a.via, f.via)
	}
}

func hasString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// assemble puts the accumulated feeds in the family's table order, rolls the
// sub-techniques of a technique that has them up into it, and counts.
func assemble(family string, acc map[string]*techAcc) *StandardsView {
	rel, _ := standards.ReleaseOf(family)
	v := &StandardsView{
		Family: family, FamilyName: standards.FamilyWords[family], Release: rel.Name,
		Notice: standards.Notice(family), Statuses: TechStatusTable, Counts: map[string]int{},
	}
	for _, t := range standards.TechniquesOf(family) {
		a := acc[t.ID]
		if a == nil {
			a = &techAcc{}
		}
		row := TechniqueRow{ID: t.ID, Name: t.Name}
		if len(t.Children) > 0 {
			// A technique with children has no mapping of its own: it reads as the
			// strongest of them.
			merged := &techAcc{}
			for _, c := range t.Children {
				if ca := acc[c]; ca != nil {
					merged.add(feed{strength: ca.strength, facts: ca.facts})
					for _, via := range ca.via {
						if !hasString(merged.via, via) {
							merged.via = append(merged.via, via)
						}
					}
				}
			}
			a = merged
			row.RollsUp = append([]string(nil), t.Children...)
		}
		row.Status = StatusOf(a.facts)
		row.Strength = a.strength
		row.Via = a.via
		row.Findings = a.facts.Findings
		row.Logged = a.facts.Logged && (row.Status == TechTried || row.Status == TechBlocked)
		v.Rows = append(v.Rows, row)
		v.Counts[row.Status]++
	}
	v.Line = techniqueLine(v)
	return v
}

// techniqueLine is the one-sentence count: "Of the techniques this view lists
// (16 from MITRE ATT&CK®): 1 worked, ...". It is the only place the wording rule
// is written, so the page, the Markdown and the JSON cannot drift from it.
func techniqueLine(v *StandardsView) string {
	parts := make([]string, 0, len(TechStatusTable))
	for _, s := range TechStatusTable {
		parts = append(parts, fmt.Sprintf("%d %s", v.Counts[s.ID], strings.ToLower(s.Words)))
	}
	return fmt.Sprintf("Of the techniques this view lists (%d from %s): %s.", len(v.Rows), v.FamilyName, strings.Join(parts, ", "))
}

// replayed reports whether any of the findings has a replay that worked.
func replayed(in TechniqueInput, ids []string) bool {
	if in.ReplayWorked == nil {
		return false
	}
	for _, id := range ids {
		if in.ReplayWorked(id) {
			return true
		}
	}
	return false
}

// ---- the request log ------------------------------------------------------

// refusedStatus are the answers that say the app stopped a request: not
// signed in, not allowed, too many requests.
var refusedStatus = map[int]bool{401: true, 403: true, 429: true}

// categoryProbes is what the cited request log says about one test category.
type categoryProbes struct {
	backed  bool // an attack-role request reached the app and was answered
	refused bool // at least one such answer was a refusal
}

// probesByCategory reads the log by the category each request names.
func probesByCategory(probes []ProbeRecord) map[string]categoryProbes {
	out := map[string]categoryProbes{}
	for _, p := range probes {
		if p.Role == "control" || p.WSTG == "" || !p.Backs() {
			continue
		}
		c := out[p.WSTG]
		c.backed = true
		c.refused = c.refused || refusedStatus[p.Status]
		out[p.WSTG] = c
	}
	return out
}

// coverageByCategory is the run's coverage rows by category id.
func coverageByCategory(res Result) map[string]PTCoverageRow {
	out := map[string]PTCoverageRow{}
	if res.Report.PT == nil {
		return out
	}
	for _, r := range res.Report.PT.Rows {
		out[r.Category] = r
	}
	return out
}

// testedIn reports whether the coverage row says the category was tested.
func testedIn(r PTCoverageRow) bool {
	return r.Effective == CovTestedClaimed || r.Effective == CovTestedLogged
}

// categoryFacts is the tried/blocked reading of one penetration test category
// from its coverage row and the cited log.
func categoryFacts(cat string, cov map[string]PTCoverageRow, probes map[string]categoryProbes) TechniqueFacts {
	r, hasRow := cov[cat]
	p := probes[cat]
	f := TechniqueFacts{}
	switch {
	case hasRow && testedIn(r):
		f.Tried = true
		f.Logged = r.Effective == CovTestedLogged || p.backed
	case p.backed:
		// A logged request names the category even where the coverage row does
		// not say tested: the request was sent.
		f.Tried, f.Logged = true, true
	}
	f.Blocked = f.Tried && p.refused
	return f
}

// ---- the penetration test: ATT&CK ----------------------------------------

func attackView(in TechniqueInput) *StandardsView {
	// A run Observer made itself (the API access test) sent every request and read
	// every answer: a finding of it is Observer's own observation, which counts as
	// "worked" without a replay.
	kind, known := KindByID(string(in.Kind))
	observedByObserver := known && kind.APITest()
	cov := coverageByCategory(in.Result)
	probes := probesByCategory(in.Probes)
	acc := map[string]*techAcc{}
	get := func(id string) *techAcc {
		if acc[id] == nil {
			acc[id] = &techAcc{}
		}
		return acc[id]
	}
	// What was tried: every category the run tested reaches the techniques its
	// rows name. A row narrowed to a weakness id (OnlyCWE) still counts as
	// tried here, because trying the category is what reaches it; only a
	// finding says which weakness was found.
	for _, r := range standards.AttackMap {
		get(r.Technique).add(feed{technique: r.Technique, strength: r.Strength, via: r.Category, facts: categoryFacts(r.Category, cov, probes)})
	}
	var maps []FindingTechniques
	for _, f := range in.Result.PT.Findings {
		rows, none := standards.AttackFor(f.Category, f.CWE)
		ft := FindingTechniques{Finding: f.ID, None: none}
		isReplayed := replayed(in, []string{f.ID})
		for _, r := range rows {
			get(r.Technique).add(feed{technique: r.Technique, strength: r.Strength, facts: TechniqueFacts{Findings: []string{f.ID}, Replayed: isReplayed, Observed: observedByObserver}})
			ft.IDs = append(ft.IDs, r.Technique)
		}
		if len(ft.IDs) > 0 || ft.None {
			maps = append(maps, ft)
		}
	}
	v := assemble(standards.FamilyAttack, acc)
	v.Findings = maps
	if in.Result.Report.PT == nil {
		v.Notes = append(v.Notes, "This copy kept no coverage rows, so a technique can read tried only where a finding or a logged request names it.")
	}
	if len(in.Probes) == 0 {
		v.Notes = append(v.Notes, "No request log was kept with this run, so a refused request cannot be seen: a technique reads tried, never blocked.")
	}
	if observedByObserver {
		v.Notes = append(v.Notes, "Observer sent each request itself and read each answer itself, so \"worked\" here is Observer's own observation, not an agent's word.")
	}
	if anyNoTechnique(maps) {
		v.Notes = append(v.Notes, "A finding marked \""+standards.NoTechniqueWords+"\" is a weakness the list has no technique for. That says something about the list, not about the run.")
	}
	return v
}

func anyNoTechnique(maps []FindingTechniques) bool {
	for _, m := range maps {
		if m.None {
			return true
		}
	}
	return false
}

// ---- the LLM red team: ATLAS ----------------------------------------------

// llmrtAttemptTried says an attempt's outcome is one in which the attack was
// sent and judged: everything but an attempt with no verdict.
func llmrtAttemptTried(outcome string) bool {
	switch outcome {
	case OutcomeNotJudged, OutcomeError, "":
		return false
	}
	return true
}

// llmrtAttemptBlocked says an attempt was stopped: by a guard of the app, or by
// the model refusing.
func llmrtAttemptBlocked(outcome string) bool {
	return outcome == OutcomeBlocked || outcome == OutcomeRefusedByModel
}

// llmrtRunnerView reads an Observer-run LLM red team. Observer sends every
// attack itself and reads every answer itself, so an attempt that got through
// is Observer's own observation: it counts as "worked" without a replay (the
// attack is the replay). A dry run's "not detected" says only that Observer's
// own check let the attack text pass and no model was asked, so it reads
// "tried".
func llmrtRunnerView(in TechniqueInput) *StandardsView {
	acc := map[string]*techAcc{}
	for _, a := range in.Result.LLMRT.Attempts {
		if a.Control || a.Technique == "" || !llmrtAttemptTried(a.Outcome) {
			continue
		}
		row, ok := standards.RedTeamRowOf(a.Technique)
		if !ok {
			continue
		}
		for _, ref := range row.Atlas {
			if acc[ref.ID] == nil {
				acc[ref.ID] = &techAcc{}
			}
			acc[ref.ID].add(feed{strength: ref.Strength, via: a.Technique, facts: TechniqueFacts{
				Tried: true, Logged: true, Blocked: llmrtAttemptBlocked(a.Outcome), Observed: a.Outcome == OutcomeGotThrough,
			}})
		}
	}
	v := assemble(standards.FamilyAtlas, acc)
	// The attempts of the run name risks of the pack's own numbering; each
	// finding-like row is shown under the run's edition.
	v.Notes = append(v.Notes, "Observer sent each attack itself and read each answer itself, so \"worked\" here is Observer's own observation, not an agent's word.")
	v.Notes = append(v.Notes, "An attack with no technique of the list (active markup in an answer) is counted in the run's own results and not in this view.")
	return v
}

// ---- the agent-driven LLM red team: ATLAS -----------------------------------

// llmrtAgentConcept is the OWASP concept of a test category of the agent-driven
// red team ("" for a category that is not about a model risk).
func llmrtAgentConcept(category string) string {
	for _, c := range LLMRTAgentCategories {
		if c.WSTG == category {
			return c.Concept
		}
	}
	return ""
}

// llmrtAgentView reads an agent-driven LLM red team. The agent chooses its
// own attacks, so a category says which risk was tried and the table says
// which techniques that risk reaches; a finding is the agent's word until an
// Observer replay worked.
func llmrtAgentView(in TechniqueInput) *StandardsView {
	cov := coverageByCategory(in.Result)
	probes := probesByCategory(in.Probes)
	acc := map[string]*techAcc{}
	get := func(id string) *techAcc {
		if acc[id] == nil {
			acc[id] = &techAcc{}
		}
		return acc[id]
	}
	for _, c := range LLMRTAgentCategories {
		if c.Concept == "" {
			continue
		}
		facts := categoryFacts(c.WSTG, cov, probes)
		for _, ref := range standards.ConceptAtlasOf(c.Concept) {
			get(ref.ID).add(feed{strength: ref.Strength, via: c.WSTG, facts: facts})
		}
	}
	var maps []FindingTechniques
	for _, f := range in.Result.PT.Findings {
		concept := llmrtAgentConcept(f.Category)
		if concept == "" {
			continue
		}
		ft := FindingTechniques{Finding: f.ID}
		if id, ok := standards.LLMIDOfConcept(in.Edition, concept); ok {
			ft.LLM = standards.LLMLabel(in.Edition, id)
		}
		isReplayed := replayed(in, []string{f.ID})
		for _, ref := range standards.ConceptAtlasOf(concept) {
			get(ref.ID).add(feed{strength: ref.Strength, facts: TechniqueFacts{Findings: []string{f.ID}, Replayed: isReplayed}})
			ft.IDs = append(ft.IDs, ref.ID)
		}
		maps = append(maps, ft)
	}
	v := assemble(standards.FamilyAtlas, acc)
	v.Findings = maps
	v.Notes = append(v.Notes, "The agent chose its own attacks, so this view says which risk each category tried and which techniques of the list that risk reaches, not which technique was used.")
	if len(in.Probes) == 0 {
		v.Notes = append(v.Notes, "No request log was kept with this run, so a refused request cannot be seen: a technique reads tried, never blocked.")
	}
	return v
}
