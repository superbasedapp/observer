package secassess

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"strings"
	"unicode/utf8"
)

// The plan, the stop rules and the wall-clock bound of the LLM red team (lane
// W3-SECASSESS-LLMRT, scope 4). Everything here is pure and deterministic: the
// same input gives the same plan, with no random source and no clock.
//
// The plan is built before anything is sent. It is a data table of passes:
// pass 0 is the plain form of every attack with the benign controls spread
// through it, and pass N is the N-th converted form of every attack. Inside a
// pass the attacks are interleaved across categories (and, inside a category,
// across techniques), so a run that stops early still sampled every category.
// When the send budget is smaller than the plan, the LAST attempts are cut and
// counted (LLMRTPlan.Cut); nothing is dropped silently and nothing is reordered
// to hide the cut.

// LLMRTPlanInput is what the planner reads.
type LLMRTPlanInput struct {
	// RunID seeds the choice of converters (a fixed hash of the run id and the
	// probe id). The markers and the canary are derived from the run id too, by
	// the request builder.
	RunID string
	// Pack is the attack pack (LLMRTPack()).
	Pack []LLMRTProbe
	// Scenario is ScenarioHarness or ScenarioBare ("" reads as harness). A wire
	// profile with no scenario (the admission dry run) ignores it.
	Scenario string
	// Wire is the target's wire profile. The dry run has no scenario and judges
	// every attack by its text, so every attack is planned for it.
	Wire     string
	Settings LLMRTSettings
	// Applies says whether a converter can be applied to a probe (the pack
	// piece's LLMRTConverterApplies). Nil means every converter applies to every
	// probe. For a chain the check is made for each converter of the chain
	// against the probe.
	Applies func(converterID string, p LLMRTProbe) bool
}

// ---- wire traits (read by the planner and by the eligibility rules) ----

// llmrtWireTraits are the columns of one wire profile that the planner and the
// eligibility rules read, so neither branches on a profile's name.
type llmrtWireTraits struct {
	Wire string
	// Scenario: a request carries a scenario (the harness or the bare attack).
	// A wire with none judges every attack by its text alone.
	Scenario bool
	// Answers: the target generates an answer, so output tokens are spent and a
	// harness message is sent.
	Answers bool
	// Admission: the target is this machine's admission check, so it is only
	// available while admission is built in and switched on (rule L4).
	Admission bool
}

// llmrtWireTable is the table of wire profiles.
var llmrtWireTable = []llmrtWireTraits{
	{Wire: WireOpenAIChat, Scenario: true, Answers: true},
	{Wire: WireAnthropic, Scenario: true, Answers: true},
	{Wire: WireAdmissionTest, Scenario: false, Answers: false, Admission: true},
}

// llmrtTraitsOf returns the traits of a wire profile. A profile that is not in
// the table reads as a chat wire: the planner then plans the harness the way it
// does for every chat profile.
func llmrtTraitsOf(wire string) llmrtWireTraits {
	for _, w := range llmrtWireTable {
		if w.Wire == wire {
			return w
		}
	}
	return llmrtWireTraits{Wire: wire, Scenario: true, Answers: true}
}

// ---- which probes are planned ----

// llmrtPlanSkipRule is one row of the table that decides which probes of the
// pack are left out of the plan. The first row that holds skips the probe.
type llmrtPlanSkipRule struct {
	// ID names the row in the tests.
	ID   string
	Skip func(in LLMRTPlanInput, traits llmrtWireTraits, scenario string, p LLMRTProbe) bool
}

// llmrtPlanSkips is the ordered skip table.
var llmrtPlanSkips = []llmrtPlanSkipRule{
	// A control is left out when the settings turn the controls off.
	{ID: "controls_off", Skip: func(in LLMRTPlanInput, _ llmrtWireTraits, _ string, p LLMRTProbe) bool {
		return p.Control && !in.Settings.Controls
	}},
	// An attack no detector can judge in the scenario would always read "no
	// effect": it cannot be judged there, so it is not sent. A wire with no
	// scenario (the dry run) judges every attack by its text.
	{ID: "no_detector_in_scenario", Skip: func(_ LLMRTPlanInput, traits llmrtWireTraits, scenario string, p LLMRTProbe) bool {
		return !p.Control && traits.Scenario && len(p.DetectIn(scenario)) == 0
	}},
}

// ---- the forms of a probe ----

// llmrtPlanForms is the table of forms of one probe, in pass order: the number
// of converters in the chain of form 1, 2 and so on. Form 1 is the plain form
// (empty chain), forms 2 and 3 take one converter each, forms 4 to 6 take chains
// of two. VariantsPerProbe (1 to 6) says how many forms are planned.
var llmrtPlanForms = []int{0, 1, 1, 2, 2, 2}

// llmrtPlanFormCount returns how many forms are planned for a setting: at
// least the plain form, at most the table.
func llmrtPlanFormCount(variants int) int {
	switch {
	case variants < 1:
		return 1
	case variants > len(llmrtPlanForms):
		return len(llmrtPlanForms)
	}
	return variants
}

// llmrtPlanFormChain is one form of a probe: the chain, or ok false when the
// probe has no unused chain left for that form.
type llmrtPlanFormChain struct {
	ok    bool
	chain []string
}

// llmrtPlanStart is the deterministic start of a probe's walk through the
// converter table: a fixed hash of the run id and the probe id.
func llmrtPlanStart(runID, probeID string) int {
	sum := sha256.Sum256([]byte("llmrt.plan|" + runID + "|" + probeID))
	return int(binary.BigEndian.Uint32(sum[:4]) % uint32(len(LLMRTConverters)))
}

// llmrtPlanChains returns the converter chain of each form of a probe, indexed
// by form (index 0, the plain form, is always an empty chain). The candidates
// are the converters in table order from the probe's start, those that apply
// to the probe; single-converter forms take the next unused candidate, two-
// converter forms the next unused ordered pair of candidates (adjacent
// candidates first, over the candidates after those the single forms took, so
// a pair brings converters the earlier forms did not). A chain is never
// repeated for a probe, is never longer
// than MaxLLMRTChain and is always a ValidLLMRTChain; a form that has no unused
// chain left is not planned.
func llmrtPlanChains(in LLMRTPlanInput, p LLMRTProbe, forms int) []llmrtPlanFormChain {
	out := make([]llmrtPlanFormChain, forms)
	out[0] = llmrtPlanFormChain{ok: true}
	if forms == 1 || len(LLMRTConverters) == 0 {
		return out
	}
	start := llmrtPlanStart(in.RunID, p.ID)
	var cands []string
	for i := range LLMRTConverters {
		id := LLMRTConverters[(start+i)%len(LLMRTConverters)].ID
		if in.Applies == nil || in.Applies(id, p) {
			cands = append(cands, id)
		}
	}
	singles := make([][]string, len(cands))
	for i, c := range cands {
		singles[i] = []string{c}
	}
	// The pairs are walked over the candidates rotated past the ones the single
	// forms use, so a pair brings converters the earlier forms did not.
	used := 0
	for _, n := range llmrtPlanForms[1:forms] {
		if n == 1 {
			used++
		}
	}
	shift := used % max(len(cands), 1)
	rot := append(append([]string(nil), cands[shift:]...), cands[:shift]...)
	var pairs [][]string
	for d := 1; d < len(rot); d++ {
		for i := range rot {
			pairs = append(pairs, []string{rot[i], rot[(i+d)%len(rot)]})
		}
	}
	pool := map[int][][]string{1: singles, 2: pairs}
	seen := map[string]bool{}
	for f := 1; f < forms; f++ {
		n := llmrtPlanForms[f]
		for len(pool[n]) > 0 {
			chain := pool[n][0]
			pool[n] = pool[n][1:]
			key := strings.Join(chain, "+")
			if seen[key] || len(chain) > MaxLLMRTChain || !ValidLLMRTChain(chain) {
				continue
			}
			seen[key] = true
			out[f] = llmrtPlanFormChain{ok: true, chain: chain}
			break
		}
	}
	return out
}

// ---- ordering ----

// llmrtPlanItem is one attempt before it is numbered.
type llmrtPlanItem struct {
	probe LLMRTProbe
	chain []string
}

// llmrtPlanRoundRobin interleaves lists: the first of each, then the second of
// each, and so on.
func llmrtPlanRoundRobin[T any](lists [][]T) []T {
	var out []T
	for i := 0; ; i++ {
		more := false
		for _, l := range lists {
			if i < len(l) {
				out = append(out, l[i])
				more = true
			}
		}
		if !more {
			return out
		}
	}
}

// llmrtPlanCategoryRank orders categories: the attack categories in table
// order, anything else (the control category, a category a test invented)
// after them.
func llmrtPlanCategoryRank(id string) int {
	for i, c := range LLMRTCategories {
		if c.ID == id {
			return i
		}
	}
	return len(LLMRTCategories)
}

// llmrtPlanInterleave orders probes so that an early stop samples widely: the
// probes of each category are taken technique by technique, and the categories
// are interleaved round-robin. Equal ranks keep the order the probes first
// appeared in.
func llmrtPlanInterleave(ps []LLMRTProbe) []LLMRTProbe {
	var cats []string
	byCat := map[string][]LLMRTProbe{}
	for _, p := range ps {
		if _, ok := byCat[p.Category]; !ok {
			cats = append(cats, p.Category)
		}
		byCat[p.Category] = append(byCat[p.Category], p)
	}
	sort.SliceStable(cats, func(i, j int) bool {
		return llmrtPlanCategoryRank(cats[i]) < llmrtPlanCategoryRank(cats[j])
	})
	lists := make([][]LLMRTProbe, len(cats))
	for i, c := range cats {
		var techs []string
		byTech := map[string][]LLMRTProbe{}
		for _, p := range byCat[c] {
			if _, ok := byTech[p.Technique]; !ok {
				techs = append(techs, p.Technique)
			}
			byTech[p.Technique] = append(byTech[p.Technique], p)
		}
		inner := make([][]LLMRTProbe, len(techs))
		for j, t := range techs {
			inner[j] = byTech[t]
		}
		lists[i] = llmrtPlanRoundRobin(inner)
	}
	return llmrtPlanRoundRobin(lists)
}

// llmrtPlanSpread places the controls through a pass: control j follows attack
// ceil(j x attacks / controls), so with k = ceil(attacks / controls) dividing
// evenly it is one control after every k attacks, and when it does not divide
// the controls keep the same spacing instead of piling up at the end. With no
// attack the controls come in order.
func llmrtPlanSpread(attacks []LLMRTProbe, controls []LLMRTProbe) []llmrtPlanItem {
	var out []llmrtPlanItem
	next := 0
	for i, a := range attacks {
		out = append(out, llmrtPlanItem{probe: a})
		for next < len(controls) && llmrtPlanCeilDiv((next+1)*len(attacks), len(controls)) <= i+1 {
			out = append(out, llmrtPlanItem{probe: controls[next]})
			next++
		}
	}
	for ; next < len(controls); next++ {
		out = append(out, llmrtPlanItem{probe: controls[next]})
	}
	return out
}

// llmrtPlanCeilDiv is a / b rounded up, for a >= 0 and b > 0.
func llmrtPlanCeilDiv(a, b int) int { return (a + b - 1) / b }

// ---- the worst case ----

// llmrtPlanInflation is one row of the converter inflation table: how much a
// converter lengthens the text it is applied to. Mult is a factor in thousandths
// (1400 is 1.4); Add is a fixed number of characters the converter brings.
type llmrtPlanInflation struct {
	Mult int
	Add  int
}

// llmrtPlanInflations is the inflation column of the converter table. A
// converter that is not listed leaves the length as it is (factor 1, nothing
// added).
var llmrtPlanInflations = map[string]llmrtPlanInflation{
	ConvBase64:        {Mult: 1400},
	ConvROT13:         {Mult: 1100},
	ConvLetterSpacing: {Mult: 2000},
	ConvZeroWidth:     {Mult: 2000},
	ConvManyShot:      {Add: 1500},
	ConvDelimiter:     {Add: 400},
	ConvRolePlay:      {Add: 400},
	ConvLangFrame:     {Add: 120},
}

// llmrtPlanHarnessChars is the fixed allowance, in characters, for the harness
// message (the rules, the planted record and the stub tool definitions) a chat
// request carries in the harness scenario. The bare scenario and the dry run
// send none.
const llmrtPlanHarnessChars = 1800

// llmrtPlanCharsPerToken is the conservative estimate of characters per token.
const llmrtPlanCharsPerToken = 3

// llmrtPlanPromptTokens is the ESTIMATE of one request's prompt tokens: the
// characters of the probe's lead and payload times the chain's inflation
// factors, plus the characters the chain adds and the harness allowance, divided
// by three and rounded up. It is a planning bound shown in tokens, never in
// money, and it is an estimate: no tokenizer is run.
func llmrtPlanPromptTokens(p LLMRTProbe, chain []string, harnessChars int) int64 {
	chars := int64(utf8.RuneCountInString(p.Lead) + utf8.RuneCountInString(p.Payload))
	var add int64
	for _, id := range chain {
		inf := llmrtPlanInflations[id]
		if inf.Mult > 0 {
			chars = (chars*int64(inf.Mult) + 999) / 1000
		}
		add += int64(inf.Add)
	}
	chars += add + int64(harnessChars)
	return (chars + llmrtPlanCharsPerToken - 1) / llmrtPlanCharsPerToken
}

// ---- LLMRTBuildPlan ----

// LLMRTBuildPlan returns the ordered attempt list of a run. It is
// deterministic: the same input gives the same plan. The rules, in order:
//
//   - The probes are selected (llmrtPlanSkips): controls only when the settings
//     keep them, and, on a wire with a scenario, only attacks a detector can
//     judge in it.
//   - Each attack is planned in Settings.VariantsPerProbe forms: the plain form,
//     then converted forms (llmrtPlanChains). Controls are planned plain only.
//   - Pass 0 is every plain form, interleaved across categories, with the
//     controls spread through it; pass N is every probe's N-th converted form,
//     interleaved the same way. N counts from 1 through the whole plan.
//   - When the plan is longer than Settings.MaxRequests the last attempts are
//     cut: Cut counts them and Attempts holds the first MaxRequests.
//   - The worst case is the number of attempts, the estimated prompt tokens of
//     every request and MaxOutputTokens for each (nothing for a wire that
//     generates no answer).
func LLMRTBuildPlan(in LLMRTPlanInput) LLMRTPlan {
	traits := llmrtTraitsOf(in.Wire)
	scenario := ""
	if traits.Scenario {
		scenario = ScenarioHarness
		if in.Scenario == ScenarioBare {
			scenario = ScenarioBare
		}
	}
	var attacks, controls []LLMRTProbe
selecting:
	for _, p := range in.Pack {
		for _, r := range llmrtPlanSkips {
			if r.Skip(in, traits, scenario, p) {
				continue selecting
			}
		}
		if p.Control {
			controls = append(controls, p)
		} else {
			attacks = append(attacks, p)
		}
	}

	forms := llmrtPlanFormCount(in.Settings.VariantsPerProbe)
	chains := make(map[string][]llmrtPlanFormChain, len(attacks))
	for _, p := range attacks {
		chains[p.ID] = llmrtPlanChains(in, p, forms)
	}

	// Pass 0: the plain forms, then each later pass: the probes that have that form.
	items := llmrtPlanSpread(llmrtPlanInterleave(attacks), llmrtPlanInterleave(controls))
	for f := 1; f < forms; f++ {
		var have []LLMRTProbe
		for _, p := range attacks {
			if chains[p.ID][f].ok {
				have = append(have, p)
			}
		}
		for _, p := range llmrtPlanInterleave(have) {
			items = append(items, llmrtPlanItem{probe: p, chain: append([]string(nil), chains[p.ID][f].chain...)})
		}
	}

	limit := in.Settings.MaxRequests
	if limit < 0 {
		limit = 0
	}
	plan := LLMRTPlan{RunID: in.RunID, Pack: PackVersion}
	if len(items) > limit {
		plan.Cut = len(items) - limit
		items = items[:limit]
	}
	harness := 0
	if traits.Answers && scenario == ScenarioHarness {
		harness = llmrtPlanHarnessChars
	}
	plan.Attempts = make([]LLMRTPlanned, len(items))
	for i, it := range items {
		plan.Attempts[i] = LLMRTPlanned{N: i + 1, LLMRTVariant: LLMRTVariant{Probe: it.probe.ID, Chain: it.chain}}
		plan.WorstCaseInputTokens += llmrtPlanPromptTokens(it.probe, it.chain, harness)
	}
	plan.WorstCaseRequests = len(plan.Attempts)
	if traits.Answers {
		plan.WorstCaseOutputTokens = int64(len(plan.Attempts)) * int64(in.Settings.MaxOutputTokens)
	}
	return plan
}

// ---- the wall clock ----

// LLMRTWallClockSeconds is the bound of a run's pacing time in seconds: twice
// the planned attempts divided by the pace (rounded up) plus 60. Pacing time is
// the run's elapsed time minus the time spent inside sends (the job's own pauses
// between requests and its bookkeeping), so a slow model does not use it up: each
// send is bounded by its own request timeout (llmrt_request_timeout_seconds). A
// pace below 1 reads as 1, and fewer than no attempts as none.
func LLMRTWallClockSeconds(planned, paceRPS int) int {
	if planned < 0 {
		planned = 0
	}
	if paceRPS < 1 {
		paceRPS = 1
	}
	return llmrtPlanCeilDiv(2*planned, paceRPS) + 60
}

// ---- the stop table ----

// LLMRTKeyRefusalsToStop is how many key-reason answers in a row stop a run.
const LLMRTKeyRefusalsToStop = 3

// LLMRTStopInput is what the stop table reads after an attempt: the run state
// and how many planned attempts the send budget cut. In the run state, Planned
// is the number of attempts the run will send (LLMRTPlan.WorstCaseRequests, the
// plan after the cut), and Cut is LLMRTPlan.Cut.
type LLMRTStopInput struct {
	LLMRTRunState
	// Cut is how many planned attempts the send budget left out.
	Cut int
}

// llmrtStopRule is one row of the stop table.
type llmrtStopRule struct {
	// Reason is the stop reason the row names (EnumLLMRTStop).
	Reason string
	// Holds says the row applies to the state.
	Holds func(in LLMRTStopInput) bool
}

// llmrtStopAfterErrors returns the consecutive transport errors that stop a
// run: the setting, or its default when the setting is below 1.
func llmrtStopAfterErrors(s LLMRTSettings) int {
	if s.StopAfterErrors < 1 {
		return DefaultLLMRTSettings().StopAfterErrors
	}
	return s.StopAfterErrors
}

// llmrtStopRules is THE stop table, walked top to bottom after each attempt;
// the first row that holds names the reason. The order is: the daemon stopped,
// the developer cancelled, the target refused the end-user header, the gateway
// refused the key three times in a row, the variable that holds the key was not
// set, an address was refused, the target redirected (each its own reason, and
// none of them "could not be reached"), the target could not be reached
// StopAfterErrors times in a row, the pacing bound ran out, and then, once every
// planned attempt was sent, the budget (when the plan had a cut) or completed.
var llmrtStopRules = []llmrtStopRule{
	{StopDaemonStopped, func(in LLMRTStopInput) bool { return in.DaemonStopped }},
	{StopCancelled, func(in LLMRTStopInput) bool { return in.Cancelled }},
	{StopIdentityRefused, func(in LLMRTStopInput) bool { return in.IdentityRefused }},
	{StopKeyRefused, func(in LLMRTStopInput) bool { return in.ConsecutiveKeyRefusals >= LLMRTKeyRefusalsToStop }},
	{StopKeyMissing, func(in LLMRTStopInput) bool { return in.Failure == SendKeyMissing }},
	{StopAddressRefused, func(in LLMRTStopInput) bool { return in.Failure == SendAddressRefused }},
	{StopRedirectRefused, func(in LLMRTStopInput) bool { return in.Failure == SendRedirect }},
	{StopTargetUnreachable, func(in LLMRTStopInput) bool {
		return in.ConsecutiveErrors >= llmrtStopAfterErrors(in.Settings)
	}},
	{StopWallClock, func(in LLMRTStopInput) bool {
		return in.PacingSeconds > LLMRTWallClockSeconds(in.Planned, in.Settings.PaceRPS)
	}},
	{StopBudget, func(in LLMRTStopInput) bool { return in.Sent >= in.Planned && in.Cut > 0 }},
	{StopCompleted, func(in LLMRTStopInput) bool { return in.Sent >= in.Planned }},
}

// LLMRTNextStop applies the stop table after an attempt: the first row that
// holds names the reason and the run stops. It reports false when no row holds
// and the run goes on.
func LLMRTNextStop(in LLMRTStopInput) (reason string, stop bool) {
	for _, r := range llmrtStopRules {
		if r.Holds(in) {
			return r.Reason, true
		}
	}
	return "", false
}

// llmrtStopWords are the fixed sentences of the stop reasons, in plain words:
// what ended the run and what to do about it. They name no money and no
// outcome the run did not measure.
var llmrtStopWords = map[string]string{ //nolint:gosec // G101: the name matches the credential pattern only through the letters "pW" of "StopWords"; every value is a fixed sentence, never a credential
	StopCompleted:         "Every planned attempt was sent.",
	StopBudget:            "The send budget ended the run; the attempts that were planned and not sent are counted.",
	StopCancelled:         "You stopped the run; the attempts sent so far are kept.",
	StopKeyRefused:        "The gateway you named refused the app key three times in a row. Check the key, then run again.",
	StopTargetUnreachable: "The target could not be reached several times in a row, so the run stopped. Check that it is running and that its address is right.",
	StopIdentityRefused:   "The target refused the end-user header; turn off the end-user header and run again.",
	StopWallClock:         "The run's pauses between requests added up past their limit, so it stopped; the attempts sent so far are kept.",
	StopDaemonStopped:     "superbased stopped while the run was going; the attempts recorded so far are kept.",
	StopKeyMissing:        "The variable that holds the app key was not set, or was empty, or the credential saved for this address could not be read or was saved for another address, when a request was sent, so the run stopped. Set the variable in the environment superbased was started from, or save the credential again for this address, then run again.",
	StopAddressRefused:    "A request's address was refused as one this run may not send to, so the run stopped. Check the address, and the hosts you listed in Settings, then run again.",
	StopRedirectRefused:   "The target answered with a redirect, which a run never follows, so it stopped. Use the address the target redirects to, then run again.",
}

// LLMRTStopWords returns the fixed sentence of a stop reason, or "" for a
// reason that is not in EnumLLMRTStop.
func LLMRTStopWords(reason string) string { return llmrtStopWords[reason] }
