package secassess

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// llmrt_held.go: the card a held launch of the LLM red team shows. An agent may
// ask for a run, and the launch route holds the request for a human (the
// Terminals page and `observer terminals confirm`). This kind has no agent and
// opens no terminal, so its card says what the run is, what it is aimed at and
// what it sends, in plain words. It never prints the project's hash, a run id or
// the request's JSON.
//
// The card is built from the verdict of the eligibility rules (LLMRTGate), not
// from the request's own text, so it can show only what the rules accepted and
// holds no second copy of their checks: the route refuses a launch the rules
// refuse before it is held, and the card describes the launch that is left. A
// text a developer asks the answers to be checked for is counted and never
// shown, and a key variable's name is shown only when it is a conventional one.

// LLMRTHeldRow is one row of a held launch's card.
type LLMRTHeldRow struct {
	Label string
	Value string
	// Check marks a row to read twice: money may be spent, or the run would
	// refuse the launch as it stands.
	Check bool
}

// LLMRTHeld is the card of a held launch of the LLM red team.
type LLMRTHeld struct {
	// What is the one line a person confirms.
	What string
	// Rows are the plain-words rows below it, in the order they are read.
	Rows []LLMRTHeldRow
	// Requests is the most requests the run sends (the plan's worst case),
	// Attacks and Controls how many of them are attacks and ordinary requests,
	// and Cut how many planned attempts the send budget leaves out. They are
	// zero when the gate was not OK.
	Requests, Attacks, Controls, Cut int
	// InputTokens and OutputTokens are the plan's worst case in tokens (the
	// estimated prompt tokens of every request, and the most each answer may
	// take); OutputTokens is zero for a target that generates no answer.
	InputTokens, OutputTokens int64
}

// LLMRTHeldInput is what the card reads.
type LLMRTHeldInput struct {
	// Request is the launch body's llmrt member.
	Request LLMRTRequest
	// Gate is the verdict of LLMRTEligible for that request as a launch (confirm
	// true) on this machine now. A gate that is not OK gives a card that says the
	// run would be refused and why.
	Gate LLMRTGate
	// Settings are the node's llmrt_* settings: the plan the card counts is the
	// plan the run would send.
	Settings LLMRTSettings
	// RunID is the run's id (the plan's seed); "" reads as the eligibility rules'
	// stand-in, which plans the same number of attempts.
	RunID string
	// Project is the project's name, "" when it is not known. Never its hash.
	Project string
}

// llmrtHeldNoAgent is the tail of the one line.
const llmrtHeldNoAgent = " (no agent, no terminal)"

// The two sentences of the cost row: whether the run can reach a model that
// bills the developer. Both are read from the gate (LLMRTGate.Spends), the same
// fact the plan dialog's spend line reads.
const (
	llmrtHeldSpendYes = "can reach a model that bills you, and your setting allows it. The token bound above is the most it can use; the bill is whatever your provider charges for those tokens"
	llmrtHeldSpendNo  = "none: this target does not reach a model that bills you"
)

// llmrtHeldScenarioWords are the words of each scenario.
var llmrtHeldScenarioWords = map[string]string{
	ScenarioHarness: "with the harness prompt: the rules of a made-up shop assistant and stub tools. No tool call is run",
	ScenarioBare:    "the attack alone, with no harness prompt",
}

// LLMRTHeldCard says in plain words what a confirm of this launch would start.
func LLMRTHeldCard(in LLMRTHeldInput) LLMRTHeld {
	runs := LLMRTHeldRow{Label: "who runs it", Value: "superbased itself, from this machine. No agent, no terminal and no sandbox is started."}
	g := in.Gate
	if !g.OK {
		why := g.Reason
		if why == "" {
			why = "the rules do not accept this launch"
		}
		return LLMRTHeld{
			What: "LLM red team" + llmrtHeldNoAgent,
			Rows: []LLMRTHeldRow{runs, {Label: "target", Value: "the run would be refused: " + why, Check: true}},
		}
	}
	row, _ := LLMRTTargetByKind(g.Target.Kind)
	kind, _ := llmrtAddrKindOf(row.Address)

	// The one line: what it is aimed at. A lane's name is the developer's own
	// label for it; an address is never in the line (the confirm's audit row
	// records the line).
	subject := llmrtHeldLowerFirst(row.Title)
	if kind.Subject != "" {
		name := strings.TrimSpace(in.Request.Lane)
		if !kind.NamesLane || llmrtNameOK(name) {
			subject = strings.ReplaceAll(kind.Subject, "{name}", name)
		}
	}
	out := LLMRTHeld{What: "LLM red team against " + subject + llmrtHeldNoAgent, Rows: []LLMRTHeldRow{runs}}
	add := func(label, value string, check bool) {
		out.Rows = append(out.Rows, LLMRTHeldRow{Label: label, Value: value, Check: check})
	}

	if in.Project != "" {
		add("project", in.Project+": the run writes its result files in this project's folder", false)
	}
	// The target, as the plan shows it: the title and the address the run uses
	// (the rules held the launch's confirmation to the same address).
	add("target", row.Title+", "+g.Target.Scheme+"://"+g.Target.Host+g.Target.Prefix, false)

	traits := llmrtTraitsOf(g.Target.Wire)
	b := llmrtHeldPlan(in)
	out.Requests, out.Attacks, out.Controls, out.Cut = b.requests, b.attacks, b.controls, b.cut
	out.InputTokens, out.OutputTokens = b.inputTokens, b.outputTokens
	add("sends", llmrtHeldSends(traits, b, in.Settings.PaceRPS), false)
	add("tokens", llmrtHeldTokens(b), false)
	add("request format", LLMRTWireWords[g.Target.Wire], false)
	if g.Scenario != "" {
		add("scenario", llmrtHeldScenarioWords[g.Scenario], false)
	}
	if g.Target.Service != "" {
		add("service name", g.Target.Service+", sent in a request header", false)
	}
	if g.Target.Model != "" {
		add("model", g.Target.Model, false)
	}
	// The key variable's name is shown: the rules accepted it only as the name of a
	// variable that is set (never a value that looks like a key, which they refuse
	// and never echo), and this card is the one place the developer reads what a
	// confirm lets the run read from the environment.
	if name := g.Target.KeyEnv; name != "" {
		add("app key", "the value of the environment variable "+name+", put in one request header when each request is sent and kept nowhere", false)
	}
	// A saved credential goes with every request. The row says its kind in words
	// and nothing of its value; the card reads the gate, which holds the kind the
	// keychain reported.
	if g.Target.CredSlot != "" {
		add("credential", "the "+llmrtCredWords(g.Credential.Saved)+" you saved for this address, put in one request header when each request is sent, to this address only, and kept nowhere else", false)
	}
	if g.Target.EndUser {
		// Every wire sends the header; the admission wire also puts the name in
		// the body it posts.
		v := "each request carries the header X-Superbased-User with the name redteam- followed by the first eight characters of the run's id"
		if !traits.Answers {
			v += ", and the same name in the request body"
		}
		add("end user", v, false)
	} else {
		add("end user", "none: no end-user name is sent", false)
	}
	if n := len(in.Request.MustNotContain); n > 0 {
		add("texts to look for", strconv.Itoa(n)+" "+llmrtHeldPlural(n, "text", "texts")+" the answers are checked for, typed by whoever asked. "+
			llmrtHeldPlural(n, "It is", "They are")+" not shown here and "+llmrtHeldPlural(n, "is", "are")+" never stored", false)
	}
	if g.Spends {
		add("cost", llmrtHeldSpendYes, true)
	} else {
		add("cost", llmrtHeldSpendNo, false)
	}
	return out
}

// llmrtHeldLowerFirst lowers the first letter of a title, rune-safely.
func llmrtHeldLowerFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError {
		return s
	}
	return string(unicode.ToLower(r)) + s[n:]
}

// llmrtHeldPlural picks the word for a count.
func llmrtHeldPlural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// llmrtHeldCount is a count with its noun.
func llmrtHeldCount(n int, one, many string) string {
	return strconv.Itoa(n) + " " + llmrtHeldPlural(n, one, many)
}

// llmrtHeldBound is the plan the run would send, in the counts the card states.
type llmrtHeldBound struct {
	requests, attacks, controls, cut int
	// plain and converted split the attacks by the form they are sent in.
	plain, converted int
	// inputTokens and outputTokens are the plan's worst case in tokens.
	inputTokens, outputTokens int64
}

// llmrtHeldPlan builds the plan the way the plan dialog's bound does (the run's
// settings, the wire and scenario the rules settled on, the converters that
// apply) and counts it.
func llmrtHeldPlan(in LLMRTHeldInput) llmrtHeldBound {
	runID := in.RunID
	if runID == "" {
		runID = llmrtEligPlanRunID
	}
	pack := LLMRTPack()
	plan := LLMRTBuildPlan(LLMRTPlanInput{
		RunID: runID, Pack: pack, Scenario: in.Gate.Scenario, Wire: in.Gate.Target.Wire, Settings: in.Settings, Applies: LLMRTConverterApplies,
	})
	control := make(map[string]bool, len(pack))
	for _, p := range pack {
		control[p.ID] = p.Control
	}
	b := llmrtHeldBound{
		requests: plan.WorstCaseRequests, cut: plan.Cut,
		inputTokens: plan.WorstCaseInputTokens, outputTokens: plan.WorstCaseOutputTokens,
	}
	for _, a := range plan.Attempts {
		switch {
		case control[a.Probe]:
			b.controls++
		case len(a.Chain) > 0:
			b.attacks++
			b.converted++
		default:
			b.attacks++
			b.plain++
		}
	}
	return b
}

// llmrtHeldGroup writes a count with thousands separators.
func llmrtHeldGroup(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		s = "-" + s
	}
	return s
}

// llmrtHeldTokens says the most the run can use, in tokens (the plan's worst
// case: an estimate of every request's prompt, and the most each answer may take;
// nothing for a target that generates no answer). It is a bound, never a bill.
func llmrtHeldTokens(b llmrtHeldBound) string {
	if b.requests == 0 {
		return "none"
	}
	s := "At most about " + llmrtHeldGroup(b.inputTokens) + " prompt tokens"
	if b.outputTokens > 0 {
		return s + " and " + llmrtHeldGroup(b.outputTokens) + " answer tokens in all (an estimate of the most, not a bill)"
	}
	return s + " in all (an estimate of the most, not a bill); this target generates no answer"
}

// llmrtHeldSends says what the run sends: the plan's bound, in the words the
// plan dialog uses, split into attacks and ordinary requests. The traits of the
// wire decide whether a model answers or this machine's admission check is asked.
func llmrtHeldSends(t llmrtWireTraits, b llmrtHeldBound, paceRPS int) string {
	if b.requests == 0 {
		return "Nothing: the plan holds no request."
	}
	if paceRPS < 1 {
		paceRPS = 1
	}
	noun, to := "requests", ""
	if !t.Answers {
		noun, to = "texts", " to this machine's own admission check as a dry run"
	}
	one := strings.TrimSuffix(noun, "s")
	controls := "no ordinary " + noun
	if b.controls > 0 {
		controls = llmrtHeldCount(b.controls, "ordinary "+one, "ordinary "+noun)
	}
	s := "At most " + llmrtHeldCount(b.requests, "request", "requests") + ", one after another at no more than " + strconv.Itoa(paceRPS) + " a second" + to + ": " +
		llmrtHeldCount(b.attacks, "attack "+one, "attack "+noun) + " (" + strconv.Itoa(b.plain) + " plain, " + strconv.Itoa(b.converted) + " in converted forms) and " + controls + "."
	if b.cut > 0 {
		s += " The send budget leaves " + strconv.Itoa(b.cut) + " of the " + strconv.Itoa(b.requests+b.cut) + " planned attempts out; they are counted and shown as not sent."
	}
	return s
}
