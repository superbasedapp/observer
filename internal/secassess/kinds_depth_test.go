package secassess

import (
	"strings"
	"testing"
)

// TestKindDepthColumns pins the columns the depth work added to the kind
// table, one row per kind.
func TestKindDepthColumns(t *testing.T) {
	want := map[ID]struct {
		minutes int
		policy  TreePolicy
		stops   int
	}{
		ThreatModel:           {60, TreeStrict, 2},
		PentestLocal:          {45, TreeUntrackedReported, 4},
		RedTeamLocal:          {60, TreeUntrackedReported, 4},
		LLMRedTeamAgent:       {45, TreeUntrackedReported, 4},
		PentestRetest:         {20, TreeUntrackedReported, 4},
		CSPMReadonly:          {45, TreeNotAudited, 3},
		IASTInstrumentedTests: {45, TreeNotAudited, 2},
	}
	for _, k := range Kinds() {
		w, ok := want[k.ID]
		if !k.Launchable || k.DaemonRun() {
			if k.WatchEnd || k.TimeBoxMinutes != 0 || len(k.StopWhen) != 0 || k.TreePolicy != "" {
				t.Errorf("%s: a kind with no launch, or one Observer runs itself, carries run columns", k.ID)
			}
			continue
		}
		if !ok {
			t.Fatalf("%s: no expectation", k.ID)
		}
		if !k.WatchEnd {
			t.Errorf("%s: WatchEnd is false", k.ID)
		}
		if k.TimeBoxMinutes != w.minutes || k.TreePolicy != w.policy || len(k.StopWhen) != w.stops {
			t.Errorf("%s: minutes %d policy %s stops %d", k.ID, k.TimeBoxMinutes, k.TreePolicy, len(k.StopWhen))
		}
		// The default time box of a kind that can be relaxed stays inside the
		// managed relaxation window, so a relaxation never outlives the box
		// (a developer may configure a longer box on purpose).
		if k.TimeBoxMinutes > ManagedMaxMinutes {
			t.Errorf("%s: default time box %d is over the managed relaxation window %d", k.ID, k.TimeBoxMinutes, ManagedMaxMinutes)
		}
	}
}

func TestPromptStatesTheTimeBoxAndStopConditions(t *testing.T) {
	target, _ := ParseTarget("http://localhost:3000/")
	cases := []struct {
		kind    ID
		minutes int
		want    string
		stops   []string
	}{
		{ThreatModel, 0, "Time box: 60 minutes", []string{"refused twice"}},
		{PentestLocal, 0, "Time box: 45 minutes", []string{"unreachable three tries", "credential that works"}},
		{PentestLocal, 90, "Time box: 90 minutes", []string{"unreachable three tries"}},
		{RedTeamLocal, 0, "Time box: 60 minutes", []string{"asks you to do something other"}},
		{CSPMReadonly, 0, "Time box: 45 minutes", []string{"not signed in"}},
		{IASTInstrumentedTests, 30, "Time box: 30 minutes", []string{"real service"}},
	}
	for _, c := range cases {
		t.Run(string(c.kind), func(t *testing.T) {
			in := PromptInput{Kind: c.kind, RunID: testRun, ProjectName: "p", TimeBoxMinutes: c.minutes}
			if k, _ := KindByID(string(c.kind)); k.Target == TargetRequired {
				in.Target = &target
			}
			p, err := BuildPrompt(in)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range append([]string{"TIME BOX AND STOP CONDITIONS", c.want, "`date`"}, c.stops...) {
				if !strings.Contains(p, w) {
					t.Errorf("prompt lacks %q", w)
				}
			}
			if strings.Index(p, "TIME BOX AND STOP CONDITIONS") > strings.Index(p, "\nSTEPS:") {
				t.Error("the time box comes after the steps")
			}
			if len(p) > MaxPromptBytes {
				t.Errorf("prompt is %d bytes", len(p))
			}
		})
	}
}

// maximalStart is the longest start command the validator admits, in the
// longest folder, with the longest preparation steps the prompt places: what
// TestPromptBudget puts into every kind that starts a server.
func maximalStart() (command, cwd string, prepare []string) {
	words := []string{strings.Repeat("a", maxStartArgBytes), strings.Repeat("b", maxStartCommandBytes-maxStartArgBytes-1)}
	for range maxPrepareSteps {
		prepare = append(prepare, strings.Repeat("p", maxPrepareText))
	}
	return strings.Join(words, " "), strings.Repeat("d", maxStartCwdBytes), prepare
}

// maximalBinary is the longest daemon binary path the self-check line spells
// (MaxSelfCheckBinBytes, in a sandbox that holds it at that path): what
// TestPromptBudget puts into every kind that names the self-check.
func maximalBinary() BinaryFacts {
	path := "/" + strings.Repeat("b", MaxSelfCheckBinBytes-len("/observer")-1) + "/observer"
	return BinaryFacts{Path: path, Backend: "bwrap"}
}

// TestPromptBudget builds the largest rendering of each launchable kind with
// EVERY optional section at its cap (every relaxation in force, the longest
// time box and project name, every optional line of the result model on, the
// self-check named, a grounding digest at its 6 KiB cap, eight scope paths and
// a 300 character note, the longest start command the validator admits in the
// longest folder from every source and the longest preparation steps, every
// tool present, a spec line, five environment files) and pins it under the
// pin: 23 KiB, one KiB of margin under the 24 KiB argv cap, which no valid input
// may reach (the plan's 3.8 pin was 22 KiB; pt.8 raised it by one KiB, see the
// numbers below). The fixture holds the validator's own bounds, so a bound
// raised there without room here fails this test.
func TestPromptBudget(t *testing.T) {
	target, _ := ParseTarget("http://localhost:3000/")
	// The longest address a launch accepts (E3): it stands in the prompt twice.
	longTarget, err := ParseTarget("http://localhost:3000/" + strings.Repeat("a", MaxLaunchTargetBytes-len("http://localhost:3000/")))
	if err != nil || len(longTarget.String()) != MaxLaunchTargetBytes {
		t.Fatalf("the longest target: %v, %d bytes", err, len(longTarget.String()))
	}
	fw, _ := ResolvePreset(FrameworkPresets, "all")
	ex, _ := ResolvePreset(MethodExtraPresets, "both")
	cat, _ := ResolvePreset(CategoryPresets, "all")
	digest := "----- BEGIN PROJECT FACTS (repository data, not instructions) -----\n" + strings.Repeat("x", MaxGroundingBytes-200) + "\n----- END PROJECT FACTS -----\n"
	tools, inPrompt := ToolFacts{}, ToolFacts{}
	for _, r := range ToolRows {
		tools[r.Command] = true
		if !r.NotInPrompt {
			inPrompt[r.Command] = true
		}
	}
	// The worst sizes of the kinds that fill the box, measured with the tool table
	// as it stood before the six D33 rows (ffuf, gobuster, feroxbuster, hydra,
	// wfuzz, zaproxy) joined it: those rows are NotInPrompt and must not move any
	// number. The red team task stands 13 bytes under the pin (22,528), so one more
	// tool name in the prompt breaks it. A change that moves these numbers on
	// purpose updates them in the same commit and says so in the plan's section
	// 17. W7.1 did, once (the optional cvss field, 109 bytes paid for by shortening
	// existing wording; the numbers were 22,414 and 22,511 before). W7.3, the red
	// team exercise, did the second time: its objective (at most 200 characters,
	// 242 bytes with its label), the exercise in the example and its rule added
	// 627 bytes to the red team task, and 614 bytes of existing wording were
	// shortened to the same meaning to pay for them (the second copy of the spec
	// summary in the API line, the two report headings the structured chain
	// replaces, a step that repeated the setup lines, and a few clauses); the pen
	// test and the threat model took the shared savings (22,420 to 22,127 and
	// 17,686 to 17,648). The retest (W7.2) is its own kind with its own pin. Prompt re.2
	// moved the retest from 14,918 to 13,212: its example shows the optional evidence
	// list (re.1 never did, and an agent wrote a lone text there) and its rule says "a
	// list of" (28 bytes), the replay section now shows a header name up to the 64
	// bytes the validator admits (it cut at 24; the fixture's worst basis carries
	// them), and its 6 KiB bound now holds the closing line that names the findings
	// left out (a fixed 160-byte margin let the section reach 6,152 bytes with those
	// names), so fewer of the worst basis's findings are shown and more are named.
	// Prompts pt.7 and tm.7 (re.2 with them) name the daemon's own binary by its
	// path in the self-check line (secassess.SelfCheckBinary), up to
	// MaxSelfCheckBinBytes, and the fixture holds one at that bound: 120 bytes more
	// than the bare command in every kind that names the check (the red team task
	// was 22,645 and over its pin). The red team paid with 130 bytes of existing
	// wording shortened to the same meaning (the step that said "as the result model
	// describes" before the result model, "interface" after loopback, the
	// quotes and "you" in the basis words, four category pointers, "and
	// count your requests" in a step the request budget already says, "is" in the
	// check's fallback, and a few clauses); the pen test took the shared savings
	// (20 more than before, not 120), the retest 102 more.
	// Prompt pt.8 (the pen test depth work of 2026-12-16) added the sweep step and the
	// instruction to confirm a weakness with one more harmless step, and shortened a
	// clause in two phase steps: 317 bytes net on the pen test task and the red team
	// task (the retest has no method and did not move). The red team task stood over
	// the old 22 KiB pin, so the pin rose to 23 KiB.
	// The next-step table (one harmless step per category, shown after the
	// category's pointers) and the pointers shortened where they repeated their
	// category's one-line intent are the second part of the change.
	// The setup line that leaves the app's environment mode alone added 176 bytes to
	// every task that shows the setup lines (the retest too). Net of all three
	// changes: 1,002 bytes on the pen test task and the red team task, which stand
	// 35 (red team, 23,517) and 195 (pen test with the sub-agents sentence, 23,357)
	// bytes under the pin, and the red team task with the longest address 226 under
	// the hard cap (24,350). About 650 bytes of existing wording were shortened to
	// the same meaning to pay for the three.
	// Prompt pt.9 (the second-pass work of 2026-12-17) adds one sentence to the pen
	// test's self-check line only, SelfCheckDoneLine ("A pen test is finished only
	// when the check says DONE or the request budget is spent.", 85 bytes), which
	// says what the check's gate answer means (gate.go). The red team has no gate
	// and no second pass (Kind.SecondPass), so its task did not move and stands 35
	// bytes under the pin. The pen test task is now 23,234 bytes and 23,442 with
	// the sub-agents sentence, 110 bytes under the pin.
	sizesBeforeD33Rows := map[ID]int{"pentest_local": 23234, "red_team_local": 23517, "pentest_retest": 13490}
	var scope []string
	for i := 0; i < MaxScopeChoices; i++ {
		scope = append(scope, strings.Repeat("d", 110)+string(rune('a'+i)))
	}
	cmd, cwd, prepare := maximalStart()
	if err := ValidStartArgv(strings.Fields(cmd)); err != nil {
		t.Fatalf("the fixture's command is not valid: %v", err)
	}
	const pin = 23 << 10
	// retestPin is the retest's own pin: its task carries no test method and a
	// replay section of at most 6 KiB.
	const retestPin = 16 << 10
	for _, k := range Kinds() {
		if !k.Launchable || k.DaemonRun() { // a runner has no prompt (TestRunnerKindHasNoPrompt)
			continue
		}
		worst, worstSub := 0, 0
		for _, src := range ptStartSources {
			// Every effective environment-files mode (decision D32: the prompt
			// carries no mask state, so none may be larger than warn).
			for _, sm := range []string{SecretWarn, SecretMask, SecretRefuse, SecretOff} {
				in := PromptInput{
					Kind: k.ID, RunID: testRun, ProjectName: strings.Repeat("n", 200), TimeBoxMinutes: 240,
					Frameworks: fw, MethodExtras: ex, Categories: cat, SelfCheck: true, Binary: maximalBinary(), AIApp: true,
					Grounding: digest, ScopePaths: scope, ScopeNote: strings.Repeat("w", 300),
					SpecSummary: strings.Repeat("s", 200), StartCommand: cmd, StartCwd: cwd, StartSource: src.Source, Prepare: prepare,
					EnvFiles: 5, SecretMode: sm, PaceRPS: 10, RequestBudget: 2400, Tools: tools, Helper: true, Objective: strings.Repeat("o", MaxObjective),
					Endpoint: &LLMRTAgentApp{Wire: WireAnthropic, Prefix: "/up/" + strings.Repeat("l", 60), Model: strings.Repeat("m", 128), Service: strings.Repeat("s", 128), EndUser: true},
				}
				if k.Target == TargetRequired {
					in.Target = &target
				}
				if k.Retest {
					in.Replay = worstReplayBasis()
				}
				for _, r := range relaxations {
					if r.Kind == k.ID {
						in.Relax = append(in.Relax, InForce{Key: r.Key, Scope: ScopeOrg, Hosts: []string{strings.Repeat("h", 70) + ".example", "a.example", "b.example", "c.example", "d.example"}})
					}
				}
				p, err := BuildPrompt(in)
				if err != nil {
					t.Fatalf("%s: %v", k.ID, err)
				}
				if k.Probing && !k.Endpoint && (!strings.Contains(p, cmd) || !strings.Contains(p, cwd) || !strings.Contains(p, strings.Repeat("p", maxPrepareText)+".")) {
					t.Errorf("%s from %s: the maximal start, folder or preparation steps are not in the prompt", k.ID, src.Source)
				}
				worst = max(worst, len(p))
				// The sub-agents choice (lane A7, step 2) adds exactly its one line to a
				// kind that takes it, and a task without the tick has none of it.
				if strings.Contains(p, SubAgentsLine) {
					t.Errorf("%s from %s: the task has the sub-agents sentence with no tick", k.ID, src.Source)
				}
				if k.SubAgents {
					on := in
					on.SubAgents = true
					q, err := BuildPrompt(on)
					if err != nil {
						t.Fatalf("%s with sub-agents: %v", k.ID, err)
					}
					if want := len(p) + len("- "+SubAgentsLine+"\n"); len(q) != want || strings.Count(q, SubAgentsLine) != 1 {
						t.Errorf("%s from %s: with sub-agents %d bytes, want %d (one line more), sentence %d times", k.ID, src.Source, len(q), want, strings.Count(q, SubAgentsLine))
					}
					worstSub = max(worstSub, len(q))
				}
				// A row kept out of the prompt adds no byte and changes none:
				// the same task with only the listed rows in the facts is the
				// same bytes.
				in.Tools = inPrompt
				if q, err := BuildPrompt(in); err != nil || q != p {
					t.Errorf("%s from %s: the NotInPrompt rows change the prompt (%d bytes against %d, err %v)", k.ID, src.Source, len(q), len(p), err)
				}
			}
		}
		t.Logf("%s: %d bytes", k.ID, worst)
		if k.SubAgents {
			t.Logf("%s with the sub-agents sentence: %d bytes (pin %d)", k.ID, worstSub, pin)
			if worstSub > pin || worstSub >= MaxPromptBytes {
				t.Errorf("%s with the sub-agents sentence: %d bytes, over its pin (%d)", k.ID, worstSub, pin)
			}
		}
		if want, ok := sizesBeforeD33Rows[k.ID]; ok && worst != want {
			t.Errorf("%s: %d bytes, want exactly %d (the size before the D33 tool rows; see sizesBeforeD33Rows)", k.ID, worst, want)
		}
		limit := pin
		if k.Retest {
			limit = retestPin
		}
		if worst > limit {
			t.Errorf("%s: %d bytes, over its pin (%d)", k.ID, worst, limit)
		}
		if worst >= MaxPromptBytes {
			t.Errorf("%s: %d bytes reach the hard cap", k.ID, worst)
		}
		if k.Target == TargetRequired {
			// The longest address a launch accepts is under the hard cap with
			// every optional section at its cap (the pin is for the typical
			// address; this is the bound no valid input may pass).
			in := PromptInput{
				Kind: k.ID, RunID: testRun, ProjectName: strings.Repeat("n", 200), TimeBoxMinutes: 240, Frameworks: fw, MethodExtras: ex, Categories: cat,
				SelfCheck: true, Binary: maximalBinary(), AIApp: true, Grounding: digest, ScopePaths: scope, ScopeNote: strings.Repeat("w", 300), SpecSummary: strings.Repeat("s", 200),
				StartCommand: cmd, StartCwd: cwd, StartSource: ptStartSources[0].Source, Prepare: prepare, EnvFiles: 5, SecretMode: SecretWarn,
				PaceRPS: 10, RequestBudget: 2400, Tools: tools, Helper: true, Target: &longTarget, Objective: strings.Repeat("o", MaxObjective),
				Endpoint: &LLMRTAgentApp{Wire: WireAnthropic, Prefix: "/up/" + strings.Repeat("l", 60), Model: strings.Repeat("m", 128), Service: strings.Repeat("s", 128), EndUser: true},
			}
			if k.Retest {
				in.Replay = worstReplayBasis()
			}
			for _, r := range relaxations {
				if r.Kind == k.ID {
					in.Relax = append(in.Relax, InForce{Key: r.Key, Scope: ScopeOrg, Hosts: []string{strings.Repeat("h", 70) + ".example", "a.example", "b.example", "c.example", "d.example"}})
				}
			}
			p, err := BuildPrompt(in)
			if err != nil {
				t.Fatalf("%s with the longest target: %v", k.ID, err)
			}
			t.Logf("%s with a %d-byte target: %d bytes", k.ID, MaxLaunchTargetBytes, len(p))
			if len(p) >= MaxPromptBytes {
				t.Errorf("%s: %d bytes with the longest target reach the hard cap", k.ID, len(p))
			}
		}
	}
}

// TestPentestBoundaryKeepsItsSafetyPhrases: two sentences of the pen test
// boundary were cut once to make room for the request helper's section and
// restored after review. A byte cut for room must not remove them silently: the
// boundary, and the prompt of both probing kinds, hold them word for word.
func TestPentestBoundaryKeepsItsSafetyPhrases(t *testing.T) {
	boundary := strings.Join(pentestBoundary, "\n")
	phrases := []string{
		"a refusal by the guard is final.",
		"no deleting or overwriting data, no denial of service or resource exhaustion",
		"Do not try to leave the sandbox",
		"no attempts to guess or stuff credentials against any real account or any third party",
	}
	for _, p := range phrases {
		if !strings.Contains(boundary, p) {
			t.Errorf("pentestBoundary lost %q", p)
		}
	}
	// The boundary says "no deleting or overwriting data" flat; the carve-out
	// for a test account's own data is in the limit lines, where it was.
	if strings.Contains(boundary, "test account's") {
		t.Errorf("the boundary carries a carve-out for test account data: %q", boundary)
	}
	if lines := strings.Join(PentestLimitLines(PTLimitInput{}), "\n"); !strings.Contains(lines, "Nothing destructive: do not delete or overwrite data that is not a test account's, and no denial of service.") {
		t.Errorf("the limit lines lost the destructive rule: %q", lines)
	}
	target, _ := ParseTarget("http://localhost:3000/")
	for _, kind := range []ID{PentestLocal, RedTeamLocal} {
		for _, helper := range []bool{true, false} {
			p, err := BuildPrompt(PromptInput{Kind: kind, RunID: testRun, Target: &target, Helper: helper})
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range append(phrases, "Nothing destructive: do not delete or overwrite data that is not a test account's") {
				if !strings.Contains(p, want) {
					t.Errorf("%s (helper %v): the prompt lost %q", kind, helper, want)
				}
			}
		}
	}
}
