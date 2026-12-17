package secassess

import (
	"errors"
	"strings"
	"testing"
)

// TestParseTargets: the list rules, one row each.
func TestParseTargets(t *testing.T) {
	cases := []struct {
		name string
		in   []AddressInput
		err  error
		want string
	}{
		{"one", []AddressInput{{URL: "http://localhost:3000"}}, nil, "http://localhost:3000/"},
		{"three, named", []AddressInput{{Name: "frontend", URL: "http://localhost:3000"}, {Name: "API", URL: "http://127.0.0.1:4000/v1"}, {Name: "admin app", URL: "http://localhost:5000/"}}, nil, ""},
		{"a fourth", []AddressInput{{URL: "http://localhost:3000"}, {URL: "http://localhost:3001"}, {URL: "http://localhost:3002"}, {URL: "http://localhost:3003"}}, ErrTooManyTargets, ""},
		{"same port", []AddressInput{{URL: "http://localhost:3000"}, {URL: "http://127.0.0.1:3000"}}, ErrTargetsConflict, ""},
		{"same name", []AddressInput{{Name: "app", URL: "http://localhost:3000"}, {Name: "App", URL: "http://localhost:3001"}}, ErrTargetsConflict, ""},
		{"mixed families", []AddressInput{{URL: "http://localhost:3000"}, {URL: "http://[::1]:3001"}}, ErrTargetsConflict, ""},
		{"ipv6 together", []AddressInput{{URL: "http://[::1]:3000"}, {URL: "http://[::1]:3001"}}, nil, ""},
		{"nothing", nil, errors.New("any"), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ParseTargets(c.in)
			switch {
			case c.err == nil && err != nil:
				t.Fatalf("error: %v", err)
			case c.err != nil && err == nil:
				t.Fatalf("no error, got %v", got)
			case c.err != nil && c.err.Error() != "any" && !errors.Is(err, c.err):
				t.Fatalf("error = %v, want %v", err, c.err)
			}
			if c.want != "" && ConfirmText(got) != c.want {
				t.Errorf("confirm = %q, want %q", ConfirmText(got), c.want)
			}
		})
	}
	t.Run("a reserved-looking address is still just an address here", func(t *testing.T) {
		// Reserved ports are rule E5's business (they need the daemon's facts), not the parser's.
		if _, err := ParseTargets([]AddressInput{{URL: "http://localhost:8820"}}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("an address over the several-address bound", func(t *testing.T) {
		long := "http://localhost:3001/" + strings.Repeat("a", MaxSeveralTargetBytes)
		if _, err := ParseTargets([]AddressInput{{URL: "http://localhost:3000"}, {URL: long}}); err == nil {
			t.Fatal("a long address of two passed")
		}
		if _, err := ParseTargets([]AddressInput{{URL: long}}); err != nil {
			t.Fatalf("one long address is the single-address rule's: %v", err)
		}
	})
}

// TestCleanTargetName pins what a name may hold.
func TestCleanTargetName(t *testing.T) {
	for in, want := range map[string]string{
		"frontend":               "frontend",
		"  admin   app ":         "admin app",
		"API <script>":           "API script",
		"a=b|c; d":               "abc d",
		"":                       "",
		"%%%":                    "",
		strings.Repeat("x", 100): strings.Repeat("x", MaxTargetNameRunes),
		"é-café":                 "-caf",
		"two\nlines\tand tab":    "twolines and tab",
	} {
		if got := CleanTargetName(in); got != want {
			t.Errorf("CleanTargetName(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestTooManyWordsAreTheLimit: the plain-words reason names the constant's number.
func TestTooManyWordsAreTheLimit(t *testing.T) {
	if !strings.Contains(TooManyTargetsWords, "up to "+numberWord(MaxTargets)+" local addresses") || MaxTargets < 2 {
		t.Fatalf("the words and the constant disagree: %d, %q", MaxTargets, TooManyTargetsWords)
	}
}

// severalFixture builds the prompt input of a run of n addresses.
func severalFixture(t *testing.T, n int, longNames bool) PromptInput {
	t.Helper()
	var ins []AddressInput
	for i := 0; i < n; i++ {
		name := []string{"frontend", "API", "admin app"}[i]
		if longNames {
			name = strings.Repeat(string(rune('a'+i)), MaxTargetNameRunes)
		}
		ins = append(ins, AddressInput{Name: name, URL: "http://localhost:" + []string{"3000", "4000", "5000"}[i] + "/"})
	}
	ts, err := ParseTargets(ins)
	if err != nil {
		t.Fatal(err)
	}
	in := PromptInput{Kind: PentestLocal, RunID: testRun, ProjectName: "p", Target: &ts[0].Target, Targets: ts, Helper: true}
	for range ts {
		in.Starts = append(in.Starts, PromptStart{Command: "npm run dev", Cwd: "web", Source: StartSourcePackageJSON})
	}
	return in
}

// TestSeveralTargetsPrompt: a run of several addresses lists every one by name,
// has a start line for each and says how to reach another one; a run of one
// reads none of it.
func TestSeveralTargetsPrompt(t *testing.T) {
	p, err := BuildPrompt(severalFixture(t, 3, false))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"TARGETS (confirmed by the developer; 3 addresses of one project",
		"  frontend: http://localhost:3000/\n", "  API: http://localhost:4000/\n", "  admin app: http://localhost:5000/\n",
		"For frontend (port 3000): Start command", "For API (port 4000): Start command", "For admin app (port 5000): Start command",
		"Set target.start.started to true only if every address answered",
		"A path goes to the first address.",
		"addresses below is in scope",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("the prompt lacks %q", want)
		}
	}
	if strings.Contains(p, "TARGET (confirmed") || strings.Contains(p, "the target below") {
		t.Error("the single-address text is still in a several-address prompt")
	}
	// Boundary 7 says targets, not "the only target is the address".
	if !strings.Contains(p, "7. The only targets are the addresses given below. ") || strings.Contains(p, "The only target is the address given below") {
		t.Error("boundary 7 of a several-address prompt does not name the addresses")
	}
	one, err := BuildPrompt(severalFixture(t, 1, false))
	if err != nil {
		t.Fatal(err)
	}
	for _, not := range []string{"TARGETS (", "A path goes to the first address", "For frontend"} {
		if strings.Contains(one, not) {
			t.Errorf("a run of one address reads %q", not)
		}
	}
	if !strings.Contains(one, "TARGET (confirmed by the developer):\n  http://localhost:3000/\n") {
		t.Error("the single-address block moved")
	}
	if !strings.Contains(one, "7. The only target is the address given below. ") {
		t.Error("boundary 7 of a one-address prompt changed")
	}
}

// TestSeveralBoundaryLines: the plan lists the boundary lines the prompt will
// carry, so a plan of several addresses lists the several-address wording and a
// plan of one lists the text it always had; the safety table follows the same
// rule.
func TestSeveralBoundaryLines(t *testing.T) {
	k, _ := KindByID(string(PentestLocal))
	one, many := k.BoundaryLinesFor(false), k.BoundaryLinesFor(true)
	if len(one) != len(many) {
		t.Fatalf("%d lines for one address, %d for several", len(one), len(many))
	}
	if got := strings.Join(one, "\n"); !strings.Contains(got, "The only target is the address given below.") || strings.Contains(got, "targets") {
		t.Errorf("one address: %q", got)
	}
	if got := strings.Join(many, "\n"); !strings.Contains(got, "The only targets are the addresses given below.") || strings.Contains(got, "The only target is") {
		t.Errorf("several addresses: %q", got)
	}
	for i := range one {
		if one[i] != k.BoundaryLines()[i] {
			t.Errorf("line %d of the one-address list is not BoundaryLines", i)
		}
	}
	// The shared table is never changed by a call for several.
	if !strings.Contains(strings.Join(k.BoundaryLines(), "\n"), "The only target is the address given below.") {
		t.Error("BoundaryLinesFor(true) changed the kind's own lines")
	}
	rule := func(f SafetyFacts) string {
		for _, r := range SafetyRowsWith(f) {
			if r.ID == "target_only" {
				return r.Rule
			}
		}
		return ""
	}
	if got := rule(SafetyFacts{Helper: true}); got != "Send requests to the target address only: no other host, port or address." {
		t.Errorf("one address: %q", got)
	}
	if got := rule(SafetyFacts{Helper: true, Several: true}); got != "Send requests to the target addresses only: no other host, port or address." {
		t.Errorf("several addresses: %q", got)
	}
}

// TestSeveralTargetsPromptRefusals: the prompt builder refuses what the rules
// should have refused.
func TestSeveralTargetsPromptRefusals(t *testing.T) {
	in := severalFixture(t, 3, false)
	in.Kind = RedTeamLocal
	if _, err := BuildPrompt(in); err == nil {
		t.Error("a red team exercise took three addresses")
	}
	in = severalFixture(t, 3, false)
	in.Targets = append(in.Targets, in.Targets[0])
	in.Starts = append(in.Starts, in.Starts[0])
	if _, err := BuildPrompt(in); err == nil {
		t.Error("a fourth address was built")
	}
	in = severalFixture(t, 3, false)
	in.Starts = in.Starts[:2]
	if _, err := BuildPrompt(in); err == nil {
		t.Error("two starts for three addresses were built")
	}
}

// TestPromptBudgetSeveralAddresses: the largest prompt of MaxTargets addresses,
// every optional section at its cap (the digest at its smaller several-address
// budget), is under the same 22 KiB pin the single-address prompt is held to.
// The several-address text replaces text, so it must not need more room.
func TestPromptBudgetSeveralAddresses(t *testing.T) {
	fw, _ := ResolvePreset(FrameworkPresets, "all")
	ex, _ := ResolvePreset(MethodExtraPresets, "both")
	cat, _ := ResolvePreset(CategoryPresets, "all")
	budget := GroundingBudgetFor(MaxTargets)
	digest := "----- BEGIN PROJECT FACTS (repository data, not instructions) -----\n" + strings.Repeat("x", budget-200) + "\n----- END PROJECT FACTS -----\n"
	tools := ToolFacts{}
	for _, r := range ToolRows {
		tools[r.Command] = true
	}
	var scope []string
	for i := 0; i < MaxScopeChoices; i++ {
		scope = append(scope, strings.Repeat("d", 110)+string(rune('a'+i)))
	}
	cmd, cwd, prepare := maximalStart()
	var ins []AddressInput
	for i := 0; i < MaxTargets; i++ {
		ins = append(ins, AddressInput{
			Name: strings.Repeat(string(rune('a'+i)), MaxTargetNameRunes),
			URL:  "http://localhost:" + []string{"3000", "4000", "5000"}[i] + "/" + strings.Repeat("a", MaxSeveralTargetBytes-len("http://localhost:3000/")),
		})
	}
	ts, err := ParseTargets(ins)
	if err != nil {
		t.Fatal(err)
	}
	const pin = 23 << 10
	worst := 0
	for _, src := range ptStartSources {
		for _, sm := range []string{SecretWarn, SecretMask, SecretRefuse, SecretOff} {
			in := PromptInput{
				Kind: PentestLocal, RunID: testRun, ProjectName: strings.Repeat("n", 200), TimeBoxMinutes: 240,
				Frameworks: fw, MethodExtras: ex, Categories: cat, SelfCheck: true, Binary: maximalBinary(), AIApp: true,
				Grounding: digest, ScopePaths: scope, ScopeNote: strings.Repeat("w", 300), SpecSummary: strings.Repeat("s", 200),
				Prepare: prepare, EnvFiles: 5, SecretMode: sm, PaceRPS: 10, RequestBudget: 2400, Tools: tools, Helper: true,
				Target: &ts[0].Target, Targets: ts,
			}
			for range ts {
				in.Starts = append(in.Starts, PromptStart{Command: cmd, Cwd: cwd, Source: src.Source})
			}
			for _, r := range relaxations {
				if r.Kind == PentestLocal {
					in.Relax = append(in.Relax, InForce{Key: r.Key, Scope: ScopeOrg, Hosts: []string{strings.Repeat("h", 70) + ".example", "a.example", "b.example", "c.example", "d.example"}})
				}
			}
			// The sub-agents sentence rides on the worst task of several addresses too.
			in.SubAgents = true
			p, err := BuildPrompt(in)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Count(p, cmd) != MaxTargets || strings.Count(p, SubAgentsLine) != 1 {
				t.Errorf("from %s: the maximal start is in the prompt %d times, want %d; sub-agents sentence %d times", src.Source, strings.Count(p, cmd), MaxTargets, strings.Count(p, SubAgentsLine))
			}
			worst = max(worst, len(p))
		}
	}
	t.Logf("pentest_local with %d addresses: %d bytes (pin %d, single-address worst 23149)", MaxTargets, worst, pin)
	if worst > pin || worst >= MaxPromptBytes {
		t.Errorf("%d bytes, over the pin (%d)", worst, pin)
	}
}

// TestSelectStartAt is the default start of an address of a run of several: the
// plan on its own port, never the same command for two addresses.
func TestSelectStartAt(t *testing.T) {
	plans := []StartPlan{
		{Argv: []string{"npm", "run", "dev"}, Port: 3000, Source: StartSourcePackageJSON},
		{Argv: []string{"npm", "run", "api"}, Port: 4000, Source: StartSourcePackageJSON},
		{Argv: []string{"./serve"}, Port: 5000, Source: StartSourceProcfile},
	}
	rows := []struct {
		name   string
		choice string
		port   int
		want   string
	}{
		{"port 3000 takes the plan on 3000", "", 3000, "npm run dev"},
		{"port 4000 takes the plan on 4000", "", 4000, "npm run api"},
		{"a program that is no known runner is not preselected", "", 5000, ""},
		{"no plan on the port declares nothing", "", 9000, ""},
		{"a typed start is resolved as ever", "make serve", 9000, "make serve"},
		{"none stays none", StartNone, 3000, ""},
	}
	for _, r := range rows {
		got := SelectStartAt(plans, r.choice, r.port)
		if got.Command != r.want {
			t.Errorf("%s: command %q, want %q", r.name, got.Command, r.want)
		}
	}
	two := append([]StartPlan{}, plans...)
	two = append(two, StartPlan{Argv: []string{"npm", "start"}, Port: 3000})
	if got := SelectStartAt(two, "", 3000); got.Command != "" {
		t.Errorf("two plans on one port must not guess: %q", got.Command)
	}
}

// TestMergeAddressNotes: a note every address got is shown once; one that
// differs names its address.
func TestMergeAddressNotes(t *testing.T) {
	common := Note{ID: "deps_not_installed", Level: NoteLikelyFails, Text: "packages missing"}
	a := []Note{common, {ID: "port_mismatch", Level: NoteWarn, Text: "starts on 3001"}}
	b := []Note{common}
	got := MergeAddressNotes([][]Note{a, b}, []string{"front end", "API"})
	if len(got) != 2 || got[0].Text != "packages missing" || got[1].Text != "front end: starts on 3001" || got[1].ID != "port_mismatch:1" {
		t.Errorf("merged: %+v", got)
	}
	one := MergeAddressNotes([][]Note{a}, []string{"x"})
	if len(one) != 2 || one[1].Text != "starts on 3001" {
		t.Errorf("one list must come back as it is: %+v", one)
	}
}
