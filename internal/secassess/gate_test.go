package secassess

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// gateRec builds one request log record: sent, answered with the status, with a
// category label.
func gateRec(wstg string, status int) ProbeRecord {
	return ProbeRecord{Sent: true, Status: status, WSTG: wstg, Cost: 1, Role: "attack"}
}

// gateLog repeats a record n times.
func gateLog(n int, r ProbeRecord) []ProbeRecord {
	out := make([]ProbeRecord, n)
	for i := range out {
		out[i] = r
	}
	return out
}

// gateStart is the instant every gate test starts its run at.
var gateStart = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

// gateBase is a gate input with room (30 of 45 minutes left, 100 of 600 requests
// used) and one category, SESS, with too few requests.
func gateBase() GateInput {
	recs := gateLog(50, gateRec("INPV", 200))
	recs = append(recs, gateLog(50, gateRec("ATHZ", 200))...)
	return GateInput{
		Categories: []string{"INPV", "ATHZ", "SESS"},
		Log:        ProbeLog{Records: recs}, LogOK: true,
		Budget:    600,
		StartedAt: gateStart, TimeBoxMinutes: 45, Now: gateStart.Add(15 * time.Minute),
	}
}

// TestGateRows: one case per row of the reason table, top to bottom, plus the
// ordering between neighbours (the first row that holds decides).
func TestGateRows(t *testing.T) {
	no := false
	cases := []struct {
		name  string
		mod   func(in *GateInput)
		state string
		why   string
	}{
		{"no readable log", func(in *GateInput) { in.LogOK = false }, GateDone, GateWhyNoLog},
		{"target not started", func(in *GateInput) { in.Claims.Started = &no }, GateDone, GateWhyNotStarted},
		{"no log beats target not started", func(in *GateInput) { in.LogOK = false; in.Claims.Started = &no }, GateDone, GateWhyNoLog},
		{"budget spent", func(in *GateInput) { in.Budget = 100 }, GateDone, GateWhyBudgetSpent},
		{"time up", func(in *GateInput) { in.Now = gateStart.Add(46 * time.Minute) }, GateDone, GateWhyTimeUp},
		{"budget spent beats time up", func(in *GateInput) { in.Budget = 100; in.Now = gateStart.Add(46 * time.Minute) }, GateDone, GateWhyBudgetSpent},
		{"covered", func(in *GateInput) { in.Categories = []string{"INPV", "ATHZ"} }, GateDone, GateWhyCovered},
		{"little time", func(in *GateInput) { in.Now = gateStart.Add(40 * time.Minute) }, GateDone, GateWhyLittleRoom},
		{"little requests", func(in *GateInput) { in.Budget = 100 + GateRoomRequests - 1 }, GateDone, GateWhyLittleRoom},
		{"exactly enough time", func(in *GateInput) { in.Now = gateStart.Add(time.Duration(45-GateRoomMinutes) * time.Minute) }, GateNotDone, GateWhyThin},
		{"exactly enough requests", func(in *GateInput) { in.Budget = 100 + GateRoomRequests }, GateNotDone, GateWhyThin},
		{"thin with room", func(in *GateInput) {}, GateNotDone, GateWhyThin},
		{"a thin category the agent marked not applicable", func(in *GateInput) { in.Claims.Status = map[string]string{"SESS": "not_applicable"} }, GateDone, GateWhyCovered},
		{"a thin category the agent marked tool unavailable", func(in *GateInput) { in.Claims.Status = map[string]string{"SESS": "tool_unavailable"} }, GateDone, GateWhyCovered},
		{"a thin category the agent marked skipped is still thin", func(in *GateInput) { in.Claims.Status = map[string]string{"SESS": "skipped"} }, GateNotDone, GateWhyThin},
		{"a thin category the agent marked tested is still thin", func(in *GateInput) { in.Claims.Status = map[string]string{"SESS": "tested"} }, GateNotDone, GateWhyThin},
		{"no time box known leaves room", func(in *GateInput) { in.TimeBoxMinutes = 0 }, GateNotDone, GateWhyThin},
		{"no budget known leaves room", func(in *GateInput) { in.Budget = 0 }, GateNotDone, GateWhyThin},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := gateBase()
			c.mod(&in)
			got := EvaluateGate(in)
			if got.State != c.state || got.Why != c.why {
				t.Errorf("state %s why %s, want %s %s (%+v)", got.State, got.Why, c.state, c.why, got)
			}
			if _, ok := GateWhyWords[got.Why]; !ok {
				t.Errorf("reason %q has no words", got.Why)
			}
		})
	}
}

// TestGateCountsOnlyLoggedLabelledRequests: a request counts toward a category
// only when it reached the target, was answered, was not refused and carries the
// category label; a request with no label, a refused one, one that got no
// response and one of another category count for nothing here.
func TestGateCountsOnlyLoggedLabelledRequests(t *testing.T) {
	in := gateBase()
	in.Categories = []string{"SESS"}
	in.Log.Records = []ProbeRecord{
		gateRec("SESS", 200),
		gateRec("SESS", 404),
		{Sent: true, Status: 200, WSTG: "", Cost: 1},
		{Sent: true, Refused: "budget", Status: 0, WSTG: "SESS", Cost: 0},
		{Sent: true, Status: 0, WSTG: "SESS", Cost: 1, Error: "connection refused"},
		{Sent: false, Refused: "off_target", WSTG: "SESS"},
		gateRec("INPV", 200),
	}
	got := EvaluateGate(in)
	if len(got.Categories) != 1 || got.Categories[0].Requests != 2 || !got.Categories[0].Thin {
		t.Fatalf("SESS standing: %+v", got.Categories)
	}
	// Requests used counts every request the target saw, labelled or not: the
	// log's cost of the sent records (the two answered SESS requests, the
	// unlabelled one, the unanswered one and the INPV one: five; the refused
	// and the never-sent ones cost nothing).
	if got.RequestsUsed != 5 {
		t.Errorf("requests used %d, want 5", got.RequestsUsed)
	}
	in.Log.Records = append(in.Log.Records, gateRec("SESS", 500))
	got = EvaluateGate(in)
	if got.Categories[0].Requests != GateThinRequests || !got.Categories[0].Thin || got.Categories[0].More != got.Bar-GateThinRequests {
		t.Errorf("3 requests is under the bar of %d, not enough: %+v", got.Bar, got.Categories[0])
	}
	in.Log.Records = append(in.Log.Records, gateLog(got.Bar-GateThinRequests, gateRec("SESS", 200))...)
	if got = EvaluateGate(in); got.Categories[0].Requests != got.Bar || got.Categories[0].Thin || got.Categories[0].More != 0 {
		t.Errorf("at the bar the category is covered: %+v", got.Categories[0])
	}
}

// TestGateTimeAndRequestsLeft pins the arithmetic the lines print.
func TestGateTimeAndRequestsLeft(t *testing.T) {
	in := gateBase()
	got := EvaluateGate(in)
	if got.MinutesLeft != 30 || got.RequestsLeft != 500 || got.RequestsUsed != 100 || got.TimeBox != 45 || got.Budget != 600 || !got.Room {
		t.Errorf("standing: %+v", got)
	}
	in.Now = gateStart.Add(15*time.Minute + 59*time.Second)
	if got = EvaluateGate(in); got.MinutesLeft != 29 {
		t.Errorf("a partial minute does not round up: %d", got.MinutesLeft)
	}
	in.Now = gateStart.Add(2 * time.Hour)
	if got = EvaluateGate(in); got.MinutesLeft != 0 {
		t.Errorf("past the box reads 0 minutes: %d", got.MinutesLeft)
	}
	in = gateBase()
	in.TimeBoxMinutes, in.Budget = 0, 0
	if got = EvaluateGate(in); got.MinutesLeft != -1 || got.RequestsLeft != -1 || got.TimeBox != 0 || !got.Room {
		t.Errorf("no limits known: %+v", got)
	}
	in = gateBase()
	in.Budget = 50
	if got = EvaluateGate(in); got.RequestsLeft != 0 {
		t.Errorf("over the cap reads 0 left: %d", got.RequestsLeft)
	}
}

// TestGateDefaultsToAllCategories: no categories named means the twelve.
func TestGateDefaultsToAllCategories(t *testing.T) {
	in := gateBase()
	in.Categories = nil
	got := EvaluateGate(in)
	if len(got.Categories) != len(WSTGCategories) || len(got.Thin) != len(WSTGCategories)-2 {
		t.Errorf("%d categories, %d thin", len(got.Categories), len(got.Thin))
	}
	in.Categories = []string{"NOPE", "SESS"}
	if got = EvaluateGate(in); len(got.Categories) != 1 || got.Categories[0].ID != "SESS" {
		t.Errorf("an unknown id is ignored: %+v", got.Categories)
	}
}

func TestReadGateClaims(t *testing.T) {
	file := `{"schema":"observer.pentest.v1","target":{"start":{"started":true}},
	  "coverage":[{"category":"SESS","status":"tested"},{"category":"BUSL","status":"skipped"},{"category":"NOPE","status":"tested"}],
	  "findings":[{"id":"f1","title":"Login bypass\u001b[201~","category":"ATHN","rating":{"likelihood":4,"impact":4}},{"id":"bad id!","title":"x"}]}`
	c := ReadGateClaims([]byte(file))
	if !c.Read || c.Started == nil || !*c.Started {
		t.Fatalf("read %v started %v", c.Read, c.Started)
	}
	if c.Status["SESS"] != "tested" || c.Status["BUSL"] != "skipped" || len(c.Status) != 2 {
		t.Errorf("status: %v", c.Status)
	}
	if len(c.Findings) != 1 || c.Findings[0].ID != "f1" || c.Findings[0].Severity != "high" || strings.ContainsAny(c.Findings[0].Title, "\x1b") {
		t.Errorf("findings: %+v", c.Findings)
	}
	for _, bad := range []string{"", "not json", `{"coverage":`} {
		if got := ReadGateClaims([]byte(bad)); got.Read || got.Started != nil {
			t.Errorf("%q read as %+v", bad, got)
		}
	}
	if got := ReadGateClaims([]byte(`{"schema":"x"}`)); !got.Read || got.Started != nil || len(got.Status) != 0 {
		t.Errorf("an empty file: %+v", got)
	}
}

func TestGateLines(t *testing.T) {
	in := gateBase()
	lines := strings.Join(GateLines(EvaluateGate(in)), "\n")
	for _, want := range []string{"Observer's own count", "quote these numbers in the report's limits", "100 of 600 requests used, 500 left", "about 30 of 45 minutes left", "INPV 50, ATHZ 50, SESS 0", "The bar: each test category needs at least 25 logged requests", "worked out from the request budget of 600 requests and the time box of 45 minutes", "Under the bar:", "  SESS: 0 of 25 (25 more requests)", "Reaching the bar needs about 25 more requests in all", "NOT DONE YET", "--wstg", "not_applicable", "request budget is spent"} {
		if !strings.Contains(lines, want) {
			t.Errorf("not done lines lack %q:\n%s", want, lines)
		}
	}
	in.Categories = []string{"INPV"}
	lines = strings.Join(GateLines(EvaluateGate(in)), "\n")
	if !strings.Contains(lines, "DONE: every test category") || strings.Contains(lines, "NOT DONE") {
		t.Errorf("done lines:\n%s", lines)
	}
	in = gateBase()
	in.Now = gateStart.Add(40 * time.Minute)
	lines = strings.Join(GateLines(EvaluateGate(in)), "\n")
	if !strings.Contains(lines, "DONE: too little time") || !strings.Contains(lines, "Say in the report's limits") {
		t.Errorf("little room lines:\n%s", lines)
	}
	for _, w := range GateWhyWords {
		if strings.ContainsAny(w, "\u2013\u2014") {
			t.Errorf("a dash in %q", w)
		}
	}
}

func TestCategoriesInForce(t *testing.T) {
	pt, _ := KindByID(string(PentestLocal))
	if got := CategoriesInForce(pt, "auth_access"); strings.Join(got, ",") != "IDNT,ATHN,ATHZ,SESS" {
		t.Errorf("auth_access: %v", got)
	}
	if got := CategoriesInForce(pt, "nonsense"); len(got) != 12 {
		t.Errorf("an unknown preset takes the widest: %v", got)
	}
	ag, _ := KindByID(string(LLMRedTeamAgent))
	if len(ag.Categories) > 0 {
		if got := CategoriesInForce(ag, "all"); strings.Join(got, ",") != strings.Join(ag.Categories, ",") {
			t.Errorf("a kind that names categories keeps them: %v", got)
		}
	}
}

func TestGateSettingsValid(t *testing.T) {
	ok := GateSettings{StartedAt: "2026-12-17T10:00:00Z", TimeBoxMinutes: 45, Categories: []string{"INFO", "SESS"}}
	if !ok.Valid() {
		t.Fatal("a good settings block is refused")
	}
	for name, g := range map[string]GateSettings{
		"bad time":      {StartedAt: "yesterday", TimeBoxMinutes: 45},
		"negative box":  {StartedAt: ok.StartedAt, TimeBoxMinutes: -1},
		"huge box":      {StartedAt: ok.StartedAt, TimeBoxMinutes: 24*60 + 1},
		"unknown id":    {StartedAt: ok.StartedAt, Categories: []string{"XXXX"}},
		"too many ids":  {StartedAt: ok.StartedAt, Categories: strings.Split("INFO,CONF,IDNT,ATHN,ATHZ,SESS,INPV,ERRH,CRYP,BUSL,CLNT,APIT,INFO", ",")},
		"empty started": {},
	} {
		if g.Valid() {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestGateIsPentestOnly: the second pass belongs to the penetration test row and
// to no other kind.
func TestGateIsPentestOnly(t *testing.T) {
	for _, k := range Kinds() {
		if k.SecondPass != (k.ID == PentestLocal) {
			t.Errorf("%s: SecondPass %v", k.ID, k.SecondPass)
		}
		if k.SecondPass && (!k.Probing || k.Contract != ContractPentest) {
			t.Errorf("%s has a second pass but is not a probing pen test", k.ID)
		}
	}
}

// TestGateBarRows: one case per row of the bar table, top to bottom, and the
// edges between them. The bar scales with the run's own request cap and time
// box, never below the floor and never above the ceiling.
func TestGateBarRows(t *testing.T) {
	cases := []struct {
		row                                 string
		budget, minutes, categories, expect int
	}{
		{"B1", 0, 0, 12, GateThinRequests},
		{"B1", 600, 45, 0, GateThinRequests},
		{"B2", 60, 45, 12, GateThinRequests},
		{"B2", 6000, 5, 12, GateThinRequests},
		{"B3", 600, 45, 3, GateBarMax},
		{"B3", 6000, 24 * 60, 12, GateBarMax},
		{"B4", 600, 45, 12, 9},
		{"B4", 600, 0, 12, 25},
		{"B4", 300, 0, 12, 12},
		{"B4", 0, 45, 12, 9},
		{"B4", 600, 20, 12, 4},
		{"B4", 600, 45, 6, 18},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%s %d requests %d minutes %d categories", c.row, c.budget, c.minutes, c.categories), func(t *testing.T) {
			if got := GateBar(c.budget, c.minutes, c.categories); got != c.expect {
				t.Errorf("bar %d, want %d", got, c.expect)
			}
			if got := gateBarRowOf(c.budget, c.minutes, c.categories); got != c.row {
				t.Errorf("decided by row %s, want %s", got, c.row)
			}
		})
	}
	seen := map[string]bool{}
	for _, c := range cases {
		seen[c.row] = true
	}
	for _, row := range gateBarRows {
		if !seen[row.ID] {
			t.Errorf("bar row %s has no test case", row.ID)
		}
	}
}

// gateBarRowOf is the id of the bar row that decides for these facts (the same
// walk GateBar makes).
func gateBarRowOf(budget, minutes, categories int) string {
	f := barFacts{cats: categories}
	switch {
	case budget > 0 && minutes > 0:
		f.workable = min(budget, minutes*GateRequestsPerMinute)
	case budget > 0:
		f.workable = budget
	case minutes > 0:
		f.workable = minutes * GateRequestsPerMinute
	}
	if f.cats > 0 {
		f.scaled = f.workable * GateBarShare / 100 / f.cats
	}
	for _, row := range gateBarRows {
		if row.Hold(f) {
			return row.ID
		}
	}
	return ""
}

// benchmarkRunTwo is the shape of the second paid run of 2026-12-17: twelve
// categories, nine of them at exactly the old floor of 3 requests, 41 requests of
// 600 used and 36 of 45 minutes left.
func benchmarkRunTwo() GateInput {
	var recs []ProbeRecord
	cats := make([]string, 0, len(WSTGCategories))
	for i, c := range WSTGCategories {
		cats = append(cats, c.ID)
		n := 3
		if i < 3 {
			n = 5
		}
		recs = append(recs, gateLog(n, gateRec(c.ID, 200))...)
	}
	return GateInput{
		Categories: cats, Log: ProbeLog{Records: recs}, LogOK: true,
		Budget: 600, StartedAt: gateStart, TimeBoxMinutes: 45, Now: gateStart.Add(9 * time.Minute),
	}
}

// TestGateIsNotDoneAtTheOldFloor is the fault of the 2026-12-17 benchmark: an
// agent that fills every category to 3 requests, with most of its budget and
// time left, is told NOT DONE YET, with each category and how many more it should
// get; and it is DONE only when the budget or the time is genuinely spent, every
// category has the bar or is exempt.
func TestGateIsNotDoneAtTheOldFloor(t *testing.T) {
	in := benchmarkRunTwo()
	got := EvaluateGate(in)
	if got.State != GateNotDone || got.Why != GateWhyThin || got.Bar != 9 || len(got.Thin) != len(WSTGCategories) {
		t.Fatalf("3 requests a category with 90%% of the budget left: %+v", got)
	}
	// Three categories hold 5 requests, nine hold 3; each is 9 short by what it lacks.
	if want := 3*(9-5) + 9*(9-3); got.Need != want {
		t.Errorf("need %d, want %d", got.Need, want)
	}
	for _, c := range got.Categories {
		if !c.Thin || c.More != got.Bar-c.Requests {
			t.Errorf("%s: %+v", c.ID, c)
		}
	}
	lines := strings.Join(GateLines(got), "\n")
	for _, want := range []string{"INFO: 5 of 9 (4 more requests)", "ATHN: 3 of 9 (6 more requests)", "NOT DONE YET"} {
		if !strings.Contains(lines, want) {
			t.Errorf("the check's lines lack %q:\n%s", want, lines)
		}
	}

	// Every category at the bar: done, covered.
	in = benchmarkRunTwo()
	var more []ProbeRecord
	for _, c := range WSTGCategories {
		more = append(more, gateLog(9, gateRec(c.ID, 200))...)
	}
	in.Log.Records = more
	if got = EvaluateGate(in); got.State != GateDone || got.Why != GateWhyCovered || len(got.Thin) != 0 {
		t.Errorf("every category at the bar: %+v", got)
	}
	// One request short in one category: not done.
	in.Log.Records = in.Log.Records[1:]
	if got = EvaluateGate(in); got.State != GateNotDone || len(got.Thin) != 1 || got.Categories[0].More != 1 {
		t.Errorf("one short: %+v", got)
	}
	// Budget genuinely spent, with the categories thin: done.
	in = benchmarkRunTwo()
	in.Budget = 41
	if got = EvaluateGate(in); got.State != GateDone || got.Why != GateWhyBudgetSpent {
		t.Errorf("budget spent: %+v", got)
	}
	// Time genuinely over: done.
	in = benchmarkRunTwo()
	in.Now = gateStart.Add(46 * time.Minute)
	if got = EvaluateGate(in); got.State != GateDone || got.Why != GateWhyTimeUp {
		t.Errorf("time up: %+v", got)
	}
	// Every thin category marked not applicable: done.
	in = benchmarkRunTwo()
	in.Claims.Status = map[string]string{}
	for _, c := range WSTGCategories {
		in.Claims.Status[c.ID] = "not_applicable"
	}
	if got = EvaluateGate(in); got.State != GateDone || got.Why != GateWhyCovered || got.Need != 0 {
		t.Errorf("all not applicable: %+v", got)
	}
	// A run given a small cap is held to a small bar, never more than the cap
	// allows: 60 requests over 12 categories is 2 each, so the floor of 3.
	in = benchmarkRunTwo()
	in.Budget = 60
	if got = EvaluateGate(in); got.Bar != GateThinRequests {
		t.Errorf("a small cap holds the bar at the floor: %+v", got.Bar)
	}
}

// TestGateBarWords says where the bar comes from for each fact the run knows.
func TestGateBarWords(t *testing.T) {
	for _, c := range []struct {
		budget, minutes, categories int
		want                        string
	}{
		{600, 45, 12, "worked out from the request budget of 600 requests and the time box of 45 minutes: 50% of the requests the run can send, shared over 12 test categories, never fewer than 3 or more than 25 a category"},
		{600, 0, 12, "worked out from the request budget of 600 requests: 50%"},
		{0, 45, 1, "worked out from the time box of 45 minutes: 50% of the requests the run can send, shared over 1 test category"},
		{0, 0, 12, "no request budget or time box is known for this run, so the bar is the floor of 3"},
	} {
		if got := GateBarWords(c.budget, c.minutes, c.categories); !strings.Contains(got, c.want) {
			t.Errorf("%d/%d/%d: %q lacks %q", c.budget, c.minutes, c.categories, got, c.want)
		}
	}
}
