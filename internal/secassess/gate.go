package secassess

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// gate.go is the pen test's "is it finished" reading (the second-pass work,
// docs/code-security.md "The second pass"). The same pure function answers two
// callers, so they can never disagree: the self-check command the agent runs in
// its box (cmd/observer/security_assess_check.go), which tells it "not done yet"
// while time and requests are left and categories are thin, and the daemon's
// reconcile pass, which starts a second pass when a run stops early.
//
// What it reads is facts, never the agent's word alone: the request log the
// helper wrote (which categories got how many logged requests), the request cap
// and the time box the run was started under, and the categories the run was
// asked to test. The agent's own claims (coverage rows in assessment.json) only
// exempt a category (not applicable, tool unavailable) or name the target as not
// started. Nothing here reads a file or the clock: the caller passes plain
// values.

// The numbers the gate uses. They are constants on purpose: the plan names them,
// the check prints them and the docs state them, so the developer is never held
// to a hidden number.
const (
	// GateThinRequests is the floor of the bar (GateBar): the fewest logged
	// requests, labelled with a category, a category is ever held to. It was the
	// whole bar until 2026-12-17, when three paid runs showed agents filling every
	// thin category to exactly this number and stopping with nine tenths of their
	// request budget unused.
	GateThinRequests = 3
	// GateBarShare is the share, in percent, of the requests the run can workably
	// send that the bar spreads over the categories in force (see GateBar).
	GateBarShare = 50
	// GateRequestsPerMinute is the pace the time box is read at: the requests a
	// pen test can send in a minute of its time box, counting the agent's thinking
	// time. The benchmark runs of 2026-12-17 sent 5 to 6 a minute; the bar reads
	// it as a round 5 so that it never asks for more than the time allows.
	GateRequestsPerMinute = 5
	// GateBarMax is the most the bar ever asks of one category, however large the
	// budget and the time box are.
	GateBarMax = 25
	// GateRoomMinutes and GateRoomRequests are the least time and the fewest
	// requests that still leave room for more testing. With less of either, the
	// pen test is finished even if a category is thin (the report says so).
	GateRoomMinutes  = 8
	GateRoomRequests = 60
	// SecondPassQuiet is how long the run folder's files must have stayed
	// unchanged before Observer treats the agent as stopped (the agent writes its
	// report and assessment file last, and the request log changes with every
	// request).
	SecondPassQuiet = 90 * time.Second
	// SecondPassMaxFindings and SecondPassMaxTitle bound how much of the first
	// pass's own file the second pass's task quotes.
	SecondPassMaxFindings = 40
	SecondPassMaxTitle    = 100
)

// The gate's two answers.
const (
	// GateDone: the pen test may finish.
	GateDone = "done"
	// GateNotDone: there is room and categories are thin.
	GateNotDone = "not_done"
)

// The gate's reasons (closed words: the run page and the docs say each one in
// plain English, GateWhyWords).
const (
	// GateWhyThin: not done. Room is left and these categories are under the bar.
	GateWhyThin = "thin"
	// GateWhyCovered: done. Every category in force is exempt or has reached the
	// bar.
	GateWhyCovered = "covered"
	// GateWhyBudgetSpent: done. The request cap is used.
	GateWhyBudgetSpent = "budget_spent"
	// GateWhyTimeUp: done. The time box is over.
	GateWhyTimeUp = "time_up"
	// GateWhyLittleRoom: done. Categories are thin but less than GateRoomMinutes
	// or GateRoomRequests is left.
	GateWhyLittleRoom = "little_room"
	// GateWhyNotStarted: done. The agent says the target did not start, so more
	// requests cannot help.
	GateWhyNotStarted = "target_not_started"
	// GateWhyNoLog: done. The request log is not there to read (the helper was
	// off or withheld, the file is gone or unreadable), so Observer cannot say
	// what was tested and does not guess.
	GateWhyNoLog = "no_log"
)

// GateWhyWords says each reason in plain English.
var GateWhyWords = map[string]string{
	GateWhyThin:        "time and requests are left and some test categories are under the bar of logged requests",
	GateWhyCovered:     "every test category has reached the bar of logged requests or is marked as not applicable",
	GateWhyBudgetSpent: "the request budget is spent",
	GateWhyTimeUp:      "the time box is over",
	GateWhyLittleRoom:  "too little time or too few requests are left to test more",
	GateWhyNotStarted:  "the agent says the target did not start",
	GateWhyNoLog:       "there is no request log to read for this run",
}

// barFacts is what one row of the bar table reads: the requests the run can
// workably send (0: nothing is known to scale on), the categories in force and
// the share of that spread over each of them.
type barFacts struct {
	workable int
	cats     int
	scaled   int
}

// gateBarRows is the bar's table, top to bottom: the first row that holds
// decides how many logged requests each category is held to. The bar scales with
// the run's own request cap and time box, so a run that was given room is held to
// more than a token number. One test case per row (TestGateBarRows).
var gateBarRows = []struct {
	ID   string
	Name string
	Hold func(f barFacts) bool
	Bar  func(f barFacts) int
}{
	{"B1", "neither the request cap nor the time box is known: the floor", func(f barFacts) bool { return f.workable <= 0 || f.cats <= 0 }, func(barFacts) int { return GateThinRequests }},
	{"B2", "the share is under the floor: the floor", func(f barFacts) bool { return f.scaled < GateThinRequests }, func(barFacts) int { return GateThinRequests }},
	{"B3", "the share is over the ceiling: the ceiling", func(f barFacts) bool { return f.scaled > GateBarMax }, func(barFacts) int { return GateBarMax }},
	{"B4", "the share of the workable requests, spread over the categories", func(barFacts) bool { return true }, func(f barFacts) int { return f.scaled }},
}

// GateBar is how many logged requests each test category is held to in a run
// with this request cap (0: not known), time box in minutes (0: none) and number
// of categories. The workable requests are the cap, or what the time box allows at
// GateRequestsPerMinute if that is less; the bar spreads GateBarShare percent of
// them over the categories, never fewer than GateThinRequests and never more than
// GateBarMax. It never raises a cap: the bar asks for work inside the limits the
// developer set, and a category marked not applicable is left out of it.
func GateBar(budget, timeBoxMinutes, categories int) int {
	f := barFacts{cats: categories}
	switch {
	case budget > 0 && timeBoxMinutes > 0:
		f.workable = budget
		if t := timeBoxMinutes * GateRequestsPerMinute; t < f.workable {
			f.workable = t
		}
	case budget > 0:
		f.workable = budget
	case timeBoxMinutes > 0:
		f.workable = timeBoxMinutes * GateRequestsPerMinute
	}
	if f.cats > 0 {
		f.scaled = f.workable * GateBarShare / 100 / f.cats
	}
	for _, row := range gateBarRows {
		if row.Hold(f) {
			return row.Bar(f)
		}
	}
	return GateThinRequests
}

// GateBarWords says in plain English where the bar comes from, for the check's
// output and the plan.
func GateBarWords(budget, timeBoxMinutes, categories int) string {
	var from []string
	if budget > 0 {
		from = append(from, "the request budget of "+counted(budget, "request", "requests"))
	}
	if timeBoxMinutes > 0 {
		from = append(from, "the time box of "+counted(timeBoxMinutes, "minute", "minutes"))
	}
	if len(from) == 0 {
		return fmt.Sprintf("no request budget or time box is known for this run, so the bar is the floor of %d", GateThinRequests)
	}
	return fmt.Sprintf("worked out from %s: %d%% of the requests the run can send, shared over %s, never fewer than %d or more than %d a category", strings.Join(from, " and "), GateBarShare, counted(categories, "test category", "test categories"), GateThinRequests, GateBarMax)
}

// GateSettings is what Observer writes into the request helper's settings file
// (probe.json, "gate") when the run starts, so the self-check command, which
// opens no database and reads no configuration, knows the run's categories and
// time box. It is advice for the agent's own check: the daemon's second pass
// reads the same facts from the run record, never from this file.
type GateSettings struct {
	// StartedAt is when the run started, RFC 3339 in UTC.
	StartedAt string `json:"started_at"`
	// TimeBoxMinutes is the run's time box in minutes (0: none).
	TimeBoxMinutes int `json:"time_box_minutes"`
	// Categories are the test categories the run was asked to cover, in order.
	Categories []string `json:"categories"`
}

// Valid reports whether the settings are usable: a parsable start, a time box in
// range and only known category ids (at most twelve).
func (g GateSettings) Valid() bool {
	if _, err := time.Parse(time.RFC3339, g.StartedAt); err != nil {
		return false
	}
	if g.TimeBoxMinutes < 0 || g.TimeBoxMinutes > 24*60 || len(g.Categories) > len(WSTGCategories) {
		return false
	}
	for _, c := range g.Categories {
		if !isWSTG(c) {
			return false
		}
	}
	return true
}

// CategoriesInForce is the test categories a run of kind k is held to: the ones
// the kind names, else the preset the run was started under. An id that names no
// preset takes the widest preset (the same rule the plan and the validation use).
func CategoriesInForce(k Kind, presetID string) []string {
	if len(k.Categories) > 0 {
		return append([]string(nil), k.Categories...)
	}
	if m, ok := ResolvePreset(CategoryPresets, presetID); ok {
		return m
	}
	m, _ := ResolvePreset(CategoryPresets, CategoryPresets[0].ID)
	return m
}

// GateClaims is what the gate reads of the agent's assessment.json: its coverage
// rows, whether it says the target started and the findings it has written so
// far. The read is lenient (a half-written file reads as what it has), because
// the gate runs while the agent is still working; the strict check is the
// validator's.
type GateClaims struct {
	// Read says the file parsed as JSON.
	Read bool
	// Started is the agent's claim that the target started (nil: not said).
	Started *bool
	// Status is the agent's status for each category it gave a row for.
	Status map[string]string
	// Findings are the findings written so far (id, title, category, band).
	Findings []GateFinding
}

// GateFinding is one finding as the second pass's task quotes it. Severity is
// the band of the agent's own likelihood and impact ("" when they do not make a
// valid rating).
type GateFinding struct {
	ID       string
	Title    string
	Category string
	Severity string
}

// ReadGateClaims reads the gate's view of an assessment.json.
func ReadGateClaims(data []byte) GateClaims {
	var doc struct {
		Target struct {
			Start struct {
				Started *bool `json:"started"`
			} `json:"start"`
		} `json:"target"`
		Coverage []struct {
			Category string `json:"category"`
			Status   string `json:"status"`
		} `json:"coverage"`
		Findings []struct {
			ID       string `json:"id"`
			Title    string `json:"title"`
			Category string `json:"category"`
			Rating   Rating `json:"rating"`
		} `json:"findings"`
	}
	if len(data) == 0 || json.Unmarshal(data, &doc) != nil {
		return GateClaims{}
	}
	c := GateClaims{Read: true, Started: doc.Target.Start.Started, Status: map[string]string{}}
	for _, r := range doc.Coverage {
		if isWSTG(r.Category) {
			c.Status[r.Category] = r.Status
		}
	}
	for _, f := range doc.Findings {
		if !ValidItemID(f.ID) {
			continue
		}
		c.Findings = append(c.Findings, GateFinding{ID: f.ID, Title: clean(f.Title, SecondPassMaxTitle), Category: f.Category, Severity: string(BandOf(f.Rating))})
	}
	return c
}

// GateInput is everything the gate decides on.
type GateInput struct {
	// Categories are the categories the run was asked to cover (empty: all
	// twelve).
	Categories []string
	// Claims is the agent's file as ReadGateClaims read it.
	Claims GateClaims
	// Log is the parsed request log and LogOK whether it was readable (a log with
	// a problem still holds the records up to it, and reads as readable).
	Log   ProbeLog
	LogOK bool
	// Budget is the run's total request cap (0: unknown, then no request count is
	// said and none ends the run).
	Budget int
	// StartedAt, TimeBoxMinutes and Now give the time left; TimeBoxMinutes 0 or a
	// zero StartedAt means no time box is known.
	StartedAt      time.Time
	TimeBoxMinutes int
	Now            time.Time
}

// GateCategory is one category's standing.
type GateCategory struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Requests are the logged requests (sent, answered, not refused) labelled
	// with the category.
	Requests int `json:"requests"`
	// Claim is the agent's status for it ("" none).
	Claim string `json:"claim,omitempty"`
	// Exempt says the agent marked it not applicable or tool unavailable.
	Exempt bool `json:"exempt,omitempty"`
	// Thin says it has fewer logged requests than the bar and is not exempt, and
	// More how many more it should get to reach the bar (0 when it is not thin).
	Thin bool `json:"thin,omitempty"`
	More int  `json:"more,omitempty"`
}

// GateResult is the gate's answer.
type GateResult struct {
	// State is GateDone or GateNotDone and Why one of the GateWhy words.
	State string `json:"state"`
	Why   string `json:"why"`
	// Categories are the categories in force, in order, each with its standing.
	Categories []GateCategory `json:"categories,omitempty"`
	// Thin are the ids of the thin categories, in order.
	Thin []string `json:"thin,omitempty"`
	// Bar is the logged requests each category is held to for this run (GateBar)
	// and Need how many more requests all the thin categories need in all to reach
	// it.
	Bar  int `json:"bar"`
	Need int `json:"need,omitempty"`
	// BarWords says where the bar comes from (GateBarWords).
	BarWords string `json:"bar_words,omitempty"`
	// RequestsUsed counts the requests the target saw (the log's cost sum) and
	// RequestsLeft the cap minus that (-1: no cap known). Budget is the cap.
	RequestsUsed int `json:"requests_used"`
	RequestsLeft int `json:"requests_left"`
	Budget       int `json:"budget,omitempty"`
	// MinutesLeft is the whole minutes left of the time box (-1: none known; 0
	// when it is over or under a minute remains) and TimeBox the box.
	MinutesLeft int `json:"minutes_left"`
	TimeBox     int `json:"time_box_minutes,omitempty"`
	// Room says at least GateRoomMinutes and GateRoomRequests are left (a limit
	// that is not known does not take room away).
	Room bool `json:"room"`
}

// gateFacts is the working set the reason rows read.
type gateFacts struct {
	in   GateInput
	res  *GateResult
	thin int
}

// gateRows is the reason table, top to bottom: the first row that holds decides.
// One test case per row (TestGateRows).
var gateRows = []struct {
	State, Why string
	Hold       func(f gateFacts) bool
}{
	{GateDone, GateWhyNoLog, func(f gateFacts) bool { return !f.in.LogOK }},
	{GateDone, GateWhyNotStarted, func(f gateFacts) bool {
		return f.in.Claims.Started != nil && !*f.in.Claims.Started
	}},
	{GateDone, GateWhyBudgetSpent, func(f gateFacts) bool { return f.res.Budget > 0 && f.res.RequestsLeft <= 0 }},
	{GateDone, GateWhyTimeUp, func(f gateFacts) bool { return f.res.TimeBox > 0 && f.res.MinutesLeft <= 0 }},
	{GateDone, GateWhyCovered, func(f gateFacts) bool { return f.thin == 0 }},
	{GateDone, GateWhyLittleRoom, func(f gateFacts) bool { return !f.res.Room }},
	{GateNotDone, GateWhyThin, func(f gateFacts) bool { return true }},
}

// EvaluateGate answers whether the pen test may finish. It is the one decision
// every caller uses.
func EvaluateGate(in GateInput) GateResult {
	cats := in.Categories
	if len(cats) == 0 {
		cats = CategoryPresets[0].Members
	}
	res := GateResult{Budget: in.Budget, RequestsLeft: -1, MinutesLeft: -1, TimeBox: in.TimeBoxMinutes}
	perCat := map[string]int{}
	for _, r := range in.Log.Records {
		if r.Sent {
			res.RequestsUsed += r.Cost
		}
		if r.Backs() && r.WSTG != "" {
			perCat[r.WSTG]++
		}
	}
	if in.Budget > 0 {
		res.RequestsLeft = in.Budget - res.RequestsUsed
		if res.RequestsLeft < 0 {
			res.RequestsLeft = 0
		}
	}
	if in.TimeBoxMinutes > 0 && !in.StartedAt.IsZero() {
		left := in.StartedAt.Add(time.Duration(in.TimeBoxMinutes) * time.Minute).Sub(in.Now)
		res.MinutesLeft = int(left / time.Minute)
		if left <= 0 {
			res.MinutesLeft = 0
		}
	} else {
		res.TimeBox = 0
	}
	res.Bar = GateBar(in.Budget, in.TimeBoxMinutes, validCategories(cats))
	res.BarWords = GateBarWords(in.Budget, in.TimeBoxMinutes, validCategories(cats))
	thin := 0
	for _, id := range cats {
		cat, ok := WSTGCategoryByID(id)
		if !ok {
			continue
		}
		gc := GateCategory{ID: id, Title: cat.Title, Requests: perCat[id], Claim: in.Claims.Status[id]}
		gc.Exempt = gc.Claim == "not_applicable" || gc.Claim == "tool_unavailable"
		gc.Thin = !gc.Exempt && gc.Requests < res.Bar
		if gc.Thin {
			thin++
			gc.More = res.Bar - gc.Requests
			res.Need += gc.More
			res.Thin = append(res.Thin, id)
		}
		res.Categories = append(res.Categories, gc)
	}
	res.Room = (res.MinutesLeft < 0 || res.MinutesLeft >= GateRoomMinutes) && (res.RequestsLeft < 0 || res.RequestsLeft >= GateRoomRequests)
	f := gateFacts{in: in, res: &res, thin: thin}
	for _, row := range gateRows {
		if row.Hold(f) {
			res.State, res.Why = row.State, row.Why
			break
		}
	}
	return res
}

// validCategories counts the ids of cats that name a test category (the ones the
// gate reads a standing for).
func validCategories(cats []string) int {
	n := 0
	for _, id := range cats {
		if _, ok := WSTGCategoryByID(id); ok {
			n++
		}
	}
	return n
}

// GateLines is the gate's answer as plain lines for the self-check command: the
// numbers first (the request log's own, which the agent should quote in the
// report's limits and not its own count), the bar and where it comes from, the
// categories under it with how many more requests each should get, then the
// verdict and what to do. The last line of the verdict starts with "NOT DONE YET"
// or "DONE", so the agent cannot miss which it is.
func GateLines(r GateResult) []string {
	var out []string
	var facts []string
	if r.Budget > 0 {
		facts = append(facts, fmt.Sprintf("%d of %d requests used, %d left", r.RequestsUsed, r.Budget, r.RequestsLeft))
	} else {
		facts = append(facts, fmt.Sprintf("%d requests used", r.RequestsUsed))
	}
	if r.TimeBox > 0 {
		facts = append(facts, fmt.Sprintf("about %d of %d minutes left", r.MinutesLeft, r.TimeBox))
	}
	out = append(out, "Request log (Observer's own count from the request helper's log; quote these numbers in the report's limits, not your own count): "+strings.Join(facts, "; ")+".")
	if len(r.Categories) > 0 {
		parts := make([]string, 0, len(r.Categories))
		for _, c := range r.Categories {
			part := fmt.Sprintf("%s %d", c.ID, c.Requests)
			if c.Exempt {
				part += " (" + c.Claim + ")"
			}
			parts = append(parts, part)
		}
		out = append(out, "Logged requests by test category: "+strings.Join(parts, ", ")+".")
	}
	if r.Bar > 0 {
		out = append(out, fmt.Sprintf("The bar: each test category needs at least %s (%s). A category you mark not_applicable or tool_unavailable is left out.", counted(r.Bar, "logged request", "logged requests"), r.BarWords))
	}
	if len(r.Thin) > 0 {
		out = append(out, "Under the bar:")
		for _, c := range r.Categories {
			if c.Thin {
				out = append(out, fmt.Sprintf("  %s: %d of %d (%s)", c.ID, c.Requests, r.Bar, counted(c.More, "more request", "more requests")))
			}
		}
		out = append(out, fmt.Sprintf("Reaching the bar needs about %s in all.", counted(r.Need, "more request", "more requests")))
	}
	switch r.State {
	case GateNotDone:
		out = append(out, fmt.Sprintf("NOT DONE YET: %s. Test the categories above now, with the request helper and --wstg set to the category, take a confirmed flaw one harmless step further, then update assessment.json and report.md and run this check again. Requests count only when they test something: they are logged with the category you give them, and the report's limits will quote this log. If a category does not apply to this app, set its coverage status to not_applicable with the reason. A pen test is finished only when this check says DONE or the request budget is spent.", GateWhyWords[r.Why]))
	default:
		line := "DONE: " + GateWhyWords[r.Why] + "."
		if len(r.Thin) > 0 {
			line += " Say in the report's limits which categories were not tested, and why."
		}
		out = append(out, line)
	}
	return out
}
