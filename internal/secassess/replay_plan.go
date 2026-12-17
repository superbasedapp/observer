package secassess

import (
	"regexp"
	"strconv"
	"strings"
)

// jsonSecretRe finds a JSON field whose name says it holds a secret and whose
// value is a string or a number.
var jsonSecretRe = regexp.MustCompile(`(?i)"([A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|authorization)[A-Za-z0-9_.-]*)"\s*:\s*(?:"(?:[^"\\]|\\.)*"|-?[0-9][0-9.eE+-]*)`)

// ReplayRequest is one request a replay sends: the stored form of a finding's
// reproduction step or of its control request.
type ReplayRequest struct {
	Method  string     `json:"method"`
	Path    string     `json:"path"`
	Headers []PTHeader `json:"headers,omitempty"`
	Body    string     `json:"body,omitempty"`
	// Origin is the address (scheme://host:port) of a run of several the request
	// went to, read from the log record of the finding's attack (for the setup
	// steps and the attack) or control request; "" for a run of one address,
	// whose requests all go to its one address.
	Origin string `json:"origin,omitempty"`
}

// ReplayPlan is what a replay of one finding sends and what it is held to. It
// is built only from Observer's own stored copies (the checked model and the
// stored request log copy), never from the live log in the run folder, which
// the agent can write.
type ReplayPlan struct {
	Finding  string `json:"finding"`
	Title    string `json:"title"`
	Category string `json:"category,omitempty"`
	// Setup are the finding's earlier reproduction steps (a login, a request
	// that makes the state the attack needs), sent in order; Attack is the last
	// reproduction step, the request the finding is about.
	Setup  []ReplayRequest `json:"setup,omitempty"`
	Attack ReplayRequest   `json:"attack"`
	// Control is the stored control request: the one that should answer
	// differently from the attack.
	Control ReplayRequest `json:"control"`
	// When is the finding's response condition.
	When PTMatch `json:"when"`
	// LogAttack and LogControl are the statuses the stored copy of the request
	// log records for the two requests (0: not recorded). A replay whose answer
	// differs from them says so.
	LogAttack  int `json:"log_attack,omitempty"`
	LogControl int `json:"log_control,omitempty"`
	// LogSetup is the status the stored copy records for each setup step, one
	// entry for each of Setup (0: the copy holds no matching request, so the
	// step is judged on its own answer alone). The copy holds the records the
	// model cites, so a setup step it does not cite has none.
	LogSetup []int `json:"log_setup,omitempty"`
}

// ReplayRefusal is one reason a replay is not done, with the detail that follows
// the row's sentence.
type ReplayRefusal struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

// Words is the refusal as one sentence.
func (r ReplayRefusal) Words() string { return ReplayWords(r.Code, r.Detail) }

// replayCtx is what the plan rules read.
type replayCtx struct {
	doc    *PentestDoc
	probes map[string]ProbeRecord
	id     string
	f      PTFinding
	steps  []PTRepro
	ctl    ProbeRecord
}

// replayPlanRule is one row of the plan table: the first rule whose test holds
// refuses the replay with its code.
type replayPlanRule struct {
	code string
	// test reports that the rule refuses; detail is what follows the sentence.
	test func(c *replayCtx) (refuse bool, detail string)
}

// replayPlanRules is the ordered table PlanReplay walks, one test case per row
// (TestPlanReplayRows).
var replayPlanRules = []replayPlanRule{
	{ReplayUnknownFinding, func(c *replayCtx) (bool, string) {
		f, ok := findPTFinding(c.doc, c.id)
		c.f = f
		return !ok, ""
	}},
	{ReplayNoRequest, func(c *replayCtx) (bool, string) {
		for _, s := range c.f.Reproduction {
			if s.Request != nil && s.Request.Method != "" && s.Request.Path != "" {
				c.steps = append(c.steps, s)
			}
		}
		return len(c.steps) == 0, ""
	}},
	{ReplayHiddenCredential, func(c *replayCtx) (bool, string) { return hiddenValues(c.steps), "" }},
	{ReplayNoLog, func(c *replayCtx) (bool, string) { return len(c.probes) == 0, "" }},
	{ReplayNoControl, func(c *replayCtx) (bool, string) {
		ind := c.f.Indicator
		if ind == nil || ind.Control == "" || ind.Control == ind.Attack {
			return true, ""
		}
		rec, ok := c.probes[ind.Control]
		if !ok || !rec.Backs() || rec.Method == "" || rec.Path == "" {
			return true, "Observer's stored copy of the log does not hold it."
		}
		c.ctl = rec
		return false, ""
	}},
	{ReplayHiddenCredential, func(c *replayCtx) (bool, string) {
		return hiddenValues([]PTRepro{{Request: replayRequestOfProbe(c.ctl)}}), ""
	}},
	{ReplayControlIncomplete, func(c *replayCtx) (bool, string) {
		return c.ctl.ReqBodyBytes > len([]byte(c.ctl.ReqBodyExcerpt)), ""
	}},
	{ReplayNoCondition, func(c *replayCtx) (bool, string) {
		return c.f.Indicator.When == nil || c.f.Indicator.When.Empty(), ""
	}},
}

// replayRequestOfProbe is the stored request a log record holds, in the form a
// replay sends.
func replayRequestOfProbe(r ProbeRecord) *PTRequest {
	h := make([]PTHeader, 0, len(r.ReqHeaders))
	for _, x := range r.ReqHeaders {
		h = append(h, PTHeader{Name: x.N, Value: x.V})
	}
	return &PTRequest{Method: r.Method, Path: r.Path, Headers: h, Body: r.ReqBodyExcerpt}
}

// PlanReplay builds the replay of one finding of a checked penetration test
// from the stored copy of the run's request log (probes: the cited records, by
// id). A finding the replay cannot send is refused with the first row of the
// table that says so. The refusals that depend on the machine or the run's
// files (the platform, the audit, the log check) are made by the caller before
// this is asked.
func PlanReplay(doc *PentestDoc, probes []ProbeRecord, id string) (ReplayPlan, *ReplayRefusal) {
	c := &replayCtx{doc: doc, id: id, probes: make(map[string]ProbeRecord, len(probes))}
	for _, p := range probes {
		c.probes[p.ID] = p
	}
	for _, r := range replayPlanRules {
		if refuse, detail := r.test(c); refuse {
			return ReplayPlan{}, &ReplayRefusal{Code: r.code, Detail: detail}
		}
	}
	p := ReplayPlan{Finding: c.f.ID, Title: c.f.Title, Category: c.f.Category, When: *c.f.Indicator.When}
	for i, s := range c.steps {
		req := ReplayRequest{Method: s.Request.Method, Path: s.Request.Path, Headers: append([]PTHeader(nil), s.Request.Headers...), Body: s.Request.Body}
		if i == len(c.steps)-1 {
			p.Attack = req
		} else {
			p.Setup = append(p.Setup, req)
		}
	}
	cr := replayRequestOfProbe(c.ctl)
	p.Control = ReplayRequest{Method: cr.Method, Path: cr.Path, Headers: cr.Headers, Body: cr.Body, Origin: c.ctl.Origin}
	if a, ok := c.probes[c.f.Indicator.Attack]; ok && a.Backs() {
		p.LogAttack = a.Status
		// A finding's setup steps and its attack are one conversation with one
		// address of the run: the one the logged attack went to.
		if a.Origin != "" {
			for i := range p.Setup {
				p.Setup[i].Origin = a.Origin
			}
			p.Attack.Origin = a.Origin
		}
	}
	p.LogControl = c.ctl.Status
	for _, st := range p.Setup {
		p.LogSetup = append(p.LogSetup, logSetupStatus(probes, st, c.f.Indicator.Attack, c.f.Indicator.Control))
	}
	return p, nil
}

// logSetupStatus is the status the stored log copy records for a setup step: the
// answer to the request in the copy that has the step's method and path (and
// address, when both name one) and comes before the attack in the log, the
// latest such request, one with the step's own body before one with another.
// 0 when the copy holds none: the copy is the cited records, not the whole log,
// so a setup step the model does not cite is not in it.
func logSetupStatus(probes []ProbeRecord, step ReplayRequest, attack, control string) int {
	limit := 1 << 30
	for _, p := range probes {
		if p.ID == attack {
			limit = probeNumber(p.ID)
		}
	}
	status, sameBody := 0, false
	for _, p := range probes {
		if !p.Backs() || p.ID == attack || p.ID == control || probeNumber(p.ID) >= limit {
			continue
		}
		if !strings.EqualFold(p.Method, step.Method) || p.Path != step.Path {
			continue
		}
		if step.Origin != "" && p.Origin != "" && p.Origin != step.Origin {
			continue
		}
		same := p.ReqBodyExcerpt == step.Body
		if sameBody && !same {
			continue
		}
		status, sameBody = p.Status, same
	}
	return status
}

// ReplayAnswer is what the app in the box answered to one replayed request:
// the stored form of the answer (headers and body redacted and cleaned like a
// log record's).
type ReplayAnswer struct {
	Status      int           `json:"status"`
	Headers     []ProbeHeader `json:"headers,omitempty"`
	BodyBytes   int           `json:"body_bytes"`
	BodyExcerpt string        `json:"body_excerpt,omitempty"`
	MS          int           `json:"ms"`
}

// ReplayVerdict is how a replay's two answers read against the finding's
// condition.
type ReplayVerdict struct {
	// AttackHeld and ControlHeld say the finding's condition held for the
	// answer to the attack and to the control request.
	AttackHeld  bool `json:"attack_held"`
	ControlHeld bool `json:"control_held"`
	// Reproduced is AttackHeld and not ControlHeld: the same test the finding
	// was logged under (rows E17 and E18).
	Reproduced bool `json:"reproduced"`
	// AttackAnswered says the app answered the attack request with a status
	// below 500: a condition that does not hold on an answer is the app
	// refusing the attack, one that does not hold on a crash or no answer is
	// not (lane A6: the close reads it).
	AttackAnswered bool `json:"attack_answered,omitempty"`
	// ControlWorks says the control request answered the way the log recorded
	// it (the same status, and below 500; with no status recorded, below 500
	// alone), so the attack failing is not the whole app failing (lane A6: the
	// close reads it). A record made before this field existed reads false.
	ControlWorks bool `json:"control_works,omitempty"`
	// SetupWorks says every setup step answered the way the log recorded it (see
	// setupAnswered), so the replay reached the state the attack needs; it is
	// true for a finding with no setup step. A record made before this field
	// existed reads false, and the close reads it only for a replay that sent
	// setup steps.
	SetupWorks bool `json:"setup_works,omitempty"`
	// Differs lists, in plain words, where the replay's answer is not the one
	// the stored log copy records for the same request.
	Differs []string `json:"differs,omitempty"`
}

// Judge reads the answers against the plan's condition; setup holds the answers
// to the setup steps, in order. Whether the replay agrees with the log is a
// separate list (Differs): a log that was edited before it was checked shows up
// as an answer the clean box does not give.
func (p ReplayPlan) Judge(setup []ReplayAnswer, attack, control ReplayAnswer) ReplayVerdict {
	v := ReplayVerdict{
		AttackHeld:  p.When.Holds(attack.Status, attack.BodyExcerpt, attack.Headers),
		ControlHeld: p.When.Holds(control.Status, control.BodyExcerpt, control.Headers),
		SetupWorks:  true,
	}
	v.Reproduced = v.AttackHeld && !v.ControlHeld
	v.AttackAnswered = attack.Status > 0 && attack.Status < 500
	v.ControlWorks = control.Status > 0 && control.Status < 500 && (p.LogControl == 0 || control.Status == p.LogControl)
	for i, st := range p.Setup {
		logged, got := 0, 0
		if i < len(p.LogSetup) {
			logged = p.LogSetup[i]
		}
		if i < len(setup) {
			got = setup[i].Status
		}
		if setupAnswered(logged, got) {
			continue
		}
		v.SetupWorks = false
		step := "Setup step " + strconv.Itoa(i+1) + " (" + st.Method + " " + clip(st.Path, 60) + ")"
		switch {
		case got == 0:
			v.Differs = append(v.Differs, step+" got no answer in the replay.")
		case logged > 0:
			v.Differs = append(v.Differs, step+" was answered "+strconv.Itoa(logged)+" in the log and "+strconv.Itoa(got)+" in the replay.")
		default:
			v.Differs = append(v.Differs, step+" was answered "+strconv.Itoa(got)+" in the replay, and the log holds no answer for it to compare with.")
		}
	}
	if p.LogAttack > 0 && attack.Status != p.LogAttack {
		v.Differs = append(v.Differs, "The log records the attack as answered "+strconv.Itoa(p.LogAttack)+" and the replay got "+strconv.Itoa(attack.Status)+".")
	}
	if p.LogControl > 0 && control.Status != p.LogControl {
		v.Differs = append(v.Differs, "The log records the control as answered "+strconv.Itoa(p.LogControl)+" and the replay got "+strconv.Itoa(control.Status)+".")
	}
	return v
}

// setupAnswered says a setup step answered the way the log recorded it: with a
// recorded status, one of the same class (2xx for 2xx) and not a server error;
// with none recorded, any answer below 400, because a request that is meant to
// make the state the attack needs and is refused did not make it.
func setupAnswered(logged, got int) bool {
	if got <= 0 || got >= 500 {
		return false
	}
	if logged > 0 {
		return got/100 == logged/100
	}
	return got < 400
}

// ReplayJSONSecrets hides the value of a JSON field whose name says it holds a
// secret (password, secret, token, api key, authorization) wherever it
// appears in a text, whatever the value looks like. A replay record passes
// every request and response body through it on top of the redactor.
func ReplayJSONSecrets(s string) string {
	if !strings.ContainsRune(s, ':') {
		return s
	}
	return jsonSecretRe.ReplaceAllString(s, `"$1":"`+hiddenMarker+`"`)
}
