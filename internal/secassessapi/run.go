package secassessapi

import (
	"context"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// The account slots. A test holds up to three accounts: two ordinary ones (a and
// b) and, when the person has one, an admin. The pure core names a slot and never
// holds a credential; the sender applies it.
const (
	SlotNone  = ""
	SlotA     = "a"
	SlotB     = "b"
	SlotAdmin = "admin"
)

// Slots lists the account slots in order.
func Slots() []string { return []string{SlotA, SlotB, SlotAdmin} }

// SkippedWords is the one sentence an operation that changes data carries when
// the person did not tick the box.
const SkippedWords = "skipped: data-changing call, needs the tick"

// Account is one test account as the core sees it: the label shown in every
// record, and the name of the header its credential travels in (for the
// reproduction request). It holds no credential.
type Account struct {
	Label  string
	Header string
}

// Request is one request the test asks the sender for. The sender adds the
// credential of the named account; the core never holds one.
type Request struct {
	// Account is the slot ("" sends no credential).
	Account string
	Method  string
	// Path is the path with the base prefix and the query, as sent.
	Path string
	// Body is the request body ("" none); a body is sent as JSON.
	Body string
}

// Sender sends one request and returns what came back, or an Answer with a
// failure word. It must not return a credential in an answer: it hides the value
// of every credential header it set and any literal token found in the response.
type Sender func(ctx context.Context, r Request) Answer

// Input is what a run needs, all plain values.
type Input struct {
	Spec     Spec
	SpecPath string
	Base     Base
	// Accounts holds the slots the person has set up.
	Accounts map[string]Account
	// RecordIDs names, per operation id, the id of a record that belongs to
	// account b: the value the record-ownership check asks account a for.
	RecordIDs map[string]string
	// AllowChange is the person's tick for calls that change data.
	AllowChange bool
	// TokenHome is where the accounts' tokens are kept (HomeKeychain, HomeFile; ""
	// not known). It is only ever printed, as words.
	TokenHome string
	// MaxRequests is the most requests a run sends; 0 reads as DefaultMaxRequests.
	MaxRequests int
	// Now is the clock for the request log; nil reads time.Now.
	Now func() time.Time
	// Redact removes secrets from a text before it is stored; nil leaves it.
	Redact func(string) string
}

// DefaultMaxRequests is the request limit when none is set.
const DefaultMaxRequests = 400

// excerptChars is how many characters of a body the log keeps.
const excerptChars = 1024

// Result is the outcome of one check on one operation, as the results table
// shows it.
type Result struct {
	Op    string `json:"op"`
	Check string `json:"check"`
	State string `json:"state"`
	Rule  string `json:"rule,omitempty"`
	Code  string `json:"code,omitempty"`
	Words string `json:"words"`
	// Note labels how the check was set up when that changes how far to trust it:
	// IDExampleNote when the record id came from the example in the file rather
	// than from the person.
	Note string `json:"note,omitempty"`
	// Probes are the ids of the logged requests the result rests on.
	Probes []string `json:"probes,omitempty"`
	// Finding is the id of the finding the result raised.
	Finding string `json:"finding,omitempty"`
}

// Outcome is everything a run produced.
type Outcome struct {
	Results  []Result
	Log      []secassess.ProbeRecord
	Findings []secassess.PTFinding
	// Sent is how many requests were sent; Answered how many got a response.
	Sent     int
	Answered int
	// Stop is why the run ended: "" when it went through every operation, else
	// a stop word of the red team vocabulary: budget (the request limit was reached),
	// cancelled, or target_unreachable.
	Stop string
}

// probe is a request that was sent (or is being reused), by its log id.
type probe struct {
	id      string
	ans     Answer
	account string
}

type runner struct {
	in   Input
	send Sender
	max  int
	now  func() time.Time
	last time.Time
	out  Outcome
	// cache holds the requests already sent, so a request two checks share is
	// sent once and cited twice.
	cache map[string]*probe
	// control is the shared request to a path the file does not declare.
	control *probe
	// findings counts the findings made per check, for their ids.
	findings map[string]int
	limited  bool
	// proofDone says account a's own test call was tried (once per run) and
	// proofProbe is the call that decided it: the first success, the 401, or the
	// last answer. nil after proofDone means no call could be tried.
	proofDone  bool
	proofProbe *probe
	// proofList caches proofOps (listed says it was built).
	proofList   []Op
	proofListed bool
	// n404 counts the answers that were a 404, to tell a wrong base address.
	n404 int
	// unreachable counts the requests in a row that found nobody listening.
	unreachable int
}

// Run goes through every operation of the file in order and runs the three
// checks on it, sending requests through send. It never panics and never returns
// an error: a request that failed is a record with an error word, and a check
// that could not be made says so. Only a cancelled context stops it early.
func Run(ctx context.Context, in Input, send Sender) Outcome {
	r := &runner{in: in, send: send, max: in.MaxRequests, now: in.Now, cache: map[string]*probe{}, findings: map[string]int{}}
	if r.max <= 0 {
		r.max = DefaultMaxRequests
	}
	if r.now == nil {
		r.now = time.Now
	}
	for i, op := range in.Spec.Ops {
		if ctx.Err() != nil && r.out.Stop == "" {
			r.out.Stop = secassess.StopCancelled
		}
		if r.out.Stop != "" {
			// The test ended: the operations it did not reach say so, they are never
			// left out of the list or read as clear.
			for _, rest := range in.Spec.Ops[i:] {
				r.add(rest, CheckAll, notChecked(ResNotReached, "The test ended before it reached this operation."))
			}
			break
		}
		r.op(ctx, op)
	}
	if r.out.Stop == "" && ctx.Err() != nil {
		r.out.Stop = secassess.StopCancelled
	}
	if r.out.Stop == "" && r.limited {
		r.out.Stop = secassess.StopBudget
	}
	r.wrongBase()
	return r.out
}

// wrongBase reads a run in which every answer was a 404: the paths of the file
// were not found at the address, which usually means the base address lacks a
// prefix such as /api/v1. The readings that came from those answers say so
// instead of each naming a status.
func (r *runner) wrongBase() {
	if r.out.Answered < 2 || r.n404 != r.out.Answered {
		return
	}
	for i := range r.out.Results {
		res := &r.out.Results[i]
		if res.State != StateNotChecked {
			continue
		}
		switch res.Code {
		case "unexpected_status", "owner_cannot_read", "admin_cannot_call", "account_not_proved":
			res.Rule, res.Code, res.Words = "", ResWrongBase, WrongBaseWords
		}
	}
}

// op runs the checks of one operation.
func (r *runner) op(ctx context.Context, op Op) {
	if !op.Safe() && !r.in.AllowChange {
		r.add(op, CheckAll, Judgement{State: StateSkipped, Code: ResNeedsTick, Words: SkippedWords})
		return
	}
	if !op.Secured {
		w := "The file declares no login for this operation, so there is nothing to check."
		for _, c := range []string{CheckNoLogin, CheckBOLA, CheckBFLA} {
			r.add(op, c, Judgement{State: StateNotApplicable, Code: "public", Words: w})
		}
		return
	}
	// The record id, when the record-ownership check applies, is also what the
	// no-login call carries, so the two checks share one request.
	rec, recWhy, fromExample := r.recordID(op)
	r.noLogin(ctx, op, rec)
	r.bola(ctx, op, rec, recWhy, fromExample)
	r.bfla(ctx, op, rec)
}

// bolaCandidate says the record-ownership check applies to the operation: a
// read of one record named by one path parameter, not an admin call.
func bolaCandidate(op Op) bool {
	return op.Method == "GET" && len(op.PathParams) == 1 && !op.Admin
}

// IDExampleNote labels a result whose record id was not given by the person but
// taken from the example in the file, so it never reads as an id proved to belong
// to account b.
const IDExampleNote = "id taken from the example in the file"

// recordID returns the record id the operation is called with: the person's, else
// the file's own example (fromExample says so). why is the plain reason there is
// none.
func (r *runner) recordID(op Op) (id, why string, fromExample bool) { return recordIDOf(r.in, op) }

// recordIDOf is recordID for an input, so the plan and the run read it alike.
func recordIDOf(in Input, op Op) (id, why string, fromExample bool) {
	if !bolaCandidate(op) {
		return "", "", false
	}
	if v := strings.TrimSpace(in.RecordIDs[op.ID]); v != "" {
		return v, "", false
	}
	if p := op.PathParams[0]; p.Have && !p.Guessed {
		return p.Value, "", true
	}
	return "", "Give the id of a record that belongs to account b, which this check asks account a for.", false
}

// path builds the path of a request for an operation, with the record id when
// there is one.
func (r *runner) path(op Op, rec string) string {
	var override map[string]string
	if rec != "" {
		override = map[string]string{op.PathParams[0].Name: rec}
	}
	return BuildPath(r.in.Base.Prefix, op, override)
}

// why returns the plain reason an operation cannot be called, or "".
func (r *runner) why(op Op, path string) string {
	switch {
	case MissingQuery(op) != "":
		return "The file lists the query parameter " + MissingQuery(op) + " as required and gives no value to send; add an example for it."
	case !secassess.ValidRequestPath(path):
		return "The path built from the file holds a character the test does not send."
	case !op.Safe() && op.BodyUnsupported:
		return "The file declares a body of a kind the test does not send (it sends JSON only)."
	}
	return ""
}

func (r *runner) noLogin(ctx context.Context, op Op, rec string) {
	path := r.path(op, rec)
	if w := r.why(op, path); w != "" {
		r.add(op, CheckNoLogin, notChecked(ResUnsendable, w))
		return
	}
	a, c, why := r.pair(ctx, op, SlotNone, path, "no login", "attack")
	if why != "" {
		r.add(op, CheckNoLogin, notChecked(ResLimit, why))
		return
	}
	j := JudgeNoLogin(a.ans, c.ans)
	r.judged(op, CheckNoLogin, j, []string{"CWE-306"}, a, c, judgedExtra{})
}

func (r *runner) bola(ctx context.Context, op Op, rec, recWhy string, fromExample bool) {
	if !bolaCandidate(op) {
		r.add(op, CheckBOLA, Judgement{State: StateNotApplicable, Code: "no_record", Words: "This is not a read of one record named in the path, so the record-ownership check does not apply."})
		return
	}
	switch {
	case rec == "":
		r.add(op, CheckBOLA, notChecked(ResNoRecordID, recWhy))
		return
	case !r.has(SlotA) || !r.has(SlotB):
		r.add(op, CheckBOLA, notChecked(ResNeedsAccounts, "This check needs two ordinary accounts, a and b. Add the missing one."))
		return
	}
	path := r.path(op, rec)
	if w := r.why(op, path); w != "" {
		r.add(op, CheckBOLA, notChecked(ResUnsendable, w))
		return
	}
	// The no-login call of the same URL is the control; it was sent by the check
	// above when it could be.
	need := r.fresh(SlotB, op, path) + r.fresh(SlotA, op, path) + r.fresh(SlotNone, op, path) + r.proofNeed()
	if !r.room(need) {
		r.add(op, CheckBOLA, notChecked(ResLimit, r.limitWords()))
		return
	}
	owner := r.call(ctx, op, SlotB, path, "owner reads the record", "")
	att := r.call(ctx, op, SlotA, path, "other account reads the record", "attack")
	ctl := r.call(ctx, op, SlotNone, path, "no login, same record", "control")
	if owner == nil || att == nil || ctl == nil {
		r.add(op, CheckBOLA, r.stopWords())
		return
	}
	proof, stop := r.proofFor(ctx, att, owner.ans.OK() && ctl.ans.Got() && !ctl.ans.OK())
	if stop != nil {
		r.add(op, CheckBOLA, *stop)
		return
	}
	j := JudgeBOLA(owner.ans, att.ans, ctl.ans, proofAnswer(proof))
	x := judgedExtra{extra: []*probe{owner}, proof: proof}
	if fromExample {
		x.note = IDExampleNote
	}
	r.judged(op, CheckBOLA, j, []string{"CWE-639"}, att, ctl, x)
}

func (r *runner) bfla(ctx context.Context, op Op, rec string) {
	if !op.Admin {
		r.add(op, CheckBFLA, Judgement{State: StateNotApplicable, Code: "not_admin", Words: "The file does not name this an admin operation (no admin in its path, tags or scopes), so the admin check does not apply."})
		return
	}
	needsAdmin := op.Safe()
	switch {
	case !r.has(SlotA):
		r.add(op, CheckBFLA, notChecked(ResNeedsAccounts, "This check needs an ordinary account, a. Add it."))
		return
	case needsAdmin && !r.has(SlotAdmin):
		r.add(op, CheckBFLA, notChecked(ResNeedsAdmin, "This check needs an admin account to compare with. Add one."))
		return
	}
	path := r.path(op, rec)
	if w := r.why(op, path); w != "" {
		r.add(op, CheckBFLA, notChecked(ResUnsendable, w))
		return
	}
	need := r.fresh(SlotA, op, path) + r.fresh(SlotNone, op, path) + r.proofNeed()
	if needsAdmin {
		need += r.fresh(SlotAdmin, op, path)
	}
	if !r.room(need) {
		r.add(op, CheckBFLA, notChecked(ResLimit, r.limitWords()))
		return
	}
	var adm *probe
	if needsAdmin {
		adm = r.call(ctx, op, SlotAdmin, path, "admin account calls it", "")
		if adm == nil {
			r.add(op, CheckBFLA, r.stopWords())
			return
		}
	}
	att := r.call(ctx, op, SlotA, path, "ordinary account calls it", "attack")
	ctl := r.call(ctx, op, SlotNone, path, "no login, same call", "control")
	if att == nil || ctl == nil {
		r.add(op, CheckBFLA, r.stopWords())
		return
	}
	proof, stop := r.proofFor(ctx, att, ctl.ans.Got() && !ctl.ans.OK() && (adm == nil || adm.ans.OK()))
	if stop != nil {
		r.add(op, CheckBFLA, *stop)
		return
	}
	var admAns *Answer
	var extra []*probe
	if adm != nil {
		admAns = &adm.ans
		extra = append(extra, adm)
	}
	cwe := []string{"CWE-862"}
	if len(op.Scopes) > 0 {
		cwe = []string{"CWE-863"}
	}
	j := JudgeBFLA(admAns, needsAdmin, att.ans, ctl.ans, proofAnswer(proof))
	r.judged(op, CheckBFLA, j, cwe, att, ctl, judgedExtra{extra: extra, proof: proof})
}

// proofAnswer is the answer of the proof probe, or nil when none was tried.
func proofAnswer(p *probe) *Answer {
	if p == nil {
		return nil
	}
	return &p.ans
}

// proofMax is the most calls the test tries to show that account a works.
const proofMax = 3

// proofOps lists the calls account a is tried with, in order, at most proofMax:
// reads that need a login, are not admin calls and are sendable as the file gives
// them, first those with no path parameter, then those whose path parameters all
// have an example in the file, then the rest (a success proves the token works
// whatever id was sent). Built once per run.
func (r *runner) proofOps() []Op {
	if r.proofListed {
		return r.proofList
	}
	r.proofListed = true
	var plain, exampled, guessed []Op
	for _, op := range r.in.Spec.Ops {
		if !op.Secured || op.Admin || !op.Safe() || r.why(op, r.path(op, "")) != "" {
			continue
		}
		ok := true
		for _, p := range op.PathParams {
			ok = ok && p.Have && !p.Guessed
		}
		switch {
		case len(op.PathParams) == 0:
			plain = append(plain, op)
		case ok:
			exampled = append(exampled, op)
		default:
			guessed = append(guessed, op)
		}
	}
	out := append(append(plain, exampled...), guessed...)
	if len(out) > proofMax {
		out = out[:proofMax]
	}
	r.proofList = out
	return out
}

// proofNeed is how many requests showing that account a works could still be
// asked for: 1 until it was tried and a call exists to try it with.
func (r *runner) proofNeed() int {
	if r.proofDone || len(r.proofOps()) == 0 {
		return 0
	}
	return 1
}

// proofFor returns the probe that shows whether account a works, when the check
// will read a refusal of account a: relevant says the rows before the ones that
// read it did not already decide, and a success of the attack call, or a 401 or
// no answer to it, is already the answer, so nothing is sent. stop is set when
// the run ended or the limit was reached on the way.
func (r *runner) proofFor(ctx context.Context, att *probe, relevant bool) (proof *probe, stop *Judgement) {
	if !relevant || !att.ans.Got() || att.ans.OK() || refused(att.ans) {
		return nil, nil
	}
	return r.proveA(ctx)
}

// proveA shows that account a's token works: it calls up to proofMax reads as
// account a, stopping at the first success or the first 401 (the token was
// refused). It is done once per run. The probe returned is the call that decided
// it (nil when no read could be tried).
func (r *runner) proveA(ctx context.Context) (*probe, *Judgement) {
	if r.proofDone {
		return r.proofProbe, nil
	}
	var last *probe
	for _, op := range r.proofOps() {
		path := r.path(op, "")
		if !r.room(r.fresh(SlotA, op, path)) {
			if last == nil {
				j := notChecked(ResLimit, r.limitWords())
				return nil, &j
			}
			break
		}
		p := r.call(ctx, op, SlotA, path, "account a's own call, to show its token works", "")
		if p == nil {
			j := r.stopWords()
			return nil, &j
		}
		last = p
		if p.ans.OK() || refused(p.ans) {
			break
		}
	}
	r.proofDone, r.proofProbe = true, last
	return last, nil
}

// pair sends the no-credentials call of an operation and the shared unknown-path
// control. why is the plain reason when either could not be sent.
func (r *runner) pair(ctx context.Context, op Op, slot, path, note, role string) (att, ctl *probe, why string) {
	need := r.fresh(slot, op, path)
	if r.control == nil {
		need++
	}
	if !r.room(need) {
		return nil, nil, r.limitWords()
	}
	if att = r.call(ctx, op, slot, path, note, role); att == nil {
		return nil, nil, r.stopWords().Words
	}
	if ctl = r.controlCall(ctx); ctl == nil {
		return nil, nil, r.stopWords().Words
	}
	return att, ctl, ""
}

// controlPath is the path the file does not declare, called with no credentials.
func (r *runner) controlPath() string {
	return strings.TrimRight(r.in.Base.Prefix, "/") + "/observer-api-test-no-such-path"
}

func (r *runner) controlCall(ctx context.Context) *probe {
	if r.control != nil {
		return r.control
	}
	p := r.sendLog(ctx, Request{Method: "GET", Path: r.controlPath()}, "path the file does not declare, no login", "control")
	r.control = p
	return p
}

func (r *runner) has(slot string) bool {
	a, ok := r.in.Accounts[slot]
	return ok && a.Label != ""
}

// key is the identity of a request, so one sent twice is sent once.
func key(slot string, op Op, path string) string {
	return slot + "|" + op.Method + "|" + path + "|" + op.Body
}

// fresh is 1 when the request has not been sent yet, else 0.
func (r *runner) fresh(slot string, op Op, path string) int {
	if _, ok := r.cache[key(slot, op, path)]; ok {
		return 0
	}
	return 1
}

// room reports whether n more requests fit under the limit.
func (r *runner) room(n int) bool { return r.out.Sent+n <= r.max }

func (r *runner) limitWords() string {
	r.limited = true
	return "The request limit (" + strconv.Itoa(r.max) + ") was reached before this check could be made. Raise the limit in the settings, or test fewer operations."
}

// stopWords is the result of a check a cancelled run could not finish.
func (r *runner) stopWords() Judgement {
	return notChecked(ResCancelled, "The test was stopped before this check was made.")
}

// call sends one request of an operation as an account, or returns the earlier
// answer to the same request. nil means the run was cancelled.
func (r *runner) call(ctx context.Context, op Op, slot, path, note, role string) *probe {
	k := key(slot, op, path)
	if p, ok := r.cache[k]; ok {
		return p
	}
	req := Request{Account: slot, Method: op.Method, Path: path}
	if !op.Safe() && op.HasBody {
		req.Body = op.Body
	}
	p := r.sendLog(ctx, req, op.ID+": "+note, role)
	if p != nil {
		r.cache[k] = p
	}
	return p
}

// sendLog sends a request and adds it to the log. nil: cancelled.
func (r *runner) sendLog(ctx context.Context, req Request, note, role string) *probe {
	if r.out.Stop != "" {
		return nil // the run already ended (a target nobody answers): no more requests
	}
	if ctx.Err() != nil {
		r.out.Stop = secassess.StopCancelled
		return nil
	}
	ans := r.send(ctx, req)
	if ctx.Err() != nil && ans.Failure == FailCancelled {
		r.out.Stop = secassess.StopCancelled
		return nil
	}
	r.out.Sent++
	if ans.Got() {
		r.out.Answered++
		r.unreachable = 0
		if ans.Status == statusNotFound {
			r.n404++
		}
	} else if ans.Failure == FailUnreachable {
		// A target that cannot be reached three times in a row ends the test, rather
		// than sending the rest of the budget at nothing.
		if r.unreachable++; r.unreachable >= 3 {
			r.out.Stop = secassess.StopTargetUnreachable
		}
	}
	label := ""
	if a, ok := r.in.Accounts[req.Account]; ok && req.Account != SlotNone {
		label = a.Label
	}
	rec := r.record(len(r.out.Log)+1, req, ans, label, note, role)
	r.out.Log = append(r.out.Log, rec)
	return &probe{id: rec.ID, ans: ans, account: label}
}

// record builds the log line of one request. Every text is cleaned: a
// credential-named header keeps only its shape, any other header value and the
// bodies go through the redactor.
func (r *runner) record(n int, req Request, ans Answer, label, note, role string) secassess.ProbeRecord {
	ts := r.now().UTC()
	if ts.Before(r.last) {
		ts = r.last
	}
	r.last = ts
	rec := secassess.ProbeRecord{
		V: secassess.ProbeRecordVersion, ID: "p" + strconv.Itoa(n), TS: ts.Format(time.RFC3339Nano),
		Role: role, WSTG: "APIT", Account: label, Note: clip(oneLine(note), 200),
		Method: req.Method, Path: req.Path, ReqHeaders: r.headers(ans.ReqHeaders),
		ReqBodyBytes: len(req.Body), ReqBodyExcerpt: r.excerpt(req.Body, false),
		Sent: true, Status: ans.Status, RespHeaders: r.headers(ans.Headers),
		BodyBytes: ans.BodyBytes, BodyTruncated: ans.Truncated, BodyExcerpt: r.excerpt(ans.Body, ans.Truncated),
		MS: ans.MS, Cost: 1,
	}
	if ans.Failure != "" {
		rec.Status = 0
		rec.Error = ans.Failure
	}
	if rec.Status < 0 || rec.Status > 999 {
		rec.Status = 0
	}
	return rec
}

func (r *runner) headers(in []Header) []secassess.ProbeHeader {
	out := make([]secassess.ProbeHeader, 0, len(in))
	for _, h := range in {
		name := clip(oneLine(h.N), 64)
		out = append(out, secassess.ProbeHeader{N: name, V: clip(secassess.HiddenHeaderValue(name, oneLine(h.V), r.in.Redact), 400)})
	}
	return out
}

// excerpt is the first kilobyte of a body, cleaned and redacted. The secrets
// are hidden in the whole body first and the cut comes after, so a value the
// cut would have left half open (its closing quote, and the name it belongs
// to, lost) is never kept. truncated says the sender already cut the body at
// the body-size setting: the string it ends inside has lost its name, so it is
// hidden to the end before the redactor reads it. A redactor can only lengthen
// a text by a marker for each text it hides, which the cut allows for.
func (r *runner) excerpt(body string, truncated bool) string {
	if body == "" {
		return ""
	}
	if !utf8.ValidString(body) {
		body = strings.ToValidUTF8(body, "?")
	}
	if truncated {
		body = hideOpenJSONString(body)
	}
	if r.in.Redact != nil {
		body = r.in.Redact(body)
	}
	if utf8.RuneCountInString(body) > excerptChars {
		body = string([]rune(body)[:excerptChars])
	}
	return body
}

// hideOpenJSONString hides the JSON string a JSON-looking text ends inside, from
// its opening quote to the end of the text. A text that is not JSON (it does not
// open with { or [), or whose last string is closed, is returned as it is.
func hideOpenJSONString(s string) string {
	t := strings.TrimLeft(s, " \t\r\n")
	if t == "" || t[0] != '{' && t[0] != '[' {
		return s
	}
	open := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if open >= 0 {
				i++
			}
		case '"':
			if open < 0 {
				open = i
			} else {
				open = -1
			}
		}
	}
	if open < 0 {
		return s
	}
	return s[:open] + `"[REDACTED]"`
}

// add records a result.
func (r *runner) add(op Op, check string, j Judgement, probes ...*probe) {
	res := Result{Op: op.ID, Check: check, State: j.State, Rule: j.Rule, Code: j.Code, Words: j.Words}
	for _, p := range probes {
		if p != nil {
			res.Probes = append(res.Probes, p.id)
		}
	}
	r.out.Results = append(r.out.Results, res)
}

func notChecked(code, words string) Judgement {
	return Judgement{State: StateNotChecked, Code: code, Words: words}
}

// judgedExtra is what a judged check adds to its result besides the attack and the
// control request.
type judgedExtra struct {
	// extra are reference calls the finding rests on (the owner's, the admin's).
	extra []*probe
	// proof is the call that showed whether account a works: cited by a result that
	// read a refusal (or could not), never by a finding.
	proof *probe
	// note labels the result (IDExampleNote).
	note string
}

// judged records a judged check and, when it found a mistake, its finding.
func (r *runner) judged(op Op, check string, j Judgement, cwe []string, att, ctl *probe, x judgedExtra) {
	probes := append([]*probe{}, x.extra...)
	probes = append(probes, att, ctl)
	if j.State != StateFound {
		probes = append(probes, x.proof)
	}
	r.add(op, check, j, probes...)
	res := &r.out.Results[len(r.out.Results)-1]
	res.Note = x.note
	if j.State != StateFound {
		return
	}
	f := r.finding(op, check, j, cwe, att, ctl, x)
	res.Finding = f.ID
	r.out.Findings = append(r.out.Findings, f)
}

// The label of a check in a finding's title, and its rating. Findings are never
// capped: one per operation per check that found a mistake.
var checkInfo = map[string]struct {
	prefix, title, impact, fix string
	rating                     secassess.Rating
}{
	CheckNoLogin: {"nl", "No login needed", "Anyone who can reach the app can call this operation without logging in, although the file says a login is needed.", "Check the login before the handler runs on this route, the way the routes that answer 401 do.", secassess.Rating{Likelihood: 4, Impact: 3}},
	CheckBOLA:    {"bola", "One account reads another account's record", "An account can read a record that belongs to another account just by asking for its id.", "Check on the server that the record belongs to the account that is asking before returning it.", secassess.Rating{Likelihood: 4, Impact: 4}},
	CheckBFLA:    {"bfla", "An ordinary account can call an admin operation", "An account without admin rights was allowed to call an admin operation.", "Check the caller's admin role on the server before running any admin operation.", secassess.Rating{Likelihood: 4, Impact: 5}},
}

// finding builds the finding of a result that found a mistake.
func (r *runner) finding(op Op, check string, j Judgement, cwe []string, att, ctl *probe, x judgedExtra) secassess.PTFinding {
	extra := x.extra
	info := checkInfo[check]
	r.findings[check]++
	id := info.prefix + "-" + strconv.Itoa(r.findings[check])
	title := info.title + ": " + op.ID
	f := secassess.PTFinding{
		ID: id, Title: clip(oneLine(title), 120), Category: "APIT", CWE: cwe, Rating: info.rating, Basis: "observed",
		Where: secassess.PTWhere{Refs: []secassess.Ref{{Path: r.in.SpecPath, Line: op.Line, Needle: clip(op.Path, 120)}}},
		Route: clip(op.ID, 200),
		Indicator: &secassess.PTIndicator{
			Control: ctl.id, Attack: att.id, When: &secassess.PTMatch{Status: att.ans.Status},
		},
		Impact: info.impact + " " + j.Words, Fix: info.fix, Status: "open",
	}
	if x.note != "" {
		f.Impact += " The record id was taken from the example in the file."
	}
	f.Impact = clip(f.Impact, 400)
	for _, p := range append(append([]*probe{}, extra...), att, ctl) {
		f.Evidence = append(f.Evidence, p.id)
	}
	f.Reproduction = r.repro(op, check, att, ctl, extra)
	return f
}

// repro lists the requests that show the mistake, secrets removed: a header that
// carries a credential keeps its name only.
func (r *runner) repro(op Op, check string, att, ctl *probe, extra []*probe) []secassess.PTRepro {
	req := func(slot string, path string) *secassess.PTRequest {
		if !secassess.ValidRequestPath(path) || !secassess.EnumRequestMethod.Has(op.Method) {
			return nil
		}
		q := &secassess.PTRequest{Method: op.Method, Path: path}
		if a, ok := r.in.Accounts[slot]; ok && slot != SlotNone && secassess.EnumRequestHeader.Has(strings.ToLower(a.Header)) {
			q.Headers = []secassess.PTHeader{{Name: a.Header}}
		}
		if !op.Safe() && op.HasBody && len(op.Body) <= 2048 {
			q.Body = op.Body
			q.Headers = append(q.Headers, secassess.PTHeader{Name: "Content-Type", Value: "application/json"})
		}
		return q
	}
	path := ""
	for _, rec := range r.out.Log {
		if rec.ID == att.id {
			path = rec.Path
		}
	}
	var out []secassess.PTRepro
	label := func(p *probe) string {
		if p.account == "" {
			return "with no login"
		}
		return "as account " + p.account
	}
	for _, e := range extra {
		out = append(out, secassess.PTRepro{Step: clip("Send the call "+label(e)+" for comparison. It was answered "+strconv.Itoa(e.ans.Status)+".", 200), Request: req(slotOf(r.in, e), path)})
	}
	out = append(out,
		secassess.PTRepro{Step: clip("Send the call "+label(att)+". It was answered "+strconv.Itoa(att.ans.Status)+".", 200), Request: req(slotOf(r.in, att), path)})
	if check == CheckNoLogin {
		out = append(out, secassess.PTRepro{
			Step:    clip("Send a call to a path the file does not declare, with no login. It was answered "+strconv.Itoa(ctl.ans.Status)+".", 200),
			Request: &secassess.PTRequest{Method: "GET", Path: r.controlPath()},
		})
	} else {
		out = append(out, secassess.PTRepro{Step: clip("Send the same call with no login. It was answered "+strconv.Itoa(ctl.ans.Status)+".", 200), Request: req(SlotNone, path)})
	}
	return out
}

// slotOf finds the slot of an account label ("" for no account).
func slotOf(in Input, p *probe) string {
	for s, a := range in.Accounts {
		if a.Label == p.account && p.account != "" {
			return s
		}
	}
	return SlotNone
}

// Estimate is the most requests a run could send for the input: three checks per
// operation at most, a few shared. It is an upper bound shown before the start.
func Estimate(in Input) int {
	n := 1 // the shared unknown-path request
	proof := false
	for _, op := range in.Spec.Ops {
		switch {
		case !op.Safe() && !in.AllowChange:
		case !op.Secured:
		default:
			n++ // no login
			if bolaCandidate(op) {
				n += 2 // owner, other account
				proof = true
			}
			if op.Admin {
				n += 2 // ordinary account, admin
				proof = true
			}
		}
	}
	if proof {
		n += len((&runner{in: in}).proofOps()) // the calls that show account a works
	}
	return n
}
