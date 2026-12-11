package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/streamguard/wire"
)

// guard is one response's guard. It is not safe for concurrent use: the
// dispatcher calls Write and Close from the one goroutine relaying the
// response.
type guard struct {
	rule    modeRule
	cfg     Config
	checker Checker
	dec     *wire.Decoder // nil: a content type or encoding the guard does not decode

	queue     []*held // events not yet released, in upstream order
	heldBytes int64
	parts     map[PartRef]*part
	order     []PartRef

	undecoded int
	// undecodedRuns is each undecoded (event name, JSON path)'s recent text,
	// so a marker split across two undecoded events is whole in the text
	// the second one is checked with (review W1R-32).
	undecodedRuns map[string]string
	// textBytes is the decoded text the guard tracks across its parts; it
	// is bounded by Config.MaxHeldBytes in every mode, pass included.
	textBytes int64
	// stopped: in pass mode under fail open, the response outgrew the
	// guard's bound and checking stopped (the rest is passed as it comes).
	stopped bool
	closing bool
	// holdLead: a holding mode keeps the response's lead (the framing
	// events before any content, such as response.created or
	// message_start, and so the relay's status) until the first
	// content-bearing event may go out (leadHeld). leadOut is set once that
	// event was released.
	holdLead bool
	leadOut  bool
	aborted  *Verdict
	// last is the latest non-pass decision (a redaction, or a failed-open
	// check), reported on the verdict.
	last     Decision
	redacted bool // a redacted event has been released
	// flag is a whole-text check that passed with a criterion (the
	// structured-output schema under on_invalid = flag), reported on the
	// verdict.
	flag      Decision
	openError string
	// findings is what the guard recorded without acting on it (Findings).
	findings Findings
}

// Findings implements FindingsReporter: a copy of what the guard recorded
// so far.
func (g *guard) Findings() Findings {
	return Findings{Flags: append([]string(nil), g.findings.Flags...), NotEnforced: g.findings.NotEnforced}
}

// noteFlag records one criterion id in the findings: each once, in
// first-seen order, at most MaxFindingsFlags.
func (g *guard) noteFlag(criterion string) {
	if criterion == "" || len(g.findings.Flags) >= MaxFindingsFlags {
		return
	}
	for _, f := range g.findings.Flags {
		if f == criterion {
			return
		}
	}
	g.findings.Flags = append(g.findings.Flags, criterion)
}

// noteDecision records what a check answered without acting on: its flags,
// whether it went unenforced, and, for a pass that names a criterion, that
// criterion (a whole-text flag, or an observe checker's pass that keeps the
// criterion it would have decided by).
func (g *guard) noteDecision(d Decision) {
	for _, f := range d.Flags {
		g.noteFlag(f)
	}
	if d.NotEnforced {
		g.findings.NotEnforced = true
	}
	if (d.Action == ActionPass || d.Action == "") && d.Criterion != "" {
		g.noteFlag(d.Criterion)
	}
}

// part is one content part's state.
type part struct {
	ref      PartRef
	text     string
	name     string
	complete bool
	// checked is the length (bytes) of text the last passing check covered.
	checked int
	// done is true when the part is complete and its whole text passed a
	// check (or was redacted).
	done        bool
	replacement *string // set by a redact decision
	placed      bool    // the replacement was written into a released event
	patchable   bool    // some event holds a path to the part's text
	argsObject  bool    // that path is a JSON object (a non-streamed tool input)
}

// held is one event (or, for an undecodable body, one raw chunk) not yet
// released.
type held struct {
	ev      wire.Event
	rawOnly bool
	spans   []span
	// ends is each part's text length right after this event's deltas: in
	// hold_chars the event is released once that much text is releasable.
	ends        map[PartRef]int
	textChecked bool // an undecoded event's own text passed a check
	// checkText is what an undecoded event is checked with: its decoded
	// strings, then each of its paths' running text (undecodedRuns).
	checkText string
	// says is set for an undecoded event that says something: a string that
	// can carry model text (a hosted tool call's item or a bare marker event
	// does not), for the lead rule (carriesContent).
	says bool
}

// span is one delta's place in an event, for re-encoding.
type span struct {
	ref        PartRef
	path       []any
	snapshot   bool
	argsObject bool
}

// Mode implements Stream.
func (g *guard) Mode() Mode { return g.rule.mode }

// Write implements Stream.
func (g *guard) Write(ctx context.Context, chunk []byte) ([]byte, Verdict, error) {
	if g.aborted != nil {
		return nil, *g.aborted, nil
	}
	if g.rule.passThrough {
		if g.stopped {
			return chunk, g.verdict(), nil
		}
		return g.observe(ctx, chunk, false)
	}
	if g.dec == nil {
		g.undecoded++
		g.queue = append(g.queue, &held{ev: wire.Event{Raw: append([]byte(nil), chunk...), Class: wire.ClassUndecoded}, rawOnly: true})
		g.heldBytes += int64(len(chunk))
		if g.heldBytes > g.cfg.MaxHeldBytes {
			return g.abort(Decision{Criterion: CriterionHeldBytesExceeded, Reason: "held bytes exceed the guard's bound"}, nil)
		}
		return nil, g.verdict(), nil
	}
	for _, ev := range g.dec.Feed(chunk) {
		g.apply(ev)
	}
	if g.heldBytes+int64(g.dec.Pending()) > g.cfg.MaxHeldBytes || g.textBytes > g.cfg.MaxHeldBytes {
		return g.abort(Decision{Criterion: CriterionHeldBytesExceeded, Reason: "held bytes exceed the guard's bound"}, nil)
	}
	return g.step(ctx)
}

// Close implements Stream. A Close whose context is already
// done ends an aborted stream: what is held is dropped, never released.
func (g *guard) Close(ctx context.Context) ([]byte, Verdict, error) {
	if g.aborted != nil {
		return nil, *g.aborted, nil
	}
	if ctx.Err() != nil {
		return g.abort(Decision{Criterion: CriterionStreamAborted, Reason: "the response ended before it completed"}, nil)
	}
	if g.dec == nil || g.stopped {
		if g.rule.passThrough {
			return nil, g.verdict(), nil
		}
		return g.abort(Decision{Criterion: CriterionUndecodedType, Reason: "the response's content type or encoding is not one the guard decodes"}, nil)
	}
	if g.rule.passThrough {
		return g.observe(ctx, nil, true)
	}
	for _, ev := range g.dec.Finish() {
		g.apply(ev)
	}
	g.completeAll()
	g.closing = true
	return g.step(ctx)
}

// observe is pass mode: the chunk goes out as it came, and the decoded
// content is checked when each part completes. A check that aborts stops
// this chunk and everything after it.
func (g *guard) observe(ctx context.Context, chunk []byte, final bool) ([]byte, Verdict, error) {
	if g.dec == nil {
		// A content type (or encoding) the guard does not decode passes
		// unchecked in pass mode: recorded as not enforced.
		g.undecoded++
		g.findings.NotEnforced = true
		return chunk, g.verdict(), nil
	}
	evs := g.dec.Feed(chunk)
	if final {
		evs = append(evs, g.dec.Finish()...)
	}
	for _, ev := range evs {
		g.apply(ev)
	}
	g.queue = nil // pass holds nothing; apply only tracked the parts
	g.heldBytes = 0
	if g.textBytes+int64(g.dec.Pending()) > g.cfg.MaxHeldBytes {
		// Pass holds no event, but it tracks each part's text (and the
		// decoder an unterminated event) until the part is checked: that
		// too is bounded (review W1R-32). Fail closed aborts the rest;
		// fail open stops checking, flags it, and passes the rest as it
		// comes.
		if g.cfg.FailMode != FailOpen {
			return g.abort(Decision{Criterion: CriterionHeldBytesExceeded, Reason: "the response's tracked text exceeds the guard's bound"}, nil)
		}
		g.stopped = true
		g.dec, g.parts, g.order, g.textBytes = nil, map[PartRef]*part{}, nil, 0
		g.openError = "the response's tracked text exceeds the guard's bound; checks stopped"
		g.findings.NotEnforced = true
		if final {
			return nil, g.verdict(), nil
		}
		return chunk, g.verdict(), nil
	}
	if final {
		g.completeAll()
	}
	if d, err := g.runChecks(ctx); err != nil || d.Action == ActionAbort || d.Action == ActionRedact {
		if d.Action == ActionRedact {
			d.Action = ActionAbort
			d.Reason = "redaction is not available in mode pass: " + d.Reason
		}
		return g.abort(d, err)
	}
	if final {
		return nil, g.verdict(), nil
	}
	return chunk, g.verdict(), nil
}

// step runs the checks a hold mode needs now and releases what it may. At
// Close in buffer_all the whole text is checked too (WholeTextChecker),
// after every part passed and before anything is released.
func (g *guard) step(ctx context.Context) ([]byte, Verdict, error) {
	d, err := g.runChecks(ctx)
	if err != nil || d.Action == ActionAbort {
		return g.abort(d, err)
	}
	if g.closing && g.rule.untilClose {
		if d, err := g.checkWholeText(ctx); err != nil || d.Action == ActionAbort {
			return g.abort(d, err)
		}
	}
	out, d, err := g.release(ctx)
	if err != nil || d.Action == ActionAbort {
		return g.abort(d, err)
	}
	return out, g.verdict(), nil
}

// apply records one decoded event: it updates the parts its deltas name and
// queues it.
func (g *guard) apply(ev wire.Event) {
	h := &held{ev: ev}
	if ev.Class == wire.ClassUndecoded {
		g.undecoded++
		if !g.rule.passThrough {
			h.checkText = g.undecodedCheckText(ev)
			h.says = undecodedSays(ev)
		}
	}
	for _, d := range ev.Deltas {
		p := g.part(d.Ref)
		if d.Name != "" && d.Name != p.name {
			p.name = d.Name
			p.done = false
		}
		if d.Snapshot {
			if d.Text != p.text {
				g.textBytes += int64(len(d.Text) - len(p.text))
				p.text = d.Text
				p.checked = 0
				p.done = false
			}
		} else if d.Text != "" {
			g.textBytes += int64(len(d.Text))
			p.text += d.Text
			p.done = false
		}
		if d.Done {
			p.complete = true
		}
		if d.Path != nil {
			p.patchable = true
			if d.ArgsObject {
				p.argsObject = true
			}
		}
		h.spans = append(h.spans, span{ref: d.Ref, path: d.Path, snapshot: d.Snapshot, argsObject: d.ArgsObject})
		if h.ends == nil {
			h.ends = map[PartRef]int{}
		}
		h.ends[d.Ref] = len(p.text)
	}
	if ev.DoneAll {
		g.completeAll()
	}
	for _, c := range ev.DoneChoice {
		for _, ref := range g.order {
			if ref.Choice == c {
				g.parts[ref].complete = true
			}
		}
	}
	g.queue = append(g.queue, h)
	g.heldBytes += int64(len(ev.Raw))
}

// undecodedRunWindow is how much of a path's earlier undecoded text (bytes)
// is kept and checked with the new text: a marker split across undecoded
// events is caught when it is no longer than this.
const undecodedRunWindow = 4 << 10

// undecodedCheckText is the text an undecoded event is checked with: its
// decoded strings (wire.Text), then, for each string value continuing an
// earlier undecoded event's value at the same (event name, JSON path), that
// path's running text (at most undecodedRunWindow of the earlier text plus
// the new value), NUL-separated. Undecoded events are thus checked as one
// running text per path, not one at a time (review W1R-32). At most
// wire.MaxUndecodedRuns paths are tracked.
func (g *guard) undecodedCheckText(ev wire.Event) string {
	if len(ev.Data) == 0 {
		return string(ev.Raw)
	}
	var b strings.Builder
	b.Write(wire.Text(ev.Data))
	if g.undecodedRuns == nil {
		g.undecodedRuns = map[string]string{}
	}
	for _, l := range wire.Leaves(ev.Data) {
		key := ev.Name + "\x00" + l.Path
		prev, ok := g.undecodedRuns[key]
		if !ok && len(g.undecodedRuns) >= wire.MaxUndecodedRuns {
			continue
		}
		run := prev + l.Value
		if prev != "" {
			b.WriteByte(0)
			b.WriteString(run)
		}
		g.undecodedRuns[key] = tailBytes(run, undecodedRunWindow)
	}
	return b.String()
}

// tailBytes returns at most the last n bytes of s, starting on a rune
// boundary.
func tailBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

// part returns the state of ref, creating it in first-seen order.
func (g *guard) part(ref PartRef) *part {
	if p, ok := g.parts[ref]; ok {
		return p
	}
	p := &part{ref: ref}
	g.parts[ref] = p
	g.order = append(g.order, ref)
	return p
}

// completeAll marks every part complete (the response ended).
func (g *guard) completeAll() {
	for _, p := range g.parts {
		p.complete = true
	}
}

// runChecks checks every part that needs a check now, in first-seen order:
// a complete part not yet passed, and in hold_chars an open text part with
// unchecked text. It returns the first abort (or a redaction in pass mode).
func (g *guard) runChecks(ctx context.Context) (Decision, error) {
	for _, ref := range g.order {
		p := g.parts[ref]
		if p.done {
			continue
		}
		textLike := ref.Type.TextLike()
		switch {
		case p.complete:
		case textLike && g.rule.textWindow && len(p.text) > p.checked:
		default:
			continue
		}
		var d Decision
		var err error
		if textLike {
			// A complete part is checked whole. In hold_chars an open part
			// is checked on its new text and the N+HoldCharsLookback
			// characters before it, not whole on every delta (review
			// W1R-32): the cost per delta is bounded, a pattern of up to
			// N+HoldCharsLookback+1 characters is caught on the delta that
			// completes it, a longer one by the whole-part check when the
			// part completes.
			text := p.text
			if !p.complete {
				text = p.text[runesBack(p.text, p.checked, g.cfg.HoldChars+HoldCharsLookback):]
			}
			d, err = g.check(ctx, func(c context.Context) (Decision, error) { return g.checker.CheckText(c, ref, text) })
		} else {
			args := []byte(p.text)
			d, err = g.check(ctx, func(c context.Context) (Decision, error) { return g.checker.CheckToolCall(c, p.name, args) })
		}
		if err != nil {
			return d, err
		}
		switch d.Action {
		case ActionAbort:
			return d, nil
		case ActionRedact:
			if g.rule.passThrough {
				return d, nil
			}
			if !g.rule.redact {
				d.Action = ActionAbort
				d.Reason = fmt.Sprintf("redaction is not available in mode %s: %s", g.rule.mode, d.Reason)
				d.Criterion = orDefault(d.Criterion, CriterionRedactNotAllowed)
				return d, nil
			}
			if !p.complete || !p.patchable {
				return Decision{
					Action: ActionAbort, Criterion: orDefault(d.Criterion, CriterionRedactNotEncodable),
					Reason: "the part cannot be re-encoded with its redaction",
				}, nil
			}
			if p.argsObject && !json.Valid([]byte(d.Replacement)) {
				return Decision{
					Action: ActionAbort, Criterion: orDefault(d.Criterion, CriterionRedactNotEncodable),
					Reason: "a tool call's object input can only be replaced with JSON",
				}, nil
			}
			r := d.Replacement
			p.replacement = &r
			p.placed = false
			p.done = true
			g.last = d
			g.noteFlag(d.Criterion)
		default:
			p.checked = len(p.text)
			if p.complete {
				p.done = true
			}
		}
	}
	return Decision{Action: ActionPass}, nil
}

// check runs one check under the per-check deadline. A checker that returns
// after its deadline has missed it, whatever it answered (C6). An error
// follows the fail mode (C5): closed aborts and returns the error; open
// passes and flags the verdict.
func (g *guard) check(ctx context.Context, fn func(context.Context) (Decision, error)) (Decision, error) {
	c := ctx
	if g.cfg.CheckTimeout > 0 {
		var cancel context.CancelFunc
		c, cancel = context.WithTimeout(ctx, g.cfg.CheckTimeout)
		defer cancel()
	}
	d, err := fn(c)
	if err == nil && c.Err() != nil {
		err = fmt.Errorf("streamguard: check missed its deadline: %w", c.Err())
	}
	if err != nil {
		if g.cfg.FailMode == FailOpen {
			g.openError = err.Error()
			g.findings.NotEnforced = true
			return Decision{Action: ActionPass}, nil
		}
		return Decision{Action: ActionAbort, Criterion: CriterionGuardError, Reason: err.Error()}, err
	}
	if d.Action == "" {
		d.Action = ActionPass
	}
	g.noteDecision(d)
	return d, nil
}

// checkWholeText runs the checker's WholeTextChecker, if it has one, over
// each choice's text (the text parts joined in first-seen order, a redacted
// part's replacement in its place). An abort is returned; a pass that names
// a criterion is kept as the verdict's flag; a redact aborts.
func (g *guard) checkWholeText(ctx context.Context) (Decision, error) {
	wc, ok := g.checker.(WholeTextChecker)
	if !ok {
		return Decision{Action: ActionPass}, nil
	}
	var choices []int
	texts := map[int]*strings.Builder{}
	for _, ref := range g.order {
		if ref.Type != wire.PartText {
			continue
		}
		p := g.parts[ref]
		b, seen := texts[ref.Choice]
		if !seen {
			b = &strings.Builder{}
			texts[ref.Choice] = b
			choices = append(choices, ref.Choice)
		}
		if p.replacement != nil {
			b.WriteString(*p.replacement)
		} else {
			b.WriteString(p.text)
		}
	}
	for _, c := range choices {
		text := texts[c].String()
		d, err := g.check(ctx, func(cx context.Context) (Decision, error) { return wc.CheckWholeText(cx, text) })
		if err != nil {
			return d, err
		}
		switch d.Action {
		case ActionAbort:
			d.Criterion = orDefault(d.Criterion, CriterionOutputSchemaInvalid)
			return d, nil
		case ActionRedact:
			return Decision{
				Action: ActionAbort, Criterion: orDefault(d.Criterion, CriterionRedactNotAllowed),
				Reason: "a whole-text check cannot redact: " + d.Reason,
			}, nil
		default:
			if d.Criterion != "" && g.flag.Criterion == "" {
				g.flag = d
			}
		}
	}
	return Decision{Action: ActionPass}, nil
}

// release walks the queue from its head and releases every event it may,
// stopping at the first it may not (so order is kept, C8). Under holdLead,
// until the first content-bearing event may go out (and before Close), a run
// of releasable events that carries no content stays held: a response whose
// first content part is blocked has then released nothing, so the relay can
// still refuse it (C2, E2E-14).
func (g *guard) release(ctx context.Context) ([]byte, Decision, error) {
	n := 0
	for n < len(g.queue) {
		ok, d, err := g.releasable(ctx, g.queue[n])
		if err != nil || d.Action == ActionAbort {
			return nil, d, err
		}
		if !ok {
			break
		}
		n++
	}
	if g.holdLead && !g.leadOut && !g.closing {
		if !carriesContent(g.queue[:n]) {
			return nil, Decision{Action: ActionPass}, nil
		}
		g.leadOut = true
	}
	var out []byte
	for i := 0; i < n; i++ {
		h := g.queue[0]
		b, err := g.encode(h)
		if err != nil {
			return nil, Decision{Action: ActionAbort, Criterion: CriterionRedactNotEncodable, Reason: err.Error()}, nil
		}
		out = append(out, b...)
		g.queue[0] = nil
		g.queue = g.queue[1:]
		g.heldBytes -= int64(len(h.ev.Raw))
	}
	return out, Decision{Action: ActionPass}, nil
}

// carriesContent reports whether a run of releasable events carries content
// that passed a check: a decoded content event naming a tool call, or prose
// with text (the run holds every event from the stream's start, so a part's
// length after an event is text in the run), or an undecoded event that says
// something (its own text passed, C7). Framing alone (a stream's preamble)
// does not, and neither does a content event with no text yet: an empty
// content_block_start or content_part.added, a chat chunk naming the role, an
// empty leading thinking block.
func carriesContent(run []*held) bool {
	for _, h := range run {
		switch h.ev.Class {
		case wire.ClassContent:
			for _, s := range h.spans {
				if !s.ref.Type.TextLike() || h.ends[s.ref] > 0 {
					return true
				}
			}
		case wire.ClassUndecoded:
			if h.says {
				return true
			}
		}
	}
	return false
}

// undecodedSays reports whether an undecoded event says something: raw
// bytes with no data, or a string that can carry model text
// (wire.HasModelText): ids, types, statuses, a message's phase and a hosted
// tool call's own arguments do not, an unknown text field does (C7).
func undecodedSays(ev wire.Event) bool {
	if len(ev.Data) == 0 {
		return len(ev.Raw) > 0
	}
	return wire.HasModelText(ev.Data)
}

// releasable reports whether the event at the head of the queue may go out.
// An undecoded event's own decoded strings are checked first: it is never
// released unchecked (C7), and it reaches the head only once every event
// before it, and so every part that preceded it, is released.
func (g *guard) releasable(ctx context.Context, h *held) (bool, Decision, error) {
	if g.rule.untilClose && !g.closing {
		return false, Decision{Action: ActionPass}, nil
	}
	if h.rawOnly {
		return false, Decision{Action: ActionPass}, nil
	}
	switch h.ev.Class {
	case wire.ClassUndecoded:
		if h.textChecked {
			return true, Decision{Action: ActionPass}, nil
		}
		text := h.checkText
		ref := PartRef{Type: wire.PartUndecoded}
		d, err := g.check(ctx, func(c context.Context) (Decision, error) { return g.checker.CheckText(c, ref, text) })
		if err != nil {
			return false, d, err
		}
		if d.Action == ActionAbort || d.Action == ActionRedact {
			if d.Action == ActionRedact {
				d.Action = ActionAbort
				d.Criterion = orDefault(d.Criterion, CriterionRedactNotAllowed)
				d.Reason = "an undecoded event cannot be redacted: " + d.Reason
			}
			return false, d, nil
		}
		h.textChecked = true
		return true, Decision{Action: ActionPass}, nil
	case wire.ClassContent:
		for _, s := range h.spans {
			p := g.parts[s.ref]
			if p.done {
				continue
			}
			// The hold window releases an event at its place in the part's
			// checked text. An event at place 0 of a part nothing was checked
			// in yet (leading audio before any of its transcript) waits for
			// the first check instead of passing unchecked (W3 merge, MP-RT-2,
			// lead ruling on REALTIME Q3).
			if g.rule.textWindow && s.ref.Type.TextLike() && (h.ends[s.ref] > 0 || p.checked > 0) &&
				h.ends[s.ref] <= runesBack(p.text, p.checked, g.cfg.HoldChars) {
				continue
			}
			return false, Decision{Action: ActionPass}, nil
		}
	}
	return true, Decision{Action: ActionPass}, nil
}

// encode returns the bytes of a held event: its upstream bytes, or, when a
// part it carries was redacted, the event re-encoded with the redaction (the
// first event carrying the part gets the replacement, later deltas get "",
// snapshots get the replacement again).
func (g *guard) encode(h *held) ([]byte, error) {
	var patches []wire.Patch
	for _, s := range h.spans {
		p := g.parts[s.ref]
		if p.replacement == nil || s.path == nil {
			continue
		}
		switch {
		case s.snapshot:
			patches = append(patches, wire.Patch{Path: s.path, Value: *p.replacement, Raw: s.argsObject})
		case !p.placed:
			patches = append(patches, wire.Patch{Path: s.path, Value: *p.replacement, Raw: s.argsObject})
			p.placed = true
		default:
			patches = append(patches, wire.Patch{Path: s.path, Value: ""})
		}
	}
	if len(patches) == 0 {
		return h.ev.Raw, nil
	}
	g.redacted = true
	return wire.Reencode(h.ev, patches)
}

// abort ends the response: what is held is dropped, and every later call
// returns the same verdict.
func (g *guard) abort(d Decision, err error) ([]byte, Verdict, error) {
	v := Verdict{
		Action:    VerdictAbort,
		Criterion: d.Criterion,
		Reason:    d.Reason,
		Undecoded: g.undecoded,
	}
	g.aborted = &v
	g.queue = nil
	g.heldBytes = 0
	return nil, v, err
}

// verdict reports the guard's state after a call that did not abort: redact
// once any redacted event was released (it stays so), else hold while
// anything is held, else pass.
func (g *guard) verdict() Verdict {
	v := Verdict{Action: VerdictPass, Undecoded: g.undecoded}
	switch {
	case g.redacted:
		v.Action = VerdictRedact
		v.Criterion, v.Reason = g.last.Criterion, g.last.Reason
	case !g.rule.passThrough && (len(g.queue) > 0 || (g.dec != nil && g.dec.Pending() > 0)):
		v.Action = VerdictHold
	}
	if g.flag.Criterion != "" {
		// A flagged whole-text check names the verdict whatever else it
		// says: the relay turns it into a response header.
		v.Criterion, v.Reason = g.flag.Criterion, g.flag.Reason
	}
	if v.Criterion == "" && g.openError != "" {
		v.Criterion = CriterionGuardError
		v.Reason = "a check failed open: " + g.openError
	}
	return v
}

// runesBack returns the byte offset n runes before off in s (0 if fewer).
func runesBack(s string, off, n int) int {
	if off > len(s) {
		off = len(s)
	}
	for ; n > 0 && off > 0; n-- {
		_, size := utf8.DecodeLastRuneInString(s[:off])
		off -= size
	}
	return off
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
