package redactbody

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/promptturn"
)

// Span is one replacement in a view text: bytes [Start, End) of the text
// become Replacement. Replacement is a redaction marker or a masked form,
// never the replaced text.
type Span struct {
	Start, End  int
	Replacement string
}

// Edit is the redaction of one view text: Units[Index] of the admission
// view, or ToolResults[Index] when Tool is set. Spans are in offset order and
// do not overlap.
type Edit struct {
	Tool  bool
	Index int
	Spans []Span
}

// Plan is the redaction the gate decided for one request: the admission view
// it was decided over (the body's wire shape and the policy's scope), the
// digest of the body it saw, and the edits. Its fmt and slog forms print
// counts only (HGW-8).
type Plan struct {
	Shape promptturn.Shape
	Scope promptturn.AdmissionScope
	// View is the view's settings the gate judged under (whether attached
	// documents were read): the re-derived view must be the same view.
	View       promptturn.ViewOptions
	BodyDigest [sha256.Size]byte
	// ViewDigest is the digest of the view the edits were decided over
	// (ViewDigest): Apply re-derives the view from the body and refuses
	// when it is not the same view (a file the gate's request budget left
	// unread may be read on the re-derivation, which runs under a fresh
	// budget, and would shift every unit after it: r3 files). Zero skips
	// the check.
	ViewDigest [sha256.Size]byte
	Edits      []Edit
}

// ViewDigest is the digest of an admission view's units, tool results and
// file units: two views with the same digest index the same texts.
func ViewDigest(v promptturn.Admission) [sha256.Size]byte {
	h := sha256.New()
	put := func(tag byte, s string) {
		var n [9]byte
		n[0] = tag
		l := uint64(len(s))
		for i := 1; i < 9; i++ {
			n[i] = byte(l >> (8 * (i - 1)))
		}
		h.Write(n[:])
		h.Write([]byte(s))
	}
	for _, u := range v.Units {
		put('u', u)
	}
	for _, t := range v.ToolResults {
		put('t', t)
	}
	for _, f := range v.FileUnits {
		put('f', fmt.Sprint(f))
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Digest is the body digest a Plan binds: Apply refuses a body that is not
// the one the gate judged.
func Digest(body []byte) [sha256.Size]byte { return sha256.Sum256(body) }

// spanCount is the number of spans a plan carries.
func (p Plan) spanCount() int {
	n := 0
	for _, e := range p.Edits {
		n += len(e.Spans)
	}
	return n
}

// String prints counts only.
func (p Plan) String() string {
	return fmt.Sprintf("redactbody.Plan{edits:%d spans:%d}", len(p.Edits), p.spanCount())
}

// GoString prints counts only (fmt %#v).
func (p Plan) GoString() string { return p.String() }

// Format prints counts only, whatever the verb, so no replacement text
// reaches a log line through fmt.
func (p Plan) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(p.String())) }

// LogValue prints counts only, so no replacement text reaches a log line
// through slog.
func (p Plan) LogValue() slog.Value {
	return slog.GroupValue(slog.Int("edits", len(p.Edits)), slog.Int("spans", p.spanCount()))
}

// Errors Apply returns. Each is a refusal for the caller: a redaction was
// decided and could not be applied exactly.
var (
	// ErrBodyChanged: the body is not the one the gate judged.
	ErrBodyChanged = errors.New("redactbody: the body is not the one the redaction was decided on")
	// ErrInvalidPlan: an edit names no view text, or its spans are out of
	// range, overlapping, empty or off a character boundary.
	ErrInvalidPlan = errors.New("redactbody: the redaction plan does not fit the request")
	// ErrUnmappable: a changed text could not be found in the body as string
	// values, a span crosses two of them, or the rewritten body's view is not
	// the redacted view.
	ErrUnmappable = errors.New("redactbody: the redaction could not be applied to the request body exactly")
	// ErrInFile: an edit falls in a view text that carries text read from an
	// attached file (Admission.FileUnits). A file's text is not a JSON
	// string of the body, so it cannot be rewritten (v1.49 lane files).
	ErrInFile = errors.New("redactbody: the redaction falls in text read from an attached file, which cannot be rewritten")
)

// maxAlignSteps bounds the search for the string values a view text is
// joined from, per Apply.
const maxAlignSteps = 200000

// Apply rewrites body so its admission view is the plan's redacted view (see
// the package doc). An empty plan returns body unchanged. Every error means
// the body must not be forwarded.
func Apply(plan Plan, body []byte) ([]byte, error) {
	if len(plan.Edits) == 0 {
		return body, nil
	}
	if Digest(body) != plan.BodyDigest {
		return nil, ErrBodyChanged
	}
	view := promptturn.AdmissionViewWith(plan.Shape, body, plan.Scope, plan.View)
	if plan.ViewDigest != ([sha256.Size]byte{}) && ViewDigest(view) != plan.ViewDigest {
		return nil, ErrUnmappable
	}
	if EditsFile(plan.Edits, view) {
		return nil, ErrInFile
	}
	targets, err := resolveTargets(plan.Edits, view)
	if err != nil {
		return nil, err
	}
	leaves, err := stringLeaves(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnmappable, err)
	}
	for _, latest := range []bool{true, false} {
		out, ok := attempt(plan, body, view, targets, leaves, latest)
		if ok {
			return out, nil
		}
	}
	return nil, ErrUnmappable
}

// EditsFile reports an edit of a view unit that carries text read from an
// attached file: such a plan cannot be applied (ErrInFile).
func EditsFile(edits []Edit, view promptturn.Admission) bool {
	for _, e := range edits {
		if e.Tool {
			continue
		}
		for _, u := range view.FileUnits {
			if u == e.Index {
				return true
			}
		}
	}
	return false
}

// target is one edited view text: its original and redacted forms.
type target struct {
	edit     Edit
	original string
	redacted string
}

// resolveTargets checks every edit against the view and computes each
// redacted text. Two edits of one text are refused.
func resolveTargets(edits []Edit, view promptturn.Admission) ([]target, error) {
	seen := map[[2]int]bool{}
	out := make([]target, 0, len(edits))
	for _, e := range edits {
		texts := view.Units
		kind := 0
		if e.Tool {
			texts, kind = view.ToolResults, 1
		}
		if e.Index < 0 || e.Index >= len(texts) || len(e.Spans) == 0 || seen[[2]int{kind, e.Index}] {
			return nil, ErrInvalidPlan
		}
		seen[[2]int{kind, e.Index}] = true
		red, err := applySpans(texts[e.Index], e.Spans)
		if err != nil {
			return nil, err
		}
		out = append(out, target{edit: e, original: texts[e.Index], redacted: red})
	}
	return out, nil
}

// applySpans applies spans (offset order, non-overlapping, on character
// boundaries) to s.
func applySpans(s string, spans []Span) (string, error) {
	var b bytes.Buffer
	pos := 0
	for _, sp := range spans {
		if sp.Start < pos || sp.End > len(s) || sp.Start >= sp.End ||
			!onRuneBoundary(s, sp.Start) || !onRuneBoundary(s, sp.End) {
			return "", ErrInvalidPlan
		}
		b.WriteString(s[pos:sp.Start])
		b.WriteString(sp.Replacement)
		pos = sp.End
	}
	b.WriteString(s[pos:])
	return b.String(), nil
}

func onRuneBoundary(s string, i int) bool { return i == len(s) || utf8.RuneStart(s[i]) }

// attempt maps every target onto the body's string values (latest values
// first, or earliest), rewrites them and verifies the result. ok is false
// when any step fails.
func attempt(plan Plan, body []byte, view promptturn.Admission, targets []target, leaves []leaf, latest bool) ([]byte, bool) {
	idx := map[string][]int{}
	for i, l := range leaves {
		idx[l.value] = append(idx[l.value], i)
	}
	claimed := map[int]bool{}
	steps := maxAlignSteps
	edits := map[int][]Span{}
	order := make([]int, len(targets))
	for i := range order {
		order[i] = i
	}
	if latest {
		// The newest texts first, so each takes the latest values it fits.
		sort.SliceStable(order, func(a, b int) bool { return order[a] > order[b] })
	}
	for _, ti := range order {
		t := targets[ti]
		var seq []int
		if latest {
			seq = alignBackward(t.original, idx, claimed, &steps)
		} else {
			seq = alignForward(t.original, idx, claimed, &steps)
		}
		if seq == nil {
			return nil, false
		}
		for _, j := range seq {
			claimed[j] = true
		}
		if !mapSpans(t, seq, leaves, edits) {
			return nil, false
		}
	}
	out, err := rewrite(body, leaves, edits)
	if err != nil {
		return nil, false
	}
	if !verify(plan, out, view, targets) {
		return nil, false
	}
	return out, true
}

// mapSpans places each of t's spans inside the string value it falls in
// (seq are the values t.original is joined from, "\n" between them). A span
// that is not inside one value fails.
func mapSpans(t target, seq []int, leaves []leaf, edits map[int][]Span) bool {
	starts := make([]int, len(seq))
	pos := 0
	for i, j := range seq {
		starts[i] = pos
		pos += len(leaves[j].value) + 1
	}
	for _, sp := range t.edit.Spans {
		placed := false
		for i, j := range seq {
			lo, hi := starts[i], starts[i]+len(leaves[j].value)
			if sp.Start >= lo && sp.End <= hi {
				edits[j] = append(edits[j], Span{Start: sp.Start - lo, End: sp.End - lo, Replacement: sp.Replacement})
				placed = true
				break
			}
		}
		if !placed {
			return false
		}
	}
	return true
}

// rewrite re-encodes every edited string value in place; every other byte of
// body is kept.
func rewrite(body []byte, leaves []leaf, edits map[int][]Span) ([]byte, error) {
	ids := make([]int, 0, len(edits))
	for j := range edits {
		ids = append(ids, j)
	}
	sort.Ints(ids)
	var out bytes.Buffer
	out.Grow(len(body))
	pos := 0
	for _, j := range ids {
		l := leaves[j]
		spans := edits[j]
		sort.SliceStable(spans, func(a, b int) bool { return spans[a].Start < spans[b].Start })
		val, err := applySpans(l.value, spans)
		if err != nil {
			return nil, err
		}
		enc, err := encodeString(val)
		if err != nil {
			return nil, err
		}
		out.Write(body[pos:l.start])
		out.Write(enc)
		pos = l.end
	}
	out.Write(body[pos:])
	return out.Bytes(), nil
}

// verify re-derives the view from the rewritten body: every edited text must
// read as its redacted form, every other text as before, and nothing may be
// newly unaccounted. A tool result that is also an edited unit (the
// conversation scope judges tool results as units) may read as that unit's
// redacted form.
func verify(plan Plan, out []byte, before promptturn.Admission, targets []target) bool {
	after := promptturn.AdmissionViewWith(plan.Shape, out, plan.Scope, plan.View)
	if !equalStrings(after.Unaccounted, before.Unaccounted) ||
		len(after.Units) != len(before.Units) || len(after.ToolResults) != len(before.ToolResults) {
		return false
	}
	wantUnits := append([]string(nil), before.Units...)
	wantTools := append([]string(nil), before.ToolResults...)
	alias := map[string]string{} // an edited unit's original -> its redacted form
	editedTool := map[int]bool{}
	for _, t := range targets {
		if t.edit.Tool {
			wantTools[t.edit.Index] = t.redacted
			editedTool[t.edit.Index] = true
			continue
		}
		wantUnits[t.edit.Index] = t.redacted
		alias[t.original] = t.redacted
	}
	for i := range wantUnits {
		if after.Units[i] != wantUnits[i] {
			return false
		}
	}
	for k := range wantTools {
		got := after.ToolResults[k]
		if got == wantTools[k] {
			continue
		}
		if red, ok := alias[before.ToolResults[k]]; ok && !editedTool[k] && got == red {
			continue
		}
		return false
	}
	return true
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// encodeString is s as a JSON string token (no HTML escaping, so the rest of
// the value reads as the client wrote it).
func encodeString(s string) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
