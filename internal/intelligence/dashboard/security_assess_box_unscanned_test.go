//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// A repository file the fetch unpack did not write reaches the run row the dashboard
// shows: the sentence that says the assessment is incomplete, the count and each file
// under its spelled-out name with the reason in words. A run with none shows nothing new.
func TestSecurityAssessBoxRunRowSaysAnUnscannedRepositoryIsIncomplete(t *testing.T) {
	h, f := boxHarness(t, "report_to_org = true\n")
	h.managed(true) // the audit row is written for a managed node that reports
	scan := f.run
	f.run = func(ctx context.Context, in dashapi.BoxRunIn, hooks dashapi.BoxRunHooks) dashapi.BoxRunOut {
		hooks.Unscanned(dashapi.BoxUnscanned{Total: 2, Files: []dashapi.BoxUnscannedFile{
			{Name: "src/a<U+005C>b.py", Why: secassess.BoxUnscannedBackslash}, // as the daemon spells it
			{Name: "src/c\x01d.py", Why: secassess.BoxUnscannedControl},       // raw: spelled out here
		}})
		return scan(ctx, in, hooks)
	}
	id := "0123456789abcdef"
	if code, body := h.boxLaunch(id, consentedBox(nil)); code != 200 {
		t.Fatalf("launch: %d %v", code, body)
	}
	h.boxWait()
	b := h.runRow(id).Box
	if b == nil || b.Unscanned == nil {
		t.Fatalf("the run row does not carry the files: %+v", b)
	}
	u := b.Unscanned
	if u.Total != 2 || len(u.Files) != 2 || u.Note != "" {
		t.Fatalf("%+v", u)
	}
	if !strings.HasPrefix(u.Words, "The assessment is incomplete: 2 files of the repository were not scanned.") {
		t.Errorf("words: %q", u.Words)
	}
	want := []securityAssessBoxUnscannedFileJS{
		{Name: "src/a<U+005C>b.py", Why: "its name holds a backslash"},
		{Name: "src/c<U+0001>d.py", Why: "its name holds a control character or DEL"},
	}
	for i, w := range want {
		if u.Files[i] != w {
			t.Errorf("file %d = %+v, want %+v", i, u.Files[i], w)
		}
	}
	// Nothing raw is in what the page receives.
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(raw); strings.Contains(s, `\\`) || strings.Contains(s, `\u0001`) {
		t.Errorf("a raw character is in the row: %s", s)
	}
	// The report on disk lists them too, and the audit row carries the count and no name.
	rep, err := secassesssvc.ReadResult(h.root, secassess.ResultPaths(id).Report, 1<<20)
	if err != nil || !strings.Contains(string(rep), "- `src/a<U+005C>b.py`: its name holds a backslash.") {
		t.Errorf("%v\n%s", err, rep)
	}
	d := h.auditDetail("end")
	if !strings.Contains(d, "unscanned=2") || strings.Contains(d, "b.py") || strings.Contains(d, "d.py") {
		t.Errorf("end row: %s", d)
	}
}

func TestSecurityAssessBoxRunRowWithNoUnscannedFilesShowsNothingNew(t *testing.T) {
	h, _ := boxHarness(t, "report_to_org = true\n")
	h.managed(true)
	id := "0123456789abcdef"
	if code, body := h.boxLaunch(id, consentedBox(nil)); code != 200 {
		t.Fatalf("launch: %d %v", code, body)
	}
	h.boxWait()
	b := h.runRow(id).Box
	if b == nil || b.Unscanned != nil {
		t.Fatalf("%+v", b)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "unscanned") {
		t.Errorf("the row names the field: %s", raw)
	}
	if d := h.auditDetail("end"); strings.Contains(d, "unscanned") {
		t.Errorf("end row: %s", d)
	}
}

// The view spells a stored name out again (a record from any source is shown the same
// way), says when the list is shorter than the count, and is nil for a run with none.
func TestBoxUnscannedViewSpellsOutAndCountsEveryFile(t *testing.T) {
	if boxUnscannedView(nil) != nil || boxUnscannedView(&secassess.BoxUnscanned{}) != nil {
		t.Error("a run with none has a view")
	}
	v := boxUnscannedView(&secassess.BoxUnscanned{Total: 40, Files: []secassess.BoxUnscannedFile{{Name: "x\\y\x7f", Why: "future_reason"}}})
	if v == nil || v.Total != 40 || len(v.Files) != 1 || v.Files[0].Name != "x<U+005C>y<U+007F>" || v.Files[0].Why != "its name could not be unpacked" {
		t.Fatalf("%+v", v)
	}
	if !strings.Contains(v.Note, "Only the first 1 are listed by name; the other 39 are counted and not named.") {
		t.Errorf("note: %q", v.Note)
	}
	// What the daemon hands over becomes the core's value, bounded and spelled out.
	u := boxUnscannedOf(dashapi.BoxUnscanned{Total: 1, Files: []dashapi.BoxUnscannedFile{{Name: "a\nb", Why: secassess.BoxUnscannedControl}}})
	if u.Total != 1 || len(u.Files) != 1 || u.Files[0].Name != "a<U+000A>b" {
		t.Errorf("%+v", u)
	}
}

// A hostile repository of 500 files whose names hold 256 control characters each cannot hide
// them from the run row by making the list too big to record: the row still carries the
// sentence, the whole count, the bounded list and the note that says it is shorter.
func TestSecurityAssessBoxRunRowKeepsTheMarkOfAHugeHostileList(t *testing.T) {
	h, f := boxHarness(t, "report_to_org = true\n")
	h.managed(true)
	scan := f.run
	f.run = func(ctx context.Context, in dashapi.BoxRunIn, hooks dashapi.BoxRunHooks) dashapi.BoxRunOut {
		files := make([]dashapi.BoxUnscannedFile, 0, 500)
		for i := range 500 {
			files = append(files, dashapi.BoxUnscannedFile{Name: secassess.BoxUnscannedName(fmt.Sprintf("d%03d/", i) + strings.Repeat("\x01", 256)), Why: secassess.BoxUnscannedControl})
		}
		hooks.Unscanned(dashapi.BoxUnscanned{Total: 500, Files: files})
		return scan(ctx, in, hooks)
	}
	id := "0123456789abcdef"
	if code, body := h.boxLaunch(id, consentedBox(nil)); code != 200 {
		t.Fatalf("launch: %d %v", code, body)
	}
	h.boxWait()
	b := h.runRow(id).Box
	if b == nil || b.Unscanned == nil {
		t.Fatalf("the run row does not carry the files: %+v", b)
	}
	u := b.Unscanned
	if u.Total != 500 || len(u.Files) == 0 || len(u.Files) >= 500 || !strings.HasPrefix(u.Words, "The assessment is incomplete: 500 files of the repository were not scanned.") {
		t.Fatalf("total %d, %d files, words %q", u.Total, len(u.Files), u.Words)
	}
	if want := fmt.Sprintf("Only the first %d are listed by name; the other %d are counted and not named.", len(u.Files), 500-len(u.Files)); u.Note != want {
		t.Errorf("note = %q, want %q", u.Note, want)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 200<<10 {
		t.Errorf("the row is %d bytes", len(raw))
	}
	if d := h.auditDetail("end"); !strings.Contains(d, "unscanned=500") {
		t.Errorf("end row: %s", d)
	}
}
