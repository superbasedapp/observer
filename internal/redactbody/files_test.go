package redactbody

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/promptturn"
)

// TestApplyRefusesAnEditOfFileText: a unit carrying text read from an
// attached file cannot be rewritten (v1.49 lane files); Apply refuses with
// ErrInFile before any rewrite.
func TestApplyRefusesAnEditOfFileText(t *testing.T) {
	file := base64.StdEncoding.EncodeToString([]byte("card 4111"))
	body := []byte(`{"input":[{"role":"user","content":[{"type":"input_text","text":"hello"},{"type":"input_file","filename":"n.txt","file_data":"data:text/plain;base64,` + file + `"}]}]}`)
	view := promptturn.AdmissionView(promptturn.ShapeOpenAIResponses, body, promptturn.AdmissionLastTurn)
	if len(view.FileUnits) != 1 || !strings.Contains(view.Units[0], "4111") {
		t.Fatalf("view %+v", view)
	}
	plan := Plan{
		Shape: promptturn.ShapeOpenAIResponses, Scope: promptturn.AdmissionLastTurn, BodyDigest: Digest(body),
		Edits: []Edit{{Index: 0, Spans: []Span{{Start: 0, End: 5, Replacement: "[R]"}}}},
	}
	if _, err := Apply(plan, body); !errors.Is(err, ErrInFile) {
		t.Fatalf("Apply = %v, want ErrInFile", err)
	}
}

// TestApplyRefusesAViewThatShifted (r3 files): the gate decides edits over
// its view; Apply re-derives the view from the body under a fresh file
// budget, which may read a file the gate's view left unread. A file-only
// message read on the re-derivation inserts a unit and shifts every index
// after it, so an edit of the third message would land on the second: the
// plan carries the view's digest and Apply refuses a different view.
func TestApplyRefusesAViewThatShifted(t *testing.T) {
	file := base64.StdEncoding.EncodeToString([]byte("<p>quarterly plan</p>"))
	body := []byte(`{"input":[` +
		`{"role":"user","content":[{"type":"input_file","filename":"q.html","file_data":"data:text/html;base64,` + file + `"}]},` +
		`{"role":"assistant","content":[{"type":"output_text","text":"ok"}]},` +
		`{"role":"user","content":[{"type":"input_text","text":"card 4111"}]},` +
		`{"role":"assistant","content":[{"type":"output_text","text":"ok"}]},` +
		`{"role":"user","content":[{"type":"input_text","text":"pin 9999"}]}]}`)
	gateView := promptturn.AdmissionViewWith(promptturn.ShapeOpenAIResponses, body, promptturn.AdmissionConversation, promptturn.ViewOptions{Files: promptturn.FilesTextOnly})
	if len(gateView.Units) != 2 || gateView.Units[1] != "pin 9999" {
		t.Fatalf("gate view %+v", gateView)
	}
	plan := Plan{
		Shape: promptturn.ShapeOpenAIResponses, Scope: promptturn.AdmissionConversation, BodyDigest: Digest(body),
		ViewDigest: ViewDigest(gateView),
		Edits:      []Edit{{Index: 1, Spans: []Span{{Start: 4, End: 8, Replacement: "[R]"}}}},
	}
	if _, err := Apply(plan, body); !errors.Is(err, ErrUnmappable) {
		t.Fatalf("Apply over a shifted view = %v, want ErrUnmappable", err)
	}
	plan.View = promptturn.ViewOptions{Files: promptturn.FilesTextOnly}
	out, err := Apply(plan, body)
	if err != nil || !strings.Contains(string(out), "pin [R]") || !strings.Contains(string(out), "card 4111") {
		t.Fatalf("Apply over the same view = %s, %v", out, err)
	}
}
