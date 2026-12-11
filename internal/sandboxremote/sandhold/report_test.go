package sandhold

import (
	"context"
	"strings"
	"testing"
)

// TestContractSandboxReport: the report of a running sandbox reads as the
// contract gives it, and its witness words count the node's own facts.
func TestContractSandboxReport(t *testing.T) {
	v := loadVector(t, "sandbox-report")
	b := contractBox(t, v)
	r, err := b.FullReport(context.Background(), contractID)
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != contractID || r.Isolation != "shielded" || r.Network != "limited" || len(r.Allow) != 3 || len(r.Commands) != 8 || r.State != "running" {
		t.Fatalf("%+v", r)
	}
	w := r.Witness()
	if w.Isolation != "shielded" || w.Network != "limited" || !w.OOM || w.Refused != 0 || w.NonZero != 0 {
		t.Errorf("%+v", w)
	}
	if !strings.Contains(r.Text, "Network: limited") {
		t.Errorf("the node's text is not kept: %q", r.Text)
	}
	if len(r.JSON()) == 0 {
		t.Error("no JSON")
	}
}

func TestContractSandboxReportEnded(t *testing.T) {
	b := contractBox(t, loadVector(t, "sandbox-report-ended"))
	r, err := b.FullReport(context.Background(), contractID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Ended == nil || r.State != "ended" {
		t.Fatalf("%+v", r)
	}
}

func TestSandboxReportRefusesABadID(t *testing.T) {
	b := contractBox(t)
	if _, err := b.FullReport(context.Background(), "../x"); err == nil {
		t.Fatal("a path in the id was accepted")
	}
}

func TestWitnessOfNothing(t *testing.T) {
	var r *FullReport
	if w := r.Witness(); w != (Witness{}) {
		t.Fatalf("%+v", w)
	}
}

// The node lists the egress gateway's credential swaps in the same feed as its
// refusals (kind "credential"). A swap is the bound secret doing what it is bound to
// do, so it is counted apart: reading it as a refusal made a review box that only
// talked to its own host report a refused connection.
func TestWitnessCountsSwapsApartFromRefusals(t *testing.T) {
	var r FullReport
	r.Refusals.Network = []ReportDenial{
		{Kind: "dns", Host: "example.com", Count: 2},
		{Kind: "credential", Host: "api.openai.com", Detail: "Authorization", Count: 3},
		{Kind: "credential-lost", Host: "api.openai.com", Count: 1},
		{Kind: "http", Host: "evil.test", Count: 1},
	}
	w := r.Witness()
	if w.Refused != 4 || w.Swapped != 3 {
		t.Fatalf("refused %d swapped %d: %+v", w.Refused, w.Swapped, w)
	}
}

// Every string a node sends in a report is printed less its control
// characters: one-line fields fold to one line, the node's text keeps its
// lines (round 2, N8).
func TestFullReportIsPlain(t *testing.T) {
	esc := "\x1b[31m"
	r := FullReport{
		ID: "sb" + esc, Owner: "alice\x07", Isolation: "shielded\x9b", Network: "limited\n2",
		Allow: []string{"registry.npmjs.org" + esc}, Text: "Network: limited\n" + esc + "Ended\x7f",
		Commands: []ReportCommand{{By: "a\x1b]0;t\x07", From: "b\r", Note: "ran out\nof memory"}},
		Files:    []ReportLine{{By: "x\x1b", Text: "wrote\tf"}},
		Changes:  []ReportLine{{Text: "c\x1b"}},
		Ended:    &ReportLine{Text: "ended\x1b[0m"},
	}
	r.Started.How = "api\x1b"
	r.Refusals.NetworkNote = "note\x1b"
	r.Refusals.Network = []ReportDenial{{Kind: "dns\x1b", Host: "evil.test\x1b", Detail: "d\x1b"}}
	r.Refusals.Asked = []ReportLine{{Text: "asked\x1b"}}
	r.plain()
	b := string(r.JSON())
	for _, bad := range []string{"\\u001b", "\\u0007", "\\u007f", "\\u009b", "\\r"} {
		if strings.Contains(b, bad) {
			t.Errorf("%s kept: %s", bad, b)
		}
	}
	if r.Network != "limited 2" || r.Commands[0].Note != "ran out of memory" || r.Files[0].Text != "wrote f" {
		t.Errorf("one-line fields: %q %q %q", r.Network, r.Commands[0].Note, r.Files[0].Text)
	}
	if r.Text != "Network: limited\n[31mEnded" {
		t.Errorf("text: %q", r.Text)
	}
	if !r.Witness().OOM {
		t.Error("the memory note no longer reads as one")
	}
}
