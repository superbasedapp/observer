package redactbody

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// secretPlan is a plan whose replacement text a log line must never carry.
func secretPlan() Plan {
	return Plan{Edits: []Edit{{Spans: []Span{{Start: 0, End: 4, Replacement: "****4242"}}}}}
}

// TestStashTakeOnce: a plan is taken once; a second take finds nothing.
func TestStashTakeOnce(t *testing.T) {
	s := NewStash(0, 0, nil)
	if !s.Put("org", "req", secretPlan()) {
		t.Fatal("Put refused")
	}
	if p, ok, err := s.Take("org", "req"); !ok || err != nil || len(p.Edits) != 1 {
		t.Fatalf("Take = %v, %v, %v", p, ok, err)
	}
	if _, ok, err := s.Take("org", "req"); ok || err != nil {
		t.Fatalf("second Take = %v, %v", ok, err)
	}
	if _, ok, _ := s.Take("other-org", "req"); ok {
		t.Fatal("a plan was served to another org")
	}
	if s.Put("", "req", secretPlan()) || s.Put("org", "", secretPlan()) {
		t.Fatal("a plan with no org or request id was held")
	}
}

// TestStashBoundRefusesNotEvicts: a full stash refuses a new plan rather
// than evicting a live one (an evicted plan would forward unredacted).
func TestStashBoundRefusesNotEvicts(t *testing.T) {
	s := NewStash(2, time.Hour, nil)
	if !s.Put("o", "a", secretPlan()) || !s.Put("o", "b", secretPlan()) {
		t.Fatal("Put refused under the bound")
	}
	if s.Put("o", "c", secretPlan()) {
		t.Fatal("Put held a plan past the bound")
	}
	if _, ok, _ := s.Take("o", "a"); !ok {
		t.Fatal("a live plan was evicted")
	}
	if !s.Put("o", "c", secretPlan()) {
		t.Fatal("Put refused after a take freed room")
	}
}

// TestStashExpiredPlanRefuses: a plan that ages out leaves a marker, so the
// request is refused (ErrPlanExpired), never forwarded as if nothing were
// decided; the marker itself is bounded.
func TestStashExpiredPlanRefuses(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStash(1, time.Minute, func() time.Time { return now })
	s.Put("o", "a", secretPlan())
	now = now.Add(2 * time.Minute)
	if s.Len() != 1 {
		t.Fatalf("Len = %d before expiry runs", s.Len())
	}
	if _, ok, err := s.Take("o", "a"); ok || !errors.Is(err, ErrPlanExpired) {
		t.Fatalf("Take = %v, %v; want ErrPlanExpired", ok, err)
	}
	if _, _, err := s.Take("o", "a"); err != nil {
		t.Fatalf("the marker was served twice: %v", err)
	}
	// Markers past age x factor are dropped.
	s.Put("o", "b", secretPlan())
	now = now.Add(10 * time.Minute)
	_, _, _ = s.Take("o", "x")
	if len(s.expired) != 0 {
		t.Fatalf("%d markers kept past their bound", len(s.expired))
	}
}

// TestPlanNeverPrintsReplacements: every fmt verb and the slog form of a
// plan print counts only.
func TestPlanNeverPrintsReplacements(t *testing.T) {
	p := secretPlan()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if out := fmt.Sprintf(verb, p); strings.Contains(out, "4242") {
			t.Errorf("%s printed the replacement: %s", verb, out)
		}
	}
	if out := fmt.Sprintf("%+v", struct{ P Plan }{p}); strings.Contains(out, "4242") {
		t.Errorf("a nested plan printed the replacement: %s", out)
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "plan", p)
	if strings.Contains(buf.String(), "4242") || !strings.Contains(buf.String(), `"spans":1`) {
		t.Errorf("slog form: %s", buf.String())
	}
}
