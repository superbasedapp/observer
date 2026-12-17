//go:build !sbo_omit_security

package dashboard

import (
	"net/http"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// TestSecurityAssessSeveralAddressesPlan: the plan route of a pen test takes up
// to MaxTargets addresses, names every one in its confirm text, refuses a fourth
// and a reserved port in words, hands the limit and its reason to the form, and
// leaves a single address (and a kind that tests one address) as it was.
func TestSecurityAssessSeveralAddressesPlan(t *testing.T) {
	h := newRelaxHarness(t, "")

	three := []securityAssessAddress{
		{Name: "web", URL: "http://localhost:3000/", Start: "npm run web"},
		{Name: "api", URL: "http://localhost:3010/", Start: "npm run api"},
		{Name: "", URL: "http://localhost:3020/", Start: "npm run admin"},
	}
	code, p := h.multiPlan(three)
	if code != http.StatusOK || !p.OK || len(p.Targets) != 3 {
		t.Fatalf("three addresses: %d ok=%v targets=%+v reason=%q", code, p.OK, p.Targets, p.Reason)
	}
	if want := "web: http://localhost:3000/; api: http://localhost:3010/; address 3: http://localhost:3020/"; p.ConfirmText != want {
		t.Errorf("confirm text %q, want %q", p.ConfirmText, want)
	}
	// The plan lists the boundary lines the prompt will carry: for several
	// addresses it says addresses, and so does the rule of the safety table.
	if b := strings.Join(p.Boundary, "\n"); !strings.Contains(b, "The only targets are the addresses given below.") || strings.Contains(b, "The only target is") {
		t.Errorf("the boundary lines of three addresses: %q", b)
	}
	for _, r := range p.Safety {
		if r.ID == "target_only" && !strings.Contains(r.Rule, "target addresses only") {
			t.Errorf("the target_only rule of three addresses: %q", r.Rule)
		}
	}
	if !p.Kind.MultiTarget || p.Kind.MaxTargets != secassess.MaxTargets || p.Kind.MaxTargetsWhy != secassess.TooManyTargetsWords {
		t.Errorf("the kind does not hand the limit and its reason to the form: %+v", p.Kind)
	}

	for _, tc := range []struct {
		what string
		list []securityAssessAddress
		code string
		must string
	}{
		{"a fourth address", append(append([]securityAssessAddress{}, three...), securityAssessAddress{Name: "docs", URL: "http://localhost:3030/"}), secassess.CodeTargetsTooMany, "run a second pen test"},
		{"a reserved port", []securityAssessAddress{three[0], {Name: "admin", URL: "http://localhost:8820/"}}, secassess.CodeTargetReservedPort, "admin is on port 8820"},
		{"the same port twice", []securityAssessAddress{three[0], {Name: "api", URL: "http://localhost:3000/"}}, secassess.CodeTargetsConflict, "3000"},
		{"a name used twice", []securityAssessAddress{three[0], {Name: "web", URL: "http://localhost:3010/"}}, secassess.CodeTargetsConflict, "web"},
		{"an address that is not local", []securityAssessAddress{three[0], {Name: "api", URL: "http://example.com:3010/"}}, secassess.CodeTargetRequired, "localhost"},
	} {
		got, r := h.multiPlan(tc.list)
		if got != http.StatusOK || r.OK || r.Code != tc.code || !strings.Contains(r.Reason, tc.must) {
			t.Errorf("%s: %d ok=%v code=%q reason=%q, want %q mentioning %q", tc.what, got, r.OK, r.Code, r.Reason, tc.code, tc.must)
		}
	}

	// One address is the single-address plan it always was: no list and no
	// confirm line of its own, the address itself is what is confirmed.
	got, one := h.multiPlan(three[:1])
	if got != http.StatusOK || !one.OK || one.Target != "http://localhost:3000/" || one.Targets != nil || one.ConfirmText != "" {
		t.Errorf("one address: %d ok=%v target=%q targets=%v confirm=%q reason=%q", got, one.OK, one.Target, one.Targets, one.ConfirmText, one.Reason)
	}
	if b := strings.Join(one.Boundary, "\n"); !strings.Contains(b, "The only target is the address given below.") || strings.Contains(b, "targets are") {
		t.Errorf("the boundary lines of one address changed: %q", b)
	}
	for _, r := range one.Safety {
		if r.ID == "target_only" && !strings.Contains(r.Rule, "target address only") {
			t.Errorf("the target_only rule of one address: %q", r.Rule)
		}
	}
}
