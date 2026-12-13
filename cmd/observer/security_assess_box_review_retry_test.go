//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"fmt"
	"path"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// TestBoxAssessmentE2EReviewRetriesWithTheShapeTheHostNamed: when the model's host refuses
// the request with an error that names the field it does not take (a reasoning model that
// takes max_completion_tokens where a chat model takes max_tokens), the step sends the
// request again once, in the shape the host named, through the same review box. It sends
// no more than twice, whatever the host answers, and an error the table does not know is
// not retried at all.
func TestBoxAssessmentE2EReviewRetriesWithTheShapeTheHostNamed(t *testing.T) {
	const unsupported = `{"error":{"message":"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.","type":"invalid_request_error","param":"max_tokens","code":"unsupported_parameter"}}`
	const unknown = `{"error":{"message":"The context is too long for this model.","type":"invalid_request_error","param":"messages","code":"context_length_exceeded"}}`
	const reply = `{"summary":"One risky call.","comments":[{"path":"app.py","line":2,"severity":"high","comment":"eval of request data."}]}`
	okBody := fmt.Sprintf(`{"id":"r1","model":"gpt-4o","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":%q}}],"usage":{"prompt_tokens":1200,"completion_tokens":80,"total_tokens":1280}}`, reply)

	type answer struct {
		http int
		body string
	}
	cases := []struct {
		name      string
		answers   []answer
		wantCalls int
		wantOK    bool
	}{
		{"the host names the field and the second request is accepted", []answer{{400, unsupported}, {200, okBody}}, 2, true},
		{"the second request is refused for the same field: no third", []answer{{400, unsupported}, {400, unsupported}}, 2, false},
		{"an error the table does not know is not retried", []answer{{400, unknown}, {200, okBody}}, 1, false},
		{"a host error that is not a bad request is not retried", []answer{{500, unsupported}, {200, okBody}}, 1, false},
		{"a request accepted at once is sent once", []answer{{200, okBody}}, 1, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup := &e2eSetup{facts: e2eProfileFacts()}
			e := newBoxE2E(t, "box_enabled = true\nbox_steps = [\"secrets\"]\n", e2eSetupRows(setup))
			var requests []string
			e.node.script = func(b *fakeBox, argv []string) (string, int, bool) {
				if len(argv) < 5 || argv[0] != "/bin/sh" || !strings.Contains(argv[2], "observer-review") {
					return "", 0, false
				}
				e.node.mu.Lock()
				defer e.node.mu.Unlock()
				i := len(requests)
				requests = append(requests, string(b.files[path.Join(argv[4], "request.json")]))
				a := tc.answers[min(i, len(tc.answers)-1)]
				b.files[path.Join(argv[4], "response.json")] = []byte(a.body)
				return fmt.Sprintf("observer-review http=%d curl=0\n", a.http), 0, true
			}
			// gpt-4o is not in the reasoning table: the first request is the chat shape.
			q := "&steps=secrets,review&review_model=openai%3Agpt-4o&review_confirm=1"
			p := e.stepPlan(q)
			if !p.OK || !p.Box.ReviewBox {
				t.Fatalf("plan = %+v", p)
			}
			req := secassess.BoxRequest{Steps: []string{"secrets", "review"}, ReviewModel: "openai:gpt-4o", ReviewConfirm: true, Consent: true}
			if code, raw := e.launchWith(p.RunID, p.Box.Scope, req); code != 200 {
				t.Fatalf("launch = %d %s", code, raw)
			}
			run := e.waitEnded(p.RunID)
			e.node.mu.Lock()
			got := append([]string(nil), requests...)
			e.node.mu.Unlock()
			if len(got) != tc.wantCalls {
				t.Fatalf("the host was asked %d times, want %d", len(got), tc.wantCalls)
			}
			if !strings.Contains(got[0], `"max_tokens"`) || strings.Contains(got[0], "max_completion_tokens") {
				t.Errorf("the first request is not the chat shape: %.300s", got[0])
			}
			if tc.wantCalls == 2 {
				if !strings.Contains(got[1], "max_completion_tokens") || strings.Contains(got[1], `"max_tokens"`) {
					t.Errorf("the second request is not the shape the host named: %.300s", got[1])
				}
			}
			status, reason, _ := run.step(t, "review")
			switch {
			case tc.wantOK && status != "reviewed":
				t.Errorf("review = %s (%s), want reviewed", status, reason)
			case !tc.wantOK && status == "reviewed":
				t.Errorf("review = %s, want a step that did not get its answer", status)
			}
			if !tc.wantOK && tc.answers[0].http == 400 && reason != "model_bad_request" {
				t.Errorf("reason = %q, want model_bad_request", reason)
			}
			// One review box serves both requests; it is deleted with the others.
			if boxes := e.node.boxesOf(p.RunID, boxKindReview); len(boxes) != 1 {
				t.Errorf("%d review boxes, want 1", len(boxes))
			}
			if run.Box.StopWhy != "" || !run.Box.BoxesGone {
				t.Errorf("box view = %+v", run.Box)
			}
		})
	}
}
