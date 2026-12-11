package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestDashVerbs_obs runs every AI Apps verb (dashverbs_obs.go) once and pins
// the request it sends, plus the --yes refusal of a destructive one.
func TestDashVerbs_obs(t *testing.T) {
	type call struct{ method, path, body string }
	var got []call
	orig := dashCall
	t.Cleanup(func() { dashCall = orig })
	dashCall = func(_ context.Context, _ string, method, path string, body []byte) (dashResponse, error) {
		got = append(got, call{method, path, string(body)})
		return dashResponse{Status: 200, Body: []byte(`{"ok":true}`)}, nil
	}
	exitOf := func(args []string) int {
		root := newRootCmd()
		root.SetArgs(args)
		root.SetOut(&strings.Builder{})
		root.SetErr(&strings.Builder{})
		err := root.Execute()
		if err == nil {
			return 0
		}
		var ec exitErr
		if errors.As(err, &ec) {
			return int(ec)
		}
		return -1
	}
	cases := []struct {
		args string
		want call
	}{
		{"obs conventions", call{"GET", "/api/obs/conventions", ""}},
		{"obs traces groups --by model --days 7 --status error", call{"GET", "/api/obs/explorer/groups?by=model&days=7&status=error", ""}},
		{"obs sessions --days 3 --model-calls all --limit 10 --offset 20", call{"GET", "/api/obs/sessions?days=3&limit=10&model_calls=all&offset=20", ""}},
		{"obs analytics --days 30", call{"GET", "/api/obs/analytics?days=30", ""}},
		{"obs end-users --limit 5", call{"GET", "/api/obs/end-users?limit=5", ""}},
		{"obs services coding --days 14", call{"GET", "/api/obs/services/coding?days=14", ""}},
		{"obs scores list --name accuracy --min 0.5 --cursor 100", call{"GET", "/api/obs/scores?cursor=100&min=0.5&name=accuracy", ""}},
		{"obs scores summary --source sdk", call{"GET", "/api/obs/scores/summary?source=sdk", ""}},
		{"obs scores trace t1", call{"GET", "/api/obs/trace/t1/scores", ""}},
		{"obs scores delete s1 --yes", call{"DELETE", "/api/obs/scores/s1", "{}"}},
		{"obs review queues list --archived 1", call{"GET", "/api/obs/review-queues?archived=1", ""}},
		{"obs review queues create --name q --description d", call{"POST", "/api/obs/review-queues", `{"description":"d","name":"q"}`}},
		{"obs review queues show 4", call{"GET", "/api/obs/review-queues/4", ""}},
		{"obs review queues update 4 --name q2 --archived", call{"PUT", "/api/obs/review-queues/4", `{"archived":true,"name":"q2"}`}},
		{"obs review queues delete 4 --yes", call{"DELETE", "/api/obs/review-queues/4", "{}"}},
		{"obs review items list 4 --status pending", call{"GET", "/api/obs/review-queues/4/items?status=pending", ""}},
		{`obs review items add 4 --data {"items":[{"trace_id":"t1"}]}`, call{"POST", "/api/obs/review-queues/4/items", `{"items":[{"trace_id":"t1"}]}`}},
		{"obs review next 4", call{"GET", "/api/obs/review-queues/4/next", ""}},
		{"obs review submit 4 9 --note ok", call{"POST", "/api/obs/review-queues/4/items/9/review", `{"note":"ok"}`}},
		{"obs review skip 4 9", call{"POST", "/api/obs/review-queues/4/items/9/skip", "{}"}},
		{"obs admission policy", call{"GET", "/api/obs/admission/policy", ""}},
		{"obs admission verdicts --decision deny --hours 24", call{"GET", "/api/obs/admission/verdicts?decision=deny&win=24", ""}},
		{"obs admission judge", call{"GET", "/api/obs/admission/judge", ""}},
		{"obs egress status", call{"GET", "/api/obs/egress/status", ""}},
		{"obs egress decisions --limit 20", call{"GET", "/api/obs/egress/decisions?limit=20", ""}},
		{"obs egress policy", call{"GET", "/api/obs/egress/policy", ""}},
		{"obs egress set --mode monitor --yes -q persist=1", call{"POST", "/api/obs/egress/policy?persist=1", `{"mode":"monitor"}`}},
		{"obs alerts firings --rule r1", call{"GET", "/api/obs/alerts/firings?rule=r1", ""}},
		{"eval runs list --limit 3", call{"GET", "/api/obs/eval/runs?limit=3", ""}},
		{"eval runs show 7", call{"GET", "/api/obs/eval/run/7", ""}},
		{"eval dataset items 2 --run 5", call{"GET", "/api/obs/eval/datasets/2/items?run=5", ""}},
	}
	for _, tc := range cases {
		got = nil
		var args []string
		if i := strings.Index(tc.args, " --data "); i >= 0 {
			args = append(strings.Fields(tc.args[:i]), "--data", tc.args[i+len(" --data "):])
		} else {
			args = strings.Fields(tc.args)
		}
		// obs is off by default in the developer edition and compiled out of
		// the managed one (editionVerbArgs).
		args, omitted := editionVerbArgs(t, args)
		e := exitOf(args)
		if omitted {
			checkOmittedVerb(t, args, e, len(got))
			continue
		}
		if e != 0 {
			t.Errorf("%s: exit %d, want 0", tc.args, e)
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s: sent %v, want %v", tc.args, got, tc.want)
		}
	}
	for _, line := range []string{"obs scores delete s1", "obs review queues delete 4", "obs egress set --mode off"} {
		got = nil
		args, omitted := editionVerbArgs(t, strings.Fields(line))
		e := exitOf(args)
		if omitted {
			checkOmittedVerb(t, args, e, len(got))
			continue
		}
		if e != 2 || len(got) != 0 {
			t.Errorf("%s without --yes: exit %d sent %v, want exit 2 and nothing sent", line, e, got)
		}
	}
}
