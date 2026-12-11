package main

import "net/http"

// dashverbs_obs.go: the AI Apps pages (Your apps > traces, sessions,
// analytics, end users, scores, review queues, admission, egress, alerts,
// eval) as named `observer` verbs (T10b web/CLI parity, 2026-12-06). Each row
// calls the exact /api/obs route its page calls, through dashCall, so the
// permission (View reads, Local writes) and guards are the route's own.

// dashObsWindow is the AI Apps window flags (days) the app pages send.
var dashObsWindow = dashField{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days (the page's range picker)"}

// dashObsModelCalls is the model-calls filter the Sessions and End users pages send.
var dashObsModelCalls = dashField{Flag: "model-calls", JSON: "model_calls", Usage: "which model calls count (as the page's model-calls switch)"}

// dashObsScoreFilter is the score filter the Scores page sends.
var dashObsScoreFilter = []dashField{
	{Flag: "trace", JSON: "trace_id", Usage: "one trace"},
	{Flag: "span", JSON: "span_id", Usage: "one span"},
	{Flag: "name", JSON: "name", Usage: "score name"},
	{Flag: "source", JSON: "source", Usage: "score source"},
	{Flag: "kind", JSON: "kind", Usage: "score kind"},
	{Flag: "run", JSON: "run_id", Usage: "eval run id"},
	{Flag: "value", JSON: "value", Usage: "categorical value"},
	{Flag: "min", JSON: "min", Usage: "minimum numeric value"},
	{Flag: "max", JSON: "max", Usage: "maximum numeric value"},
	{Flag: "since", JSON: "since", Usage: "from this time (RFC 3339)"},
	{Flag: "until", JSON: "until", Usage: "until this time (RFC 3339)"},
}

func init() {
	dashVerbs = append(dashVerbs,
		// Traces page: span conventions and the explorer's group-by view.
		dashVerb{Path: "obs conventions", Short: "Show the span naming conventions the traces page uses", Method: http.MethodGet, Route: "/api/obs/conventions"},
		dashVerb{
			Path: "obs traces groups", Short: "Group traces by a field (the explorer's group-by view)", Method: http.MethodGet, Route: "/api/obs/explorer/groups",
			Fields: []dashField{
				{Flag: "by", JSON: "by", Usage: "group-by field (service, model, user, ...)"},
				{Flag: "days", JSON: "days", Kind: "int", Usage: "window in days"},
				{Flag: "status", JSON: "status", Usage: "ok or error"},
				{Flag: "service", JSON: "service"},
				{Flag: "environment", JSON: "environment"},
				{Flag: "release", JSON: "release"},
				{Flag: "user", JSON: "user"},
				{Flag: "tag", JSON: "tag"},
				{Flag: "model", JSON: "model"},
				{Flag: "session", JSON: "session_id"},
			},
		},
		// Sessions, Analytics, End users pages.
		dashVerb{
			Path: "obs sessions", Short: "List app sessions (the Sessions page)", Method: http.MethodGet, Route: "/api/obs/sessions",
			Fields: []dashField{dashObsWindow, dashObsModelCalls, {Flag: "limit", JSON: "limit", Kind: "int"}, {Flag: "offset", JSON: "offset", Kind: "int"}},
		},
		dashVerb{Path: "obs analytics", Short: "Show app analytics (the Analytics page)", Method: http.MethodGet, Route: "/api/obs/analytics", Fields: []dashField{dashObsWindow}},
		dashVerb{
			Path: "obs end-users", Short: "List app end users (the End users page)", Method: http.MethodGet, Route: "/api/obs/end-users",
			Fields: []dashField{dashObsWindow, dashObsModelCalls, {Flag: "limit", JSON: "limit", Kind: "int"}},
		},
		// Built on this machine card.
		dashVerb{Path: "obs services coding", Short: "Show the apps built on this machine and their coding cost (the Built here card)", Method: http.MethodGet, Route: "/api/obs/services/coding", Fields: []dashField{dashObsWindow}},
		// Scores page.
		dashVerb{
			Path: "obs scores list", Short: "List scores, newest first", Method: http.MethodGet, Route: "/api/obs/scores",
			Fields: append(append([]dashField{}, dashObsScoreFilter...), dashField{Flag: "limit", JSON: "limit", Kind: "int"}, dashField{Flag: "cursor", JSON: "cursor", Usage: "next_cursor of the previous page"}),
		},
		dashVerb{Path: "obs scores summary", Short: "Summarize scores by name", Method: http.MethodGet, Route: "/api/obs/scores/summary", Fields: dashObsScoreFilter},
		dashVerb{Path: "obs scores trace", Short: "List one trace's scores", Method: http.MethodGet, Route: "/api/obs/trace/{id}/scores", Args: []string{"id"}},
		dashVerb{Path: "obs scores delete", Short: "Delete one score", Method: http.MethodDelete, Route: "/api/obs/scores/{id}", Args: []string{"id"}, Destructive: true},
		// Review queues page.
		dashVerb{Path: "obs review queues list", Short: "List review queues", Method: http.MethodGet, Route: "/api/obs/review-queues", Fields: []dashField{{Flag: "archived", JSON: "archived", Usage: "1 lists archived queues"}}},
		dashVerb{
			Path: "obs review queues create", Short: "Create a review queue (rubric and route rules via --data)", Method: http.MethodPost, Route: "/api/obs/review-queues",
			Fields:    []dashField{{Flag: "name", JSON: "name"}, {Flag: "description", JSON: "description"}},
			NeedsBody: true,
		},
		dashVerb{Path: "obs review queues show", Short: "Show one review queue", Method: http.MethodGet, Route: "/api/obs/review-queues/{id}", Args: []string{"id"}},
		dashVerb{
			Path: "obs review queues update", Short: "Edit a review queue (the full queue: name, description, rubric, archived, route rules)", Method: http.MethodPut, Route: "/api/obs/review-queues/{id}", Args: []string{"id"},
			Fields: []dashField{{Flag: "name", JSON: "name"}, {Flag: "description", JSON: "description"}, {Flag: "archived", JSON: "archived", Kind: "bool"}},
		},
		dashVerb{Path: "obs review queues delete", Short: "Delete a review queue", Method: http.MethodDelete, Route: "/api/obs/review-queues/{id}", Args: []string{"id"}, Destructive: true},
		dashVerb{
			Path: "obs review items list", Short: "List a review queue's items", Method: http.MethodGet, Route: "/api/obs/review-queues/{id}/items", Args: []string{"id"},
			Fields: []dashField{{Flag: "status", JSON: "status", Usage: "pending, done or skipped"}, {Flag: "limit", JSON: "limit", Kind: "int"}, {Flag: "offset", JSON: "offset", Kind: "int"}},
		},
		dashVerb{Path: "obs review items add", Short: `Add traces to a review queue (--data '{"items":[{"trace_id":"..."}]}')`, Method: http.MethodPost, Route: "/api/obs/review-queues/{id}/items", Args: []string{"id"}, NeedsBody: true},
		dashVerb{Path: "obs review next", Short: "Show the next item to review in a queue", Method: http.MethodGet, Route: "/api/obs/review-queues/{id}/next", Args: []string{"id"}},
		dashVerb{
			Path: "obs review submit", Short: `Submit a review of an item (answers via --data '{"answers":{...}}')`, Method: http.MethodPost, Route: "/api/obs/review-queues/{id}/items/{item}/review", Args: []string{"id", "item"},
			Fields:    []dashField{{Flag: "note", JSON: "note"}},
			NeedsBody: true,
		},
		dashVerb{Path: "obs review skip", Short: "Skip an item in a review queue", Method: http.MethodPost, Route: "/api/obs/review-queues/{id}/items/{item}/skip", Args: []string{"id", "item"}},
		// Admission page.
		dashVerb{Path: "obs admission policy", Short: "Show the admission policy in the editor's shape", Method: http.MethodGet, Route: "GET /api/obs/admission/policy"},
		dashVerb{
			Path: "obs admission verdicts", Short: "List admission verdicts", Method: http.MethodGet, Route: "/api/obs/admission/verdicts",
			Fields: []dashField{
				{Flag: "decision", JSON: "decision", Usage: "allow, warn or deny"},
				{Flag: "criterion", JSON: "criterion"},
				{Flag: "hours", JSON: "win", Kind: "int", Usage: "window in hours"},
				{Flag: "limit", JSON: "limit", Kind: "int"},
				{Flag: "offset", JSON: "offset", Kind: "int"},
			},
		},
		dashVerb{Path: "obs admission judge", Short: "Show the admission judge in effect on this machine", Method: http.MethodGet, Route: "/api/obs/admission/judge"},
		// Egress page.
		dashVerb{Path: "obs egress status", Short: "Show the egress policy status and decision counts", Method: http.MethodGet, Route: "/api/obs/egress/status"},
		dashVerb{Path: "obs egress decisions", Short: "List recent egress decisions", Method: http.MethodGet, Route: "/api/obs/egress/decisions", Fields: []dashField{{Flag: "limit", JSON: "limit", Kind: "int"}}},
		dashVerb{Path: "obs egress policy", Short: "Show the egress policy in the editor's shape", Method: http.MethodGet, Route: "GET /api/obs/egress/policy"},
		dashVerb{
			Path: "obs egress set", Short: "Apply an egress policy (the editor's save; body via --data, -q persist=1 also writes config.toml)", Method: http.MethodPost, Route: "POST /api/obs/egress/policy",
			Fields: []dashField{{Flag: "mode", JSON: "mode", Usage: "off, monitor or enforce"}, {Flag: "cooldown-seconds", JSON: "cooldown_seconds", Kind: "int"}}, Destructive: true,
			NeedsBody: true,
		},
		// Alerts page.
		dashVerb{Path: "obs alerts firings", Short: "List alert firings", Method: http.MethodGet, Route: "/api/obs/alerts/firings", Fields: []dashField{{Flag: "rule", JSON: "rule"}, {Flag: "limit", JSON: "limit", Kind: "int"}}},
		// Eval page.
		dashVerb{Path: "eval runs list", Short: "List eval runs", Method: http.MethodGet, Route: "/api/obs/eval/runs", Fields: []dashField{{Flag: "limit", JSON: "limit", Kind: "int"}}},
		dashVerb{Path: "eval runs show", Short: "Show one eval run", Method: http.MethodGet, Route: "/api/obs/eval/run/{id}", Args: []string{"id"}},
		dashVerb{
			Path: "eval dataset items", Short: "List a dataset's items (or one run's items with --run)", Method: http.MethodGet, Route: "/api/obs/eval/datasets/{id}/items", Args: []string{"id"},
			Fields: []dashField{{Flag: "version", JSON: "version", Kind: "int"}, {Flag: "run", JSON: "run", Kind: "int"}, {Flag: "limit", JSON: "limit", Kind: "int"}, {Flag: "cursor", JSON: "cursor"}},
		},
	)
}
