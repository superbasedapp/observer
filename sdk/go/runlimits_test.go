package superbased

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"testing"
	"time"
)

// The W2-RUN cases of sdk/contract/ai-gateway-cases.json (_doc_runs sections
// 5 to 9) through RunHeaders, RunStartBody, UsageLimiter, ToolGuard and
// CountTokens, and the run control calls against a stub gateway.

type runCases struct {
	RunHeaders []struct {
		Name        string  `json:"name"`
		RunID       *string `json:"run_id"`
		ParentRunID *string `json:"parent_run_id"`
		Want        struct {
			Headers map[string]string `json:"headers"`
			Problem string            `json:"problem"`
		} `json:"want"`
	} `json:"run_headers"`
	RunStart []struct {
		Name        string          `json:"name"`
		Limits      json.RawMessage `json:"limits"`
		RunID       string          `json:"run_id"`
		ParentRunID *string         `json:"parent_run_id"`
		Service     string          `json:"service"`
		Want        struct {
			Body    map[string]any `json:"body"`
			Problem string         `json:"problem"`
		} `json:"want"`
	} `json:"run_start"`
	UsageLimits []struct {
		Name   string          `json:"name"`
		Limits json.RawMessage `json:"limits"`
		Ops    []struct {
			Op              string  `json:"op"`
			EstimatedTokens int64   `json:"estimated_tokens"`
			Tokens          int64   `json:"tokens"`
			USD             float64 `json:"usd"`
			Seconds         float64 `json:"seconds"`
		} `json:"ops"`
		Want struct {
			Outcomes []string `json:"outcomes"`
			Problem  string   `json:"problem"`
		} `json:"want"`
	} `json:"usage_limits"`
	ToolGuard []struct {
		Name  string     `json:"name"`
		Rules []ToolRule `json:"rules"`
		Calls []struct {
			Tool string         `json:"tool"`
			Args map[string]any `json:"args"`
		} `json:"calls"`
		Want struct {
			Decisions []map[string]any `json:"decisions"`
			Problem   string           `json:"problem"`
		} `json:"want"`
	} `json:"tool_guard"`
	TokenCount struct {
		Estimators []string `json:"estimators"`
		Classes    []struct {
			Name    string  `json:"name"`
			PerRune float64 `json:"per_rune"`
		} `json:"classes"`
		Ranges [][3]int32 `json:"ranges"`
		Cases  []struct {
			Name   string `json:"name"`
			Text   string `json:"text"`
			Bytes4 int64  `json:"bytes4"`
			Script int64  `json:"script"`
		} `json:"cases"`
	} `json:"token_count"`
}

func readRunCases(t *testing.T) runCases {
	t.Helper()
	var f runCases
	readContract(t, "ai-gateway-cases.json", &f)
	return f
}

func problemOf(err error) string {
	var p *RunProblemError
	if errors.As(err, &p) {
		return p.Problem
	}
	return ""
}

// asJSON is v as a decoded JSON value, for comparisons.
func asJSON(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRunHeadersContractCases(t *testing.T) {
	f := readRunCases(t)
	if len(f.RunHeaders) < 10 {
		t.Fatalf("only %d run_headers cases", len(f.RunHeaders))
	}
	for _, c := range f.RunHeaders {
		got, err := RunHeaders(c.RunID, c.ParentRunID)
		if c.Want.Problem != "" {
			if problemOf(err) != c.Want.Problem || got != nil || !errors.Is(err, ErrInvalidArgument) {
				t.Errorf("%s: want problem %s, got %v %v", c.Name, c.Want.Problem, got, err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, c.Want.Headers) {
			t.Errorf("%s: got %v %v, want %v", c.Name, got, err, c.Want.Headers)
		}
	}
}

func TestRunStartContractCases(t *testing.T) {
	f := readRunCases(t)
	if len(f.RunStart) < 5 {
		t.Fatalf("only %d run_start cases", len(f.RunStart))
	}
	for _, c := range f.RunStart {
		var body RunStart
		limits, err := ParseUsageLimits(c.Limits)
		if err == nil {
			body, err = RunStartBody(c.Service, c.RunID, str(c.ParentRunID), limits)
		}
		if c.Want.Problem != "" {
			if problemOf(err) != c.Want.Problem {
				t.Errorf("%s: want problem %s, got %v", c.Name, c.Want.Problem, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if got := asJSON(t, body); !reflect.DeepEqual(got, asJSON(t, c.Want.Body)) {
			t.Errorf("%s: got %v, want %v", c.Name, got, c.Want.Body)
		}
		// The limiter builds the same body.
		lim, err := NewUsageLimiter(limits, LimiterOptions{RunID: c.RunID, ParentRunID: str(c.ParentRunID)})
		if err != nil {
			t.Errorf("%s: limiter: %v", c.Name, err)
			continue
		}
		if b, err := lim.StartBody(c.Service); err != nil || !reflect.DeepEqual(asJSON(t, b), asJSON(t, c.Want.Body)) {
			t.Errorf("%s: limiter body %+v %v", c.Name, b, err)
		}
	}
}

// fakeClock is a clock the contract's advance ops move.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

func TestUsageLimitsContractCases(t *testing.T) {
	f := readRunCases(t)
	if len(f.UsageLimits) < 8 {
		t.Fatalf("only %d usage_limits cases", len(f.UsageLimits))
	}
	for _, c := range f.UsageLimits {
		clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
		limits, err := ParseUsageLimits(c.Limits)
		var lim *UsageLimiter
		if err == nil {
			lim, err = NewUsageLimiter(limits, LimiterOptions{Clock: clock.Now})
		}
		if c.Want.Problem != "" {
			if problemOf(err) != c.Want.Problem {
				t.Errorf("%s: want problem %s, got %v", c.Name, c.Want.Problem, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		var got []string
		outcome := func(err error) string {
			if err == nil {
				return "ok"
			}
			var ul *UsageLimitError
			if !errors.As(err, &ul) || !errors.Is(err, ErrUsageLimitExceeded) {
				t.Errorf("%s: %v is not a UsageLimitError", c.Name, err)
				return "?"
			}
			return ul.Limit
		}
		for _, op := range c.Ops {
			switch op.Op {
			case "request":
				got = append(got, outcome(lim.CheckRequest(op.EstimatedTokens)))
			case "record":
				lim.Record(op.Tokens, op.USD)
				got = append(got, "ok")
			case "tool_call":
				got = append(got, outcome(lim.CheckToolCall()))
			case "advance":
				clock.now = clock.now.Add(time.Duration(op.Seconds * float64(time.Second)))
				got = append(got, "ok")
			default:
				t.Fatalf("%s: unknown op %q", c.Name, op.Op)
			}
		}
		if !reflect.DeepEqual(got, c.Want.Outcomes) {
			t.Errorf("%s: got %v, want %v", c.Name, got, c.Want.Outcomes)
		}
	}
}

func TestUsageLimiterRunHeadersAndValidation(t *testing.T) {
	lim, err := NewUsageLimiter(UsageLimits{Iterations: Int64(3)}, LimiterOptions{RunID: "child", ParentRunID: "root"})
	if err != nil {
		t.Fatal(err)
	}
	if h := lim.Headers(); h[HeaderRunID] != "child" || h[HeaderParentRunID] != "root" || len(h) != 2 {
		t.Fatalf("headers %v", h)
	}
	if _, err := NewUsageLimiter(UsageLimits{}, LimiterOptions{ParentRunID: "root"}); problemOf(err) != RunProblemBadRunID {
		t.Fatalf("parent without run: %v", err)
	}
	if _, err := NewUsageLimiter(UsageLimits{USD: Float(math.Inf(1))}, LimiterOptions{}); problemOf(err) != RunProblemBadLimit {
		t.Fatalf("infinite usd: %v", err)
	}
	if _, err := NewUsageLimiter(UsageLimits{ToolCalls: Int64(0)}, LimiterOptions{}); problemOf(err) != RunProblemBadLimit {
		t.Fatalf("zero tool calls: %v", err)
	}
	if _, err := ParseUsageLimits([]byte(`{"iterations":"2"}`)); problemOf(err) != RunProblemBadLimit {
		t.Fatalf("a string limit: %v", err)
	}
}

func TestToolGuardContractCases(t *testing.T) {
	f := readRunCases(t)
	if len(f.ToolGuard) < 10 {
		t.Fatalf("only %d tool_guard cases", len(f.ToolGuard))
	}
	for _, c := range f.ToolGuard {
		g, err := NewToolGuard(c.Rules)
		if c.Want.Problem != "" {
			if problemOf(err) != c.Want.Problem || g != nil {
				t.Errorf("%s: want problem %s, got %v", c.Name, c.Want.Problem, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		for i, call := range c.Calls {
			d := g.Check(call.Tool, call.Args)
			got := map[string]any{"action": d.Action}
			switch d.Action {
			case ToolBlock, ToolDefer, ToolRetry:
				got["message"] = d.Message
			case ToolSubstitute:
				got["result"] = d.Result
			}
			if want := asJSON(t, c.Want.Decisions[i]); !reflect.DeepEqual(asJSON(t, got), want) {
				t.Errorf("%s: call %d: got %v, want %v", c.Name, i, got, want)
			}
		}
	}
}

func TestToolGuardRun(t *testing.T) {
	g, err := NewToolGuard([]ToolRule{
		{Tool: "weather", Action: ToolSubstitute, Result: json.RawMessage(`{"temp_c":21}`)},
		{Tool: "rm", Action: ToolBlock, Message: "no deleting"},
		{Tool: "email", Action: ToolDefer, Message: "confirm the send"},
		{Tool: "sql", Action: ToolRetry, Message: "add a LIMIT"},
		{Tool: "*", Action: ToolAllow},
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	fn := func() (any, error) { calls++; return "ran", nil }

	if out, err := g.Run("search", nil, fn); err != nil || out != "ran" || calls != 1 {
		t.Fatalf("allow: %v %v %d", out, err, calls)
	}
	if out, err := g.Run("weather", map[string]any{"city": "Lisbon"}, fn); err != nil || !reflect.DeepEqual(out, map[string]any{"temp_c": float64(21)}) || calls != 1 {
		t.Fatalf("substitute: %v %v %d", out, err, calls)
	}
	var blocked *ToolBlockedError
	if _, err := g.Run("rm", nil, fn); !errors.As(err, &blocked) || blocked.Message != "no deleting" || blocked.Tool != "rm" {
		t.Fatalf("block: %v", err)
	}
	var deferred *ToolDeferredError
	if _, err := g.Run("email", nil, fn); !errors.As(err, &deferred) || deferred.Message != "confirm the send" {
		t.Fatalf("defer: %v", err)
	}
	var retry *ToolRetryError
	if _, err := g.Run("sql", nil, fn); !errors.As(err, &retry) || retry.Message != "add a LIMIT" {
		t.Fatalf("retry: %v", err)
	}
	if _, err := g.Run("sql", nil, fn); !errors.As(err, &blocked) || blocked.Message != ToolRetryLimitMessage {
		t.Fatalf("retry limit: %v", err)
	}
	if calls != 1 {
		t.Fatalf("fn ran %d times", calls)
	}
}

func TestTokenCountContractCases(t *testing.T) {
	f := readRunCases(t)
	tc := f.TokenCount
	if len(tc.Cases) < 10 {
		t.Fatalf("only %d token_count cases", len(tc.Cases))
	}
	for _, c := range tc.Cases {
		if got := CountTokens(c.Text, EstimatorBytes4); got != c.Bytes4 {
			t.Errorf("%s: bytes4 %d, want %d", c.Name, got, c.Bytes4)
		}
		if got := CountTokens(c.Text, EstimatorScript); got != c.Script {
			t.Errorf("%s: script %d, want %d", c.Name, got, c.Script)
		}
		if got := CountRequestTokens([]byte(c.Text), EstimatorScript); got != c.Script {
			t.Errorf("%s: request script %d, want %d", c.Name, got, c.Script)
		}
		if got := CountTokens(c.Text, "nonsense"); got != c.Bytes4 {
			t.Errorf("%s: an unknown estimator is bytes4: %d", c.Name, got)
		}
	}
}

func TestTokenCountTableMatchesContract(t *testing.T) {
	tc := readRunCases(t).TokenCount
	if len(tc.Classes) != len(tokenClasses) || len(tc.Ranges) != len(tokenRanges) {
		t.Fatalf("table %d/%d, contract %d/%d: regenerate tokentable.go", len(tokenClasses), len(tokenRanges), len(tc.Classes), len(tc.Ranges))
	}
	for i, c := range tc.Classes {
		if tokenClasses[i].name != c.Name || tokenClasses[i].perRune != c.PerRune {
			t.Errorf("class %d: %+v, contract %+v", i, tokenClasses[i], c)
		}
	}
	for i, r := range tc.Ranges {
		if tokenRanges[i] != r {
			t.Errorf("range %d: %v, contract %v", i, tokenRanges[i], r)
		}
	}
}

func TestTokenCountInvalidUTF8(t *testing.T) {
	// Each invalid byte counts 1: 3 bad bytes + "ab" (0.6) = 3.6 -> 4.
	if got := CountRequestTokens([]byte{0xff, 0xfe, 0xed, 'a', 'b'}, EstimatorScript); got != 4 {
		t.Fatalf("got %d", got)
	}
}

func TestRunControlCalls(t *testing.T) {
	setup(t)
	st := onlineStub(t)
	view := map[string]any{
		"run_id": "child-1", "parent_run_id": "run-1", "service": "checkout-api", "depth": 1,
		"caps":       map[string]any{"requests": 20, "usd": 0.5, "tokens": nil, "wall_clock_seconds": 300},
		"used":       map[string]any{"requests": 2, "usd": 0.01, "tokens": 900},
		"held":       map[string]any{"usd": 0.002, "tokens": 120},
		"started_at": "2026-11-26T10:00:00Z", "deadline_at": "2026-11-26T10:05:00Z",
		"killed_at": nil, "kill_reason": "", "state": "open",
	}
	st.routeBody("POST", "/v1/sdk/runs", map[string]any{"run": view})
	st.routeBody("GET", "/v1/sdk/runs/child-1", map[string]any{"run": view})
	st.routeBody("POST", "/v1/sdk/runs/child-1/kill", map[string]any{"killed": []string{"child-1", "grandchild-1"}})

	lim, err := NewUsageLimiter(UsageLimits{Iterations: Int64(20), USD: Float(0.5), ToolCalls: Int64(9)}, LimiterOptions{RunID: "child-1", ParentRunID: "run-1"})
	if err != nil {
		t.Fatal(err)
	}
	start, err := lim.StartBody("checkout-api")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	got, err := StartRun(ctx, start)
	if err != nil {
		t.Fatal(err)
	}
	want := &RunView{
		RunID: "child-1", ParentRunID: "run-1", Service: "checkout-api", Depth: 1,
		Caps:      RunCaps{Requests: Int64(20), USD: Float(0.5), WallClockSeconds: Int64(300)},
		Used:      RunUsage{Requests: 2, USD: 0.01, Tokens: 900},
		Held:      RunHeld{USD: 0.002, Tokens: 120},
		StartedAt: "2026-11-26T10:00:00Z", DeadlineAt: "2026-11-26T10:05:00Z", State: RunStateOpen,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("start: %+v", got)
	}
	r := st.seen("/v1/sdk/runs")
	if len(r) != 1 || r[0].Method != "POST" || r[0].Headers.Get("Authorization") != "Bearer ik_1.s" || r[0].Headers.Get(apiVersionHeader) != "1" {
		t.Fatalf("start request %+v", r)
	}
	wantBody := map[string]any{"service": "checkout-api", "run_id": "child-1", "parent_run_id": "run-1", "caps": map[string]any{"requests": float64(20), "usd": 0.5}}
	if !reflect.DeepEqual(r[0].Body, wantBody) {
		t.Fatalf("start body %v", r[0].Body)
	}

	if got, err := GetRun(ctx, "checkout api", "child-1"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("get: %+v %v", got, err)
	}
	if r := st.seen("/v1/sdk/runs/child-1"); len(r) != 1 || r[0].Method != "GET" || r[0].Query != "service=checkout+api" || len(r[0].Raw) != 0 {
		t.Fatalf("get request %+v", r)
	}

	killed, err := KillRun(ctx, "checkout-api", "child-1", "runaway loop")
	if err != nil || !reflect.DeepEqual(killed, []string{"child-1", "grandchild-1"}) {
		t.Fatalf("kill: %v %v", killed, err)
	}
	if r := st.seen("/v1/sdk/runs/child-1/kill"); len(r) != 1 || r[0].Method != "POST" ||
		!reflect.DeepEqual(r[0].Body, map[string]any{"service": "checkout-api", "reason": "runaway loop"}) {
		t.Fatalf("kill request %+v", r)
	}

	// A refusal is a RunControlError carrying the control API's code.
	st.route("GET", "/v1/sdk/runs/gone", func(stubReq) (int, any, map[string]string) {
		return 404, map[string]any{"error": "run_not_found", "message": "no such run"}, nil
	})
	var rce *RunControlError
	if _, err := GetRun(ctx, "checkout-api", "gone"); !errors.As(err, &rce) || !errors.Is(err, ErrRunControl) || rce.Status != 404 || rce.Code != "run_not_found" {
		t.Fatalf("refusal: %v", err)
	}
	// Bad arguments never reach the network.
	before := len(st.seen(""))
	if _, err := GetRun(ctx, "", "x"); problemOf(err) != RunProblemBadService {
		t.Fatalf("no service: %v", err)
	}
	if _, err := KillRun(ctx, "svc", "a/b", ""); problemOf(err) != RunProblemBadRunID {
		t.Fatalf("bad id: %v", err)
	}
	if _, err := StartRun(ctx, RunStart{Service: "svc", RunID: "x", ParentRunID: "x"}); problemOf(err) != RunProblemBadRunID {
		t.Fatalf("own parent: %v", err)
	}
	if n := len(st.seen("")); n != before {
		t.Fatalf("%d requests after bad arguments", n-before)
	}
}

func TestRunControlNeedsTheOrganization(t *testing.T) {
	setup(t)
	memInit(t, Options{Destination: DestinationLocal, NodeURL: deadURL(t)})
	var rce *RunControlError
	if _, err := GetRun(context.Background(), "svc", "run-1"); !errors.As(err, &rce) || rce.Status != 0 {
		t.Fatalf("got %v", err)
	}
}
