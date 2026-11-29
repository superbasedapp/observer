package judgeclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/scrub"
)

// TestOversizeRequestIsNotSilentlyTruncated (judgeclient half, ADM-JUDGE-1):
// a prompt over the remote cap is refused with ErrJudgePromptTooLarge and is
// never sent, cut or otherwise; one at the cap is sent whole. The admission
// half (the engine windows the content so every window reaches the judge) is
// internal/obs/admission's test of the same name.
func TestOversizeRequestIsNotSilentlyTruncated(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer srv.Close()

	const limit = 1024
	j := New(srv.URL, "cred").WithEgressScrub(scrub.New().String, limit)
	if j.PromptLimit() != limit {
		t.Fatalf("PromptLimit = %d, want %d", j.PromptLimit(), limit)
	}
	over := strings.Repeat("a", limit) + "TAIL-PAYLOAD"
	_, err := j.Complete(context.Background(), "m", over)
	if !errors.Is(err, ErrJudgePromptTooLarge) {
		t.Fatalf("over-limit Complete err = %v, want ErrJudgePromptTooLarge", err)
	}
	var tl interface{ JudgePromptTooLarge() bool }
	if !errors.As(err, &tl) || !tl.JudgePromptTooLarge() {
		t.Error("the error does not carry the JudgePromptTooLarge capability")
	}
	_, err = j.CompleteTurn(context.Background(), "m", TurnRequest{Rubric: "r", Content: over})
	if !errors.Is(err, ErrJudgePromptTooLarge) {
		t.Fatalf("over-limit CompleteTurn err = %v, want ErrJudgePromptTooLarge", err)
	}
	mu.Lock()
	n := len(bodies)
	mu.Unlock()
	if n != 0 {
		t.Fatalf("%d over-limit requests were sent upstream", n)
	}

	at := strings.Repeat("b", limit-20) + "TAIL-PAYLOAD"
	if _, err := j.Complete(context.Background(), "m", at); err != nil {
		t.Fatalf("at-limit Complete: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 || !strings.Contains(bodies[0], "TAIL-PAYLOAD") || strings.Contains(bodies[0], "[truncated]") {
		t.Fatalf("the at-limit prompt was not sent whole: %v", bodies)
	}
}

// TestJudgeSchemaSetWhereSupported: a structured turn sends the verdict
// schema as response_format json_schema with the content alone in the user
// message; a 4xx naming response_format retries ONCE without it, counts the
// fallback, and later turns skip the schema.
func TestJudgeSchemaSetWhereSupported(t *testing.T) {
	const schema = `{"type":"object","additionalProperties":false,"required":["verdicts"],"properties":{"verdicts":{"type":"array"}}}`
	turn := TurnRequest{System: "role", Rubric: "RUBRIC-TEXT", Content: "CONTENT-TEXT", Schema: []byte(schema)}

	t.Run("schema sent, content in its own message", func(t *testing.T) {
		var body []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ = io.ReadAll(r.Body)
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
		}))
		defer srv.Close()
		if _, err := New(srv.URL, "cred").CompleteTurn(context.Background(), "m", turn); err != nil {
			t.Fatalf("CompleteTurn: %v", err)
		}
		m := decodeJudgeBody(t, body)
		rf, _ := m["response_format"].(map[string]any)
		if rf["type"] != "json_schema" {
			t.Fatalf("response_format = %v, want json_schema", m["response_format"])
		}
		js, _ := rf["json_schema"].(map[string]any)
		if js["name"] != judgeSchemaName || js["schema"] == nil {
			t.Errorf("json_schema = %v", js)
		}
		msgs, _ := m["messages"].([]any)
		if len(msgs) != 2 {
			t.Fatalf("messages = %v, want system + one user message", msgs)
		}
		sys, _ := msgs[0].(map[string]any)
		user, _ := msgs[1].(map[string]any)
		if sys["role"] != "system" || !strings.Contains(sys["content"].(string), "RUBRIC-TEXT") || strings.Contains(sys["content"].(string), "CONTENT-TEXT") {
			t.Errorf("system message = %v", sys)
		}
		if user["role"] != "user" || user["content"] != "CONTENT-TEXT" {
			t.Errorf("user message = %v, want the content alone", user)
		}
	})

	t.Run("4xx naming response_format retries once without it", func(t *testing.T) {
		var mu sync.Mutex
		var withSchema, without int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			defer mu.Unlock()
			if strings.Contains(string(b), "response_format") {
				withSchema++
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"response_format json_schema is not supported by this model"}}`))
				return
			}
			without++
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
		}))
		defer srv.Close()
		before := SchemaFallbackCount()
		c := New(srv.URL, "cred")
		out, err := c.CompleteTurn(context.Background(), "m", turn)
		if err != nil || out != "ok" {
			t.Fatalf("CompleteTurn = %q, %v; want ok after the fallback", out, err)
		}
		if withSchema != 1 || without != 1 {
			t.Errorf("requests with schema=%d without=%d, want 1 and 1", withSchema, without)
		}
		if SchemaFallbackCount()-before != 1 {
			t.Errorf("fallback counter moved by %d, want 1", SchemaFallbackCount()-before)
		}
		// The endpoint is remembered: the next turn goes straight without it.
		if _, err := c.CompleteTurn(context.Background(), "m", turn); err != nil {
			t.Fatalf("second CompleteTurn: %v", err)
		}
		if withSchema != 1 || without != 2 {
			t.Errorf("after a remembered fallback: with=%d without=%d, want 1 and 2", withSchema, without)
		}
	})

	t.Run("other 4xx is not retried", func(t *testing.T) {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"bad key"}}`))
		}))
		defer srv.Close()
		_, err := New(srv.URL, "cred").CompleteTurn(context.Background(), "m", turn)
		var ue *UpstreamError
		if !errors.As(err, &ue) || ue.StatusCode != http.StatusUnauthorized {
			t.Fatalf("err = %v, want the 401", err)
		}
		if calls != 1 {
			t.Errorf("calls = %d, want 1 (no schema fallback on an unrelated 4xx)", calls)
		}
	})
}
