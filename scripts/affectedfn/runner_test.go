package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secaffected"
)

// TestRunnerGoesOnPastABadAnswer: one answer that is not a verdict must not
// end the batch; the packet gets maxReviewTries tries and is then left for
// a person (no verdict, so decide still reads it as waiting). Only an
// endpoint failure stops the batch.
func TestRunnerGoesOnPastABadAnswer(t *testing.T) {
	const bad, good = "GHSA-1111-2222-3333", "GHSA-4444-5555-6666"
	var mu sync.Mutex
	hits := map[string]int{}
	failAll := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct{ Content string } `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		packet := req.Messages[0].Content
		mu.Lock()
		hits[packet]++
		fail := failAll
		mu.Unlock()
		if fail {
			http.Error(rw, "down", http.StatusInternalServerError)
			return
		}
		text := "I could not decide."
		if strings.Contains(packet, good) {
			v, _ := json.Marshal(secaffected.Verdict{Schema: secaffected.VerdictSchema, Packet: good + ".a", Reviewer: "a",
				Outcome: secaffected.OutcomeNoUsefulList, Reason: "application", Note: "a server"})
			text = string(v)
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"content": []map[string]string{{"type": "text", "text": text}},
			"usage":   map[string]int{"input_tokens": 10, "output_tokens": 5},
		})
	}))
	defer srv.Close()

	newWork := func() work {
		w := work(t.TempDir())
		if err := os.MkdirAll(w.packets("a"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{bad, good} {
			if err := os.WriteFile(w.packet(id, "a"), []byte(`{"id":"`+id+`.a"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return w
	}
	t.Setenv("AFFECTEDFN_TEST_KEY", "not-a-key")
	cfg := runnerConfig{Endpoint: srv.URL, Model: "m", KeyEnv: "AFFECTEDFN_TEST_KEY", Side: "a", Timeout: 5 * time.Second, client: srv.Client()}
	w := newWork()
	ctx := context.Background()

	res, err := runReview(ctx, w, cfg)
	if err != nil || res.Written != 1 || len(res.Failed) != 1 || res.Failed[0] != bad+".a" || len(res.Left) != 0 {
		t.Fatalf("first batch: %+v, %v", res, err)
	}
	if _, err := os.Stat(w.verdict(good, "a")); err != nil {
		t.Fatalf("the packet after the bad one got no verdict: %v", err)
	}
	if res, err = runReview(ctx, w, cfg); err != nil || len(res.Left) != 1 {
		t.Fatalf("second batch: %+v, %v", res, err)
	}
	if res, err = runReview(ctx, w, cfg); err != nil || len(res.Left) != 1 || res.Written != 0 {
		t.Fatalf("third batch: %+v, %v", res, err)
	}
	mu.Lock()
	n := hits[`{"id":"`+bad+`.a"}`]
	failAll = true
	clear(hits)
	mu.Unlock()
	if n != maxReviewTries {
		t.Errorf("the bad packet was sent %d times, want %d", n, maxReviewTries)
	}
	if _, err := os.Stat(w.verdict(bad, "a")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a packet left for a person has a verdict: %v", err)
	}

	// An endpoint failure stops the batch at the first packet.
	w2 := newWork()
	if _, err := runReview(ctx, w2, cfg); !errors.Is(err, errEndpoint) {
		t.Fatalf("endpoint failure: %v", err)
	}
	mu.Lock()
	sent := len(hits)
	mu.Unlock()
	if sent != 1 {
		t.Errorf("the batch went on after an endpoint failure: %d packets sent", sent)
	}
	if _, err := os.Stat(filepath.Join(string(w2), "verdicts")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a verdict was written on an endpoint failure")
	}
}
