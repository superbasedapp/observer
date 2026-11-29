package respcache

import (
	"context"
	"sync"
	"testing"
)

// TestEmbedderReceivesTheRequestKey is W3FXGP-3: the semantic tier hands the
// embedder the request's key id on Store and on Lookup, so the gateway's
// attempt policies (the workspace fence) decide the embeddings upstream for
// that key. Passing "" (the default workspace) on either path fails here.
func TestEmbedderReceivesTheRequestKey(t *testing.T) {
	var mu sync.Mutex
	var keys []string
	embed := func(_ context.Context, _, keyID, _ string, text string) ([]float32, error) {
		mu.Lock()
		keys = append(keys, keyID)
		mu.Unlock()
		return []float32{float32(len(text)%2) + 1, 1, 0}, nil
	}
	h := newHarness(t, semanticPolicy(), embed)
	stored := reqText("a stored question")
	stored.KeyID = "k-store"
	h.store1(stored, okOutcome(answer))
	mu.Lock()
	if len(keys) != 1 || keys[0] != "k-store" {
		mu.Unlock()
		t.Fatalf("Store embedded with keys %q, want [k-store]", keys)
	}
	mu.Unlock()
	asked := reqText("another, different question")
	asked.KeyID = "k-store"
	h.lookup(asked)
	mu.Lock()
	defer mu.Unlock()
	if len(keys) != 2 || keys[1] != "k-store" {
		t.Fatalf("Lookup embedded with keys %q, want a second call for k-store", keys)
	}
}
