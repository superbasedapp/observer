package planebadmission

import (
	"strings"
	"testing"
)

// TestPublishProblem: a planeb.admission body passes the inner admission
// body's publish lint (review W1R-3): an unknown criterion type inside it is
// refused, a clean one is not.
func TestPublishProblem(t *testing.T) {
	if err := PublishProblem([]byte(`{"admission":{"mode":"enforce","criteria":[{"id":"t","type":"denied_topics","topics":["acme"],"decision":"deny"}]}}`), 0); err != nil {
		t.Fatalf("clean body: %v", err)
	}
	err := PublishProblem([]byte(`{"admission":{"mode":"enforce","criteria":[{"id":"s","type":"secret","decision":"deny"}]},"node_lane":false}`), 0)
	if err == nil || !strings.Contains(err.Error(), "unknown criterion type") {
		t.Fatalf("unknown type: %v", err)
	}
	if err := PublishProblem([]byte(`{`), 0); err == nil {
		t.Fatal("a body that does not decode passed")
	}
}
