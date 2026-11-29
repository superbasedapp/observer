package admission

import (
	"strings"
	"testing"
)

// TestPublishProblem is review W1R-3's publish gate: the first fatal lint
// finding of a distributed, gateway-enforced body, nil for a clean one. An
// unknown criterion type, an unknown fail_mode, a judged criterion with no
// definition and a mask under the gateway are each refused; a body that
// does not decode is refused as it is by CompileBody.
func TestPublishProblem(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"clean", `{"mode":"enforce","criteria":[{"id":"t","type":"denied_topics","topics":["acme"],"decision":"deny"}]}`, ""},
		{"unknown type", `{"mode":"enforce","criteria":[{"id":"phi","type":"PII","decision":"deny"}]}`, `criterion "phi": unknown criterion type`},
		{"empty type", `{"mode":"enforce","criteria":[{"id":"x","decision":"deny"}]}`, "unknown criterion type"},
		{"unknown fail_mode", `{"mode":"enforce","criteria":[{"id":"t","type":"denied_topics","topics":["acme"],"decision":"deny","fail_mode":"sometimes"}]}`, "fail_mode"},
		{"judged with no definition", `{"mode":"enforce","criteria":[{"id":"c","type":"custom","decision":"deny"}]}`, "empty definition"},
		{"does not decode", `{"mode":`, "admission"},
	}
	if !RedactionApplied {
		cases = append(cases, struct{ name, body, want string }{"mask under the gateway", `{"mode":"enforce","criteria":[{"id":"p","type":"pii","action":"mask","decision":"flag"}]}`, "mask"})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := PublishProblem([]byte(c.body), 1<<20)
			if c.want == "" {
				if err != nil {
					t.Fatalf("PublishProblem = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("PublishProblem = %v, want an error naming %q", err, c.want)
			}
		})
	}
}
