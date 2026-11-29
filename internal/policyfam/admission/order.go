package admission

import (
	"fmt"
	"strings"
)

// order.go is the criterion order and chaining vocabulary (wave 2, lane
// W2-GUARD-WIRE, gap row B15), shared by admission.input (BodyV1.Order,
// BodyV1.Chain) and admission.output (OutputBodyV1.Order,
// OutputBodyV1.Chain):
//
//   - order lists criterion ids in evaluation order. Absent keeps the order
//     the criteria are listed in. Criteria it does not name follow the named
//     ones, in listed order. Lint refuses an id no criterion has and an id
//     named twice.
//   - chain makes a later criterion read the payload as an earlier mask or
//     redact criterion left it. Without it every criterion reads the payload
//     as it arrived, and the rewrites of every criterion are applied
//     together.

// trimmedIDs returns ids with surrounding space removed; nil stays nil.
func trimmedIDs(ids []string) []string {
	if ids == nil {
		return nil
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strings.TrimSpace(id)
	}
	return out
}

// OrderedIndexes returns the evaluation order of criteria whose ids are ids:
// the indexes order names, in that order, then every other index in listed
// order. An order entry naming no criterion, or naming one already placed,
// is skipped (Lint refuses both at publish). With an empty order it returns
// 0..len(ids)-1.
func OrderedIndexes(ids []string, order []string) []int {
	out := make([]int, 0, len(ids))
	placed := make([]bool, len(ids))
	for _, want := range order {
		want = strings.TrimSpace(want)
		for i, id := range ids {
			if !placed[i] && strings.TrimSpace(id) == want {
				placed[i] = true
				out = append(out, i)
				break
			}
		}
	}
	for i := range ids {
		if !placed[i] {
			out = append(out, i)
		}
	}
	return out
}

// lintOrder checks an order list against the policy's criterion ids: an
// empty entry, an id no criterion has, and an id named twice are fatal.
func lintOrder(ids []string, order []string) []Issue {
	if len(order) == 0 {
		return nil
	}
	known := map[string]bool{}
	for _, id := range ids {
		known[strings.TrimSpace(id)] = true
	}
	var issues []Issue
	seen := map[string]bool{}
	for _, o := range order {
		id := strings.TrimSpace(o)
		switch {
		case id == "":
			issues = append(issues, Issue{Message: "order has an empty entry", Fatal: true})
		case !known[id]:
			issues = append(issues, Issue{CriterionID: id, Message: fmt.Sprintf("order names %q, which is not a criterion id of this policy", id), Fatal: true})
		case seen[id]:
			issues = append(issues, Issue{CriterionID: id, Message: fmt.Sprintf("order names %q twice", id), Fatal: true})
		}
		seen[id] = true
	}
	return issues
}

// chainNote is the advisory finding for chain on a policy with no mask or
// redact criterion: there is nothing for a later criterion to see.
const chainNote = "chain is on, but no criterion masks or redacts: it changes nothing"

// chainRewritesMessage is the fatal finding for chain on an admission.input
// policy with more than one mask or redact criterion (review W2M-65 F2, lead
// ruling L-237 (2)). Under chain a later rewriting criterion reads the text
// an earlier one rewrote, so its span offsets index that intermediate text,
// not the request as sent, and the AI gateway cannot place them on the body:
// every request both criteria match would be refused with
// admission_redaction_unavailable. It stays fatal until the engine maps a
// chained span back to the request's own offsets. One rewriting criterion
// under chain is fine: its offsets are the request's own. admission.output
// is not affected: its guard replaces a checked part whole, with no offsets.
const chainRewritesMessage = "chain with more than one mask or redact criterion is not supported yet: a later criterion's rewrite cannot be placed on the request as sent, so every request both match would be refused; keep one rewriting criterion, or turn chain off"
