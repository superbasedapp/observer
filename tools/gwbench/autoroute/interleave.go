package autoroute

// Order is the arm order for one repeat (1-based): the arms rotated left by
// repeat-1. Over len(arms) repeats every arm runs once in every position, so
// no arm always runs first or last (the interleave of benchmark plan section
// 6: "is A faster than B on this box today", with A and B back to back).
func Order(arms []string, repeat int) []string {
	n := len(arms)
	if n == 0 {
		return nil
	}
	k := (repeat - 1) % n
	if k < 0 {
		k += n
	}
	out := make([]string, 0, n)
	out = append(out, arms[k:]...)
	return append(out, arms[:k]...)
}

// Step is one (repeat, arm) run.
type Step struct {
	Repeat int    `json:"repeat"`
	Arm    string `json:"arm"`
}

// Plan lists every step of repeats rounds in run order: round r runs every
// arm once, in Order(arms, r).
func Plan(arms []string, repeats int) []Step {
	var out []Step
	for r := 1; r <= repeats; r++ {
		for _, a := range Order(arms, r) {
			out = append(out, Step{Repeat: r, Arm: a})
		}
	}
	return out
}

// Alternate is the request-by-request arm sequence of one repeat with
// perArm requests per arm: the repeat's Order, cycled. A request through
// one arm is always followed by one through the next, so a drift on the box
// lands on every arm alike.
func Alternate(arms []string, perArm, repeat int) []string {
	o := Order(arms, repeat)
	out := make([]string, 0, perArm*len(o))
	for i := 0; i < perArm; i++ {
		out = append(out, o...)
	}
	return out
}
