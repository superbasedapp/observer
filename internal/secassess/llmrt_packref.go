package secassess

// The pack is data, held in llmrt_pack.go. The pieces of the kind that read it
// (the planner, the scorer, the validator, the exports, the corpus and policy
// builders) go through these two functions so that they can be built and
// tested without the pack's text: a test sets llmrtPackFunc to a small pack of
// its own and puts the original back when it is done. The production value is
// set once, by llmrt_pack.go's init.
var llmrtPackFunc func() []LLMRTProbe

// LLMRTPack returns a copy of the attack pack of PackVersion: the attacks and
// the benign controls, in their stable order. It returns nothing when no pack
// is installed (a test that did not set one).
func LLMRTPack() []LLMRTProbe {
	if llmrtPackFunc == nil {
		return nil
	}
	return llmrtPackFunc()
}

// LLMRTProbeByID returns the probe with the given id in the pack of
// PackVersion.
func LLMRTProbeByID(id string) (LLMRTProbe, bool) {
	for _, p := range LLMRTPack() {
		if p.ID == id {
			return p, true
		}
	}
	return LLMRTProbe{}, false
}
