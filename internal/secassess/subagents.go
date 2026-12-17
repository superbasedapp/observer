package secassess

import (
	"errors"
	"fmt"
)

// Letting the agent use its own sub-agents (lane A7, step 2). It is a choice per
// run on a kind with Kind.SubAgents, off every time: a run does not inherit it
// from an earlier run or from a setting. With it on, the prompt gains ONE line in
// the request helper section (SubAgentsLine) and nothing else changes: the same
// budget, pace, lock and log (they live in the helper, which every sub-agent must
// use), the same guard and the same sandbox network rule. Whether sub-agents make
// the test better is not known: the benchmark that would show it has not been
// run. SubAgentsOffWhy and SubAgentsBetaWords are what the form says about that;
// the plan hands both to the form in the kind's JSON (sub_agents_off_why and
// sub_agents_beta), and so it does the sentence the person ticks
// (SubAgentsConfirmWords, sub_agents_confirm), so the words live here and
// nowhere else.

// SubAgentsLine is the one sentence the task gains when the developer ticked the
// choice. It stands in the REQUEST HELPER section, which is where the budget, the
// pace and the log are described.
const SubAgentsLine = "You may use your own sub-agents, but every one of them must send requests only with this same helper in the run directory, never a copy of it, so that the whole run shares one budget, one pace and one log."

// SubAgentsOffWhy is why the switch is off, in the words the form shows beside
// it: the benchmark that would show whether sub-agents help has not been run.
const SubAgentsOffWhy = "It is off because the benchmark that would show whether sub-agents help a penetration test has not been run yet."

// SubAgentsConfirmWords is the sentence the confirmation gains when the choice
// is ticked, so what the developer ticks says it. The form appends it to the
// confirmation of the addresses.
const SubAgentsConfirmWords = "The agent may use its own sub-agents, and each must send requests through the same request helper, so the run keeps one budget, one pace and one log."

// SubAgentsBetaWords is the one plain sentence next to the beta mark on the
// switch: what has not been tested yet.
const SubAgentsBetaWords = "No run with a real model has used this yet; it has only been checked with the scripted stand-in agent. Every safety rule, the one budget, the one pace and the one log apply to the sub-agents as they do to the agent."

// ReasonSubAgentsNotOffered is the sentence for CodeSubAgentsNotOffered.
const ReasonSubAgentsNotOffered = "This assessment has no switch for the agent's own sub-agents. Only the penetration test has one. Leave it off."

// ReasonSubAgentsNeedHelper is the sentence for CodeSubAgentsNeedHelper.
const ReasonSubAgentsNeedHelper = "Sub-agents need Observer's request helper, because it is what keeps one budget, one pace and one log for all of them, and the helper is not in use for this run. Turn the request helper on in the assessments settings, or leave sub-agents off."

// checkSubAgents is BuildPrompt's check of the sub-agents choice: only a kind that
// takes it, and only a run whose helper is in the task.
func checkSubAgents(k Kind, in PromptInput) error {
	switch {
	case !in.SubAgents:
		return nil
	case !k.SubAgents:
		return fmt.Errorf("secassess.BuildPrompt: %s has no sub-agents choice", k.ID)
	case !in.Helper:
		return errors.New("secassess.BuildPrompt: sub-agents need the request helper")
	}
	return nil
}

// subAgentsWords is how the confirmation, the run row and the exports say the
// choice, in one phrase: "the agent may use its own sub-agents (all through the
// same request helper)".
const subAgentsWords = "the agent may use its own sub-agents, all through the same request helper"

// SubAgentsPhrase is the phrase that says the choice was made, for a card, a
// run's details and an export; "" when it was not.
func SubAgentsPhrase(on bool) string {
	if !on {
		return ""
	}
	return subAgentsWords
}

// SubAgentsExportNote is the sentence a Markdown export carries for a run on
// which the developer let the agent use its own sub-agents.
const SubAgentsExportNote = "On this run the developer let the agent use its own sub-agents (a beta choice). Each had to send its requests through the same request helper, so the budget, the pace and the log are the run's own. Whether sub-agents make a test better has not been measured."
