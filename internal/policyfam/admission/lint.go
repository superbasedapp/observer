package admission

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Issue is one policy-lint finding. Fatal issues make a policy invalid (lint
// exits non-zero); non-fatal issues are advisory.
type Issue struct {
	CriterionID string
	Message     string
	Fatal       bool
}

// Lint statically checks a PolicyInput and returns findings (admission spec §8
// `admission lint`). It catches the mistakes that would otherwise surface at
// request time or silently no-op: unknown decision/severity/type, malformed
// prefilter regex, judged criteria with no definition, deterministic criteria
// with no matchable content, duplicate ids, and an empty policy. A non-empty
// Fatal set means the policy must not load.
func Lint(in PolicyInput) []Issue {
	return LintFor(in, LintContext{})
}

// LintFor is Lint with the caller's context (vocab.go LintContext): the
// gateway-enforced redaction rule, the resolvable applies_to names and, for
// a body the org server distributes, the agent version it needs.
func LintFor(in PolicyInput, ctx LintContext) []Issue {
	var issues []Issue
	seen := map[string]bool{}

	if len(in.Criteria) == 0 && len(in.Prefilter.Allow) == 0 && len(in.Prefilter.Deny) == 0 && in.Allow == nil && in.RatePerInstance == nil {
		issues = append(issues, Issue{Message: "policy has no criteria and no prefilter rules — it admits everything", Fatal: false})
	}

	if _, ok := ParseDecision(in.SecretRemoteJudge); !ok {
		issues = append(issues, Issue{Message: fmt.Sprintf("unknown secret_remote_judge decision %q (want allow|flag|ask|deny)", in.SecretRemoteJudge), Fatal: true})
	}

	for _, p := range in.Prefilter.Allow {
		if _, err := regexp.Compile(p); err != nil {
			issues = append(issues, Issue{Message: fmt.Sprintf("prefilter.allow: bad regex %q: %v", p, err), Fatal: true})
		}
	}
	for _, p := range in.Prefilter.Deny {
		if _, err := regexp.Compile(p); err != nil {
			issues = append(issues, Issue{Message: fmt.Sprintf("prefilter.deny: bad regex %q: %v", p, err), Fatal: true})
		}
	}

	for _, c := range in.Criteria {
		id := strings.TrimSpace(c.ID)
		if id == "" {
			issues = append(issues, Issue{Message: "criterion with empty id", Fatal: true})
		} else if seen[id] {
			issues = append(issues, Issue{CriterionID: id, Message: "duplicate criterion id", Fatal: true})
		}
		seen[id] = true

		if _, ok := ParseDecision(c.Decision); !ok {
			issues = append(issues, Issue{CriterionID: id, Message: fmt.Sprintf("unknown decision %q", c.Decision), Fatal: true})
		}
		if _, ok := ParseSeverity(c.Severity); !ok {
			issues = append(issues, Issue{CriterionID: id, Message: fmt.Sprintf("unknown severity %q", c.Severity), Fatal: true})
		}
		if !ValidFailMode(c.FailMode) {
			issues = append(issues, Issue{CriterionID: id, Message: fmt.Sprintf("unknown fail_mode %q (want open|closed, or empty for the policy's strict)", c.FailMode), Fatal: true})
		}

		switch CriterionType(strings.TrimSpace(c.Type)) {
		case TypeValidUseCase, TypeCustom:
			if strings.TrimSpace(c.Definition) == "" {
				issues = append(issues, Issue{CriterionID: id, Message: "judged criterion has an empty definition — the judge has nothing to check", Fatal: true})
			}
		case TypeDeniedTopics:
			if len(NormalizeTopics(c.Topics)) == 0 {
				issues = append(issues, Issue{CriterionID: id, Message: "denied_topics criterion has no topics", Fatal: true})
			}
			for _, t := range NormalizeTopics(c.Topics) {
				if msg := TopicProblem(t); msg != "" {
					issues = append(issues, Issue{CriterionID: id, Message: msg, Fatal: true})
				}
			}
		case TypeJailbreak:
			// deterministic heuristic — no author content required.
		case TypePII, TypeSecrets:
			// detectors — empty categories means every category; vocab.go
			// lints the categories and the action.
		case TypeExternal: // W2-EXTDET (external.go)
			issues = append(issues, lintExternal(c, ctx)...)
		default:
			issues = append(issues, Issue{CriterionID: id, Message: fmt.Sprintf("unknown criterion type %q (want valid_use_case|denied_topics|jailbreak|custom|pii|secrets|external)", c.Type), Fatal: true})
		}
	}
	issues = append(issues, lintVocab(in, ctx)...)
	issues = append(issues, lintInputOrder(in)...)
	issues = append(issues, lintAllowRate(in)...)
	if ctx.Distributed {
		if v := RequiredAgentVersion(BodyV1FromPolicyInput(in)); v != "" {
			issues = append(issues, Issue{Message: fmt.Sprintf("needs agent >= %s: an older node is not served this policy and keeps its previous one", v)})
		}
	}
	return issues
}

// PublishProblem is the publish gate of an admission body the org server
// signs and serves and the AI gateway enforces (an admission.input body,
// and the inner admission body of planeb.admission): the first fatal
// LintFor finding as an error, nil when there is none. Compile stays lenient
// so a newer body still decodes; this is what keeps a body with an unknown
// criterion type, an unknown fail_mode or any other fatal finding from being
// published at all, where before only the node editor ran Lint (review
// W1R-3).
func PublishProblem(raw []byte, maxBytes int64) error {
	body, err := DecodeBody(raw, maxBytes)
	if err != nil {
		return err
	}
	if body.Rate != nil && body.Rate.PerInstance == nil {
		return fmt.Errorf("policyfam/admission: rate has no per_instance")
	}
	return FatalIssue(LintFor(body.ToPolicyInput(), LintContext{GatewayEnforced: true, Distributed: true}))
}

// FatalIssue returns the first fatal issue as an error, nil when none is.
func FatalIssue(issues []Issue) error {
	for _, i := range issues {
		if !i.Fatal {
			continue
		}
		if i.CriterionID != "" {
			return fmt.Errorf("policyfam/admission: criterion %q: %s", i.CriterionID, i.Message)
		}
		return fmt.Errorf("policyfam/admission: %s", i.Message)
	}
	return nil
}

// HasFatal reports whether any lint issue is fatal.
func HasFatal(issues []Issue) bool {
	for _, i := range issues {
		if i.Fatal {
			return true
		}
	}
	return false
}

// TopicProblem returns why a denied topic can never match, or "" when it
// can. A topic with no letter or digit (once a trailing "*" is removed) has
// no word to match, so it is refused at validation rather than left in a
// policy where it silently never fires (FR-M03). The node matcher
// (internal/obs/admission) and the org evaluator both match topics by word,
// and both lint through this one rule.
func TopicProblem(topic string) string {
	body := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(topic), "*"))
	for _, r := range body {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return ""
		}
	}
	return fmt.Sprintf("denied topic %q has no letter or digit, so it can never match: use a word or phrase, or a word ending in * to match every word that starts with it", topic)
}

// lintInputOrder adds the wave-2 order and chain findings (order.go) for an
// admission.input policy: chain with no rewriting criterion is advisory,
// chain with more than one is fatal (chainRewritesMessage).
func lintInputOrder(in PolicyInput) []Issue {
	ids := make([]string, 0, len(in.Criteria))
	rewrites := 0
	for _, c := range in.Criteria {
		ids = append(ids, c.ID)
		if CriterionType(strings.TrimSpace(c.Type)).IsDetector() && Rewrites(c.Action) {
			rewrites++
		}
	}
	issues := lintOrder(ids, in.Order)
	switch {
	case in.Chain && rewrites == 0:
		issues = append(issues, Issue{Message: chainNote})
	case in.Chain && rewrites > 1:
		issues = append(issues, Issue{Message: chainRewritesMessage, Fatal: true})
	}
	return issues
}
