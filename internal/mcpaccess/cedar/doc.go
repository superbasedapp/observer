// Package cedar exports the compiled Agent Access grants
// (internal/mcpaccess) as a Cedar policy set plus the Cedar schema the set
// is written against (gap row C4). It is a PURE, read-only rendering: it
// takes the same Spec the four mcpaccess compilers take, normalizes it with
// mcpaccess.Normalize (a lint error is returned unchanged) and renders
// byte-stable text. Nothing here evaluates a request; the policy decision
// point (internal/mcpgw/pdp) stays the authority and the export is for an
// operator who wants to read, diff or replay the policy in a Cedar engine.
//
// The rendering rule is NARROWER, NEVER WIDER: any request the exported
// set permits is one the PDP admits too. Where Cedar cannot say what a
// grant says, the policy refuses more than the PDP does, and Bundle.Notes
// says so:
//
//   - allow is a permit, deny a forbid (Cedar's forbid-overrides-permit is
//     the PDP's deny > allow).
//   - ask and judge have no Cedar effect. They render as a permit gated on
//     context.approved == true / context.judge_verdict == "allow", the
//     facts the PDP establishes (park and redeem; the judge call, fail
//     closed).
//   - The PDP decides by the ONE strongest matching grant and then applies
//     that grant's gate (approval, judge, argument predicates, session
//     taints). Cedar has no "strongest match", so every gated grant also
//     renders a companion "gate" forbid: when the grant matches and its gate
//     does not hold, the request is refused. A lower-precedence allow can
//     therefore never widen past an ask, a judge or a failed predicate. The
//     companion can also refuse a request whose winning grant would admit
//     it (a gate of a weaker grant fails): narrower, as the rule allows.
//   - An argument predicate Cedar cannot express (regex; size, as Cedar
//     has no length function) makes the permit unable to apply
//     (unless { true }) and the gate forbid refuse every request the grant
//     matches: fail closed, annotated @inexpressible.
//   - Context-gated subjects (team, project) follow the CEL compiler's
//     fail-closed rule: with no trusted context an allow never matches, a
//     deny / ask / judge always does; a vserver's declared project scope is
//     a constant per grant.
//   - The tools/call snapshot allowlist (R9.8) is the same per-member
//     disjunction the CEL compiler renders.
//   - A result scan acts on the result, not the decision: it is an
//     annotation and a note.
//
// The request invariants the CEL target requires (issuer, org, policy_gen
// floor, the exact single audience per vserver) render as forbid policies
// at the head of the set. Cedar's own default (no permit applies = deny) is
// the PDP's default deny.
//
// Arguments reach Cedar as Arg entities, one per argument path a policy
// names, listed in context.arguments; Schema documents their attributes.
package cedar
