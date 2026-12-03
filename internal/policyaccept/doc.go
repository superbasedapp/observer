// Package policyaccept decides, per policy family, whether a node accepts the
// signed policy its organization publishes for that family
// ([org_client.policy] accept_families and preauthorize_enforce, or their
// _module_ twins), asks its operator, or leaves the lists alone.
//
// It is pure (no SQL, HTTP, filesystem or fsnotify; imports_test.go pins
// that): the caller resolves the enrolment and the config at the boundary
// into ClassFacts and FamilyFacts, and acts on the Outcome through the one
// config writer (config.PatchFile).
//
// The decision is two ordered tables, each walked top-down with the first
// matching row deciding (CLAUDE.md #5):
//
//   - classRules turns the enrolment facts into a NodeClass. It branches on
//     tenancy and consent signals only, never on a tool or a vendor name. An
//     organization of one (a managed enrolment with an accepted managed
//     grant whose own SIGNED owner_managed statement re-verifies, and whose
//     organization has not since said otherwise) is ClassOwner: its admin
//     and its developer are the same person, so the policy it publishes is
//     the developer's own choice. The unsigned envelope copy of the fact can
//     only lower the class (POLICY-OWNER-1).
//   - familyRules turns one family's facts into an Action: accept the family
//     (with enforcement pre-authorized only where the verified grant's
//     authority governs it), ask the operator, or do nothing. A recorded
//     decline always wins, so a family declined once is never re-added; an
//     owner that was never told asks once before anything is accepted; and
//     a node that is not enrolled, or is enrolled as an individual, is never
//     changed (its lists are its operator's own).
//
// See docs/policy-families.md for the operator view and docs/security.md
// ledger row POLICY-OWNER-1 for the trust argument behind ClassOwner.
package policyaccept
