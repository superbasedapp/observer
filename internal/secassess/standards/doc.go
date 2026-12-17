// Package standards holds the published standards the security assessments
// module shows next to its results, as pinned data: the two editions of the
// OWASP Top 10 for LLM Applications (ids and names copied from OWASP's own
// repository), the 16 MITRE ATT&CK and 10 MITRE ATLAS techniques the module
// lists with Observer's own one-line names, and the two mapping tables that
// connect a penetration test category or a red team technique to them.
//
// It is data and string work only (CLAUDE.md module rule 1, pinned by
// imports_test.go): no database, network, subprocess or filesystem access. The
// licence texts and the small extract of the pinned MITRE releases are embedded
// so the module ships the copyright line and licence beside the ids it uses.
//
// Three rules the rest of the module relies on:
//
//   - An OWASP LLM id is always shown with its year ("LLM01:2026"). A run
//     records the edition it was made under; a run recorded before the field
//     existed reads as the 2025 edition (DefaultLLMEdition).
//   - Observer writes its own technique names. MITRE's data is read only to
//     check that a pinned id exists and is not revoked or deprecated
//     (TestMITREExtractHoldsEveryPinnedID).
//   - "MITRE ATT&CK®" is written on first use in a surface, never in a feature
//     name, and nothing here says or implies endorsement by MITRE or OWASP.
package standards
