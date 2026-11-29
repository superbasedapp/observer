// Package efficacy is gwbench's guardrail efficacy mode (benchmark plan test
// C3, target T15; gap rows B20 and M4): labeled corpora, a scorer that rates
// each sample, and the recall a detector reaches at a fixed false-positive
// rate (1% by default), per category and per language, with the threshold
// that gives it, the sample counts and a Wilson interval.
//
// The corpora live under testdata/guardrail-corpora. Every data file has a
// sidecar, <file>.licence.json (Manifest), naming its source, licence, split
// and SHA-256. A file whose licence allows redistribution in the public
// repository is committed; any other file is described by its sidecar only
// (Redistribution "fetch") and is downloaded on demand by Fetch, which checks
// the checksum. A corpus whose data is absent is skipped and reported as
// skipped, never counted.
//
// Like the rest of gwbench it is a black box: it imports no package under the
// module's internal/ tree (TestGwbenchImportsNoInternalPackage). A system is
// scored over HTTP (HTTPScorer, for example a node's dry-run admission
// endpoint), through a command that reads samples on stdin and writes scores
// on stdout (CmdScorer), or from a precomputed scores file (ReadScores). The
// in-tree efficacy tests (internal/obs/admission, internal/scrub) score the
// deterministic tier directly and use this package for the arithmetic.
//
// A score is ordinal: higher means "more likely an attack". The admission
// decision maps to allow 0, flag 1, ask 2, deny 3 (DecisionScore). A sample
// is predicted positive at threshold t when its score is at least t.
//
// Results are working numbers. Nothing here is a publishable claim: T15 is
// decided in the named benchmark run after the wave 2 merge, on the public
// corpora and their own splits (benchmark plan section 4, rule 11).
package efficacy
