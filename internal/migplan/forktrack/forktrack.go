// Package forktrack is the fork-owned migration track: the schema steps that
// Rahul Raj's fork (merged in v1.49.1) adds to a store, kept out of
// upstream's numbered lineage.
//
// Why a second track. Upstream (marmutapp/superbased-observer) owns the
// numbered lineages and reserves no numbers for the fork. Five times a sync
// found upstream shipping different steps under the numbers the fork had
// used, and each time the fork renumbered and added a lineage generation
// (forklineage.go in every runner) to repair the stores that ran the old
// numbers. The fork now keeps its steps in a directory of its own per store,
// numbered F001, F002, ... and recorded under its own ledger keys, so
// upstream's lineage, version record, pin tests and contiguity rules only
// ever see upstream's steps and upstream's next 262 (or 0579, or 393)
// applies normally.
//
// The contract every runner keeps:
//
//   - The fork track runs after upstream's track, in the same migrate run,
//     on every store this build opens. Its records are schema_meta keys
//     "fork_migration:<n>" (KeyPrefix) on the node and org stores, which
//     upstream's ledger parser ignores, and a table of its own where the
//     store has no key/value ledger (the hosted cloud service).
//   - It keeps no version record: a store's 'version' stays upstream's
//     number, so a plain upstream binary never sees a version above its
//     lineage.
//   - A fork step is written to be idempotent against any upstream head
//     (IF NOT EXISTS, guarded ALTERs, a declared tolerance), because it runs
//     after whatever upstream steps a store holds and may run again on a
//     store an older fork build migrated under upstream numbers.
//   - The numbering is contiguous from 1 and a step's file never changes
//     once a store ran it (the released-step rule, applied to the fork).
//
// The one-time transition (Transition) moves the fork steps a store already
// ran under upstream numbers into this track: their upstream per-step
// records are deleted, the same steps are recorded here, and the version
// record goes back to the last upstream step when it still sits inside the
// moved range. Nothing runs again and nothing is skipped.
//
// The package is pure apart from reading a step directory: the runners own
// SQL and transactions.
package forktrack

import (
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Ledger keys a runner keeps in schema_meta.
const (
	// KeyPrefix prefixes a fork step's record key, e.g. "fork_migration:1".
	// It does not start with migplan.StepKeyPrefix ("migration:"), so
	// upstream's ledger parser never reads it.
	KeyPrefix = "fork_migration:"
	// TransitionKey records that the transition moved fork steps out of
	// upstream's lineage on this store; its value names the moves.
	TransitionKey = "fork_migration_transition"
	// LikePattern selects every fork-track key in a LIKE query. "_" is a
	// LIKE wildcard, so callers still filter the rows with ParseKey.
	LikePattern = "fork_migration%"
)

// Record values, the same vocabulary as upstream's per-step ledger.
const (
	RecordApplied = "applied"
	RecordAdopted = "adopted"
)

// Key returns the ledger key of fork step n.
func Key(n int) string { return KeyPrefix + strconv.Itoa(n) }

// ParseKey returns the step number of a fork-track record key.
func ParseKey(key string) (int, bool) {
	rest, ok := strings.CutPrefix(key, KeyPrefix)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n <= 0 || strconv.Itoa(n) != rest {
		return 0, false
	}
	return n, true
}

// Step is one fork-track migration file.
type Step struct {
	Number int
	File   string
}

var stepFile = regexp.MustCompile(`^F([0-9]{3})_[a-z0-9_]+\.sql$`)

// Steps lists the fork track held in fsys (the *.sql files at its root),
// ascending. Every file must be named F<NNN>_<name>.sql and the numbers must
// run from 1 without a gap or a repeat.
func Steps(fsys fs.FS) ([]Step, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("forktrack.Steps: %w", err)
	}
	var out []Step
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		m := stepFile.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("forktrack.Steps: %q is not named F<NNN>_<name>.sql", e.Name())
		}
		n, _ := strconv.Atoi(m[1])
		out = append(out, Step{Number: n, File: e.Name()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	for i, s := range out {
		if s.Number != i+1 {
			return nil, fmt.Errorf("forktrack.Steps: %s breaks the numbering: want F%03d (contiguous from F001)", s.File, i+1)
		}
	}
	return out, nil
}

// Records parses schema_meta rows into the fork track's records, keyed by
// step number. Keys that are not fork-step records are ignored; a malformed
// value under a fork-step key is an error.
func Records(rows map[string]string) (map[int]string, error) {
	out := map[int]string{}
	for k, v := range rows {
		n, ok := ParseKey(k)
		if !ok {
			continue
		}
		if v != RecordApplied && v != RecordAdopted {
			return nil, fmt.Errorf("forktrack.Records: invalid record %q=%q", k, v)
		}
		out[n] = v
	}
	return out, nil
}

// Pending returns the steps that have no record, ascending. A record for a
// number this build does not embed (a newer fork build ran it) is ignored.
func Pending(steps []Step, records map[int]string) []Step {
	var out []Step
	for _, s := range steps {
		if _, ok := records[s.Number]; !ok {
			out = append(out, s)
		}
	}
	return out
}

// Move is one fork step a pre-track build ran under an upstream number.
type Move struct {
	From int // the upstream-lineage number the old build recorded
	To   int // the fork-track step it is now
}

// Transition is the one-time move of a store's fork steps out of upstream's
// lineage. It applies only to a store that holds no fork-track record yet
// (Started) and whose fork-only object the runner probed present: the
// runner checks both, Plan decides the ledger writes.
type Transition struct {
	// Base is the last upstream step below the moved range: the version
	// record goes back to it when it sits inside the range.
	Base int
	// Moves lists the fork steps the last pre-track builds recorded, in
	// ascending From order.
	Moves []Move
}

// UpstreamStep is an upstream step that took a number the fork's pre-track
// builds once recorded (a Transition move's From, or an old renumber
// generation's next), with the object that step creates. No fork build ever
// created that object, so a store that holds it ran upstream's own step
// there: the record at that number is upstream's, not the fork's (planner
// bug of 2026-12-02: upstream 1.45's 262_cloud_relay_state read as the
// fork's 262 re-ran a plain CREATE TABLE). Column "" probes the table alone.
type UpstreamStep struct {
	Number int
	Table  string
	Column string
}

// Without returns t minus the moves whose From upstream ran itself
// (ranUpstream[From]): those records are upstream's steps and stay where
// they are.
func (t Transition) Without(ranUpstream map[int]bool) Transition {
	out := Transition{Base: t.Base}
	for _, mv := range t.Moves {
		if !ranUpstream[mv.From] {
			out.Moves = append(out.Moves, mv)
		}
	}
	return out
}

// Max returns the highest upstream number the transition moves.
func (t Transition) Max() int {
	m := t.Base
	for _, mv := range t.Moves {
		m = max(m, mv.From)
	}
	return m
}

// Describe is the TransitionKey value: "262->F001,263->F002".
func (t Transition) Describe(moved []Move) string {
	parts := make([]string, 0, len(moved))
	for _, mv := range moved {
		parts = append(parts, fmt.Sprintf("%d->F%03d", mv.From, mv.To))
	}
	return strings.Join(parts, ",")
}

// TransitionPlan is the ledger change a runner writes in the same
// transaction as the rest of its bookkeeping.
type TransitionPlan struct {
	// Moved lists the moves whose upstream record exists: delete
	// migration:<From>, record fork_migration:<To> with Records[To].
	Moved   []Move
	Records map[int]string
	// Version is the version record to store when WriteVersion is set.
	Version      int
	WriteVersion bool
}

// Plan decides the transition for a store whose version record is version
// and whose upstream per-step records are steps. A store with none of the
// moved records plans nothing.
//
// The version record is rewound to Base only when it lies in (Base, Max]: a
// record above the highest remaining step record would read as "a pre-ledger
// runner advanced the version record" (migplan's horizon rule) and adopt
// upstream's own steps in the range instead of running them. A version
// record above Max means a plain upstream binary already ran later steps; it
// stays, and upstream's steps at the moved numbers run late because they now
// have no record.
func (t Transition) Plan(version int, steps map[int]string) TransitionPlan {
	p := TransitionPlan{Records: map[int]string{}}
	for _, mv := range t.Moves {
		rec, ok := steps[mv.From]
		if !ok {
			continue
		}
		p.Moved = append(p.Moved, mv)
		p.Records[mv.To] = rec
	}
	if len(p.Moved) > 0 && version > t.Base && version <= t.Max() {
		p.Version, p.WriteVersion = t.Base, true
	}
	return p
}
