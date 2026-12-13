package migrate

import "strconv"

// rename describes one deprecated key and where it goes. A nil `to`
// means the key is removed outright (no in-process analog). Both from
// and to are dotted TOML paths as segment slices.
type rename struct {
	from []string
	to   []string // nil ⇒ removal
	note string
}

// itemRemoval drops one string element from a TOML array of strings: a
// retired id a list key may still name. The array is edited in place
// (arrays.go); a list Apply cannot read as a plain array of strings
// Skips the run, like an unsafe scalar.
type itemRemoval struct {
	path  []string // the array key
	value string   // the element to drop
	note  string
	// selection lists the keys that together say whether the enclosing
	// block selects anything. The element stays when dropping it would
	// leave every one of them empty: an empty block is a different
	// posture from a block that names a retired id (step 7).
	selection [][]string
}

// step is one versioned batch of renames and array-item removals.
// Applying every step whose version is greater than the file's current
// config_version brings it up to LatestVersion(). Add a new rename or
// removal as a data row (a new step for a new version), never new
// control flow.
type step struct {
	version int
	renames []rename
	items   []itemRemoval
}

// steps is the ordered migration registry. Order within a step matters
// for precedence: when two legacy keys map to the same target and the
// target is absent, the FIRST listed wins (step 1: compression over
// intelligence). A later step that names a key an earlier step already
// dropped is a no-op for that key.
var steps = []step{
	{
		version: 1, // codegraph → codeintel (Phase 4 decommission)
		renames: []rename{
			{from: k("compression", "code_graph", "enabled"), to: k("codeintel", "enabled"), note: "renamed to codeintel.enabled"},
			{from: k("compression", "code_graph", "auto_index"), to: k("codeintel", "index", "on_start"), note: "renamed to codeintel.index.on_start"},
			{from: k("compression", "code_graph", "auto_install"), to: nil, note: "in-process index; no binary download"},
			{from: k("compression", "code_graph", "path"), to: nil, note: "no external graph.db"},
			{from: k("intelligence", "code_graph", "enabled"), to: k("codeintel", "enabled"), note: "renamed to codeintel.enabled"},
		},
	},
	{
		version: 2, // flat org_client.share obs_* → nested [org_client.share.obs] (plane-separation audit M1)
		renames: []rename{
			{from: k("org_client", "share", "obs_summary"), to: k("org_client", "share", "obs", "summary"), note: "renamed to org_client.share.obs.summary"},
			{from: k("org_client", "share", "obs_traces"), to: k("org_client", "share", "obs", "traces"), note: "renamed to org_client.share.obs.traces"},
			{from: k("org_client", "share", "obs_content"), to: k("org_client", "share", "obs", "content"), note: "renamed to org_client.share.obs.content"},
			{from: k("org_client", "share", "obs_eval_summary"), to: k("org_client", "share", "obs", "eval_summary"), note: "renamed to org_client.share.obs.eval_summary"},
		},
	},
	{
		version: 3, // codeintel.index.disk_budget_mb removed (corpus-archival P4)
		renames: []rename{
			// No target: the knob was never implemented, and the age-based
			// [codeintel].retention_days + [archive] pair replaces the job it
			// claimed to do. See migrateRemovedCodeIntelKeys for the reasoning
			// and docs/codeintel/configuration.md for the operator-facing note.
			{from: k("codeintel", "index", "disk_budget_mb"), to: nil, note: "never implemented; use codeintel.retention_days + [archive]"},
		},
	},
	{
		// Final removal of the legacy code-graph blocks (post-Agent-Access
		// backlog item 3, 2026-09-27). Step 1 moved their VALUES onto
		// [codeintel] for files that had never been migrated, but the
		// config structs still declared (and Default() seeded) both blocks,
		// so every full re-marshal (config.WriteToml: dashboard save,
		// `observer config set`) wrote them back into files already
		// stamped >= 1, where step 1 never re-runs. The structs and the
		// in-memory Load mapping are now gone (BurntSushi ignores the
		// orphan keys, so such a file still loads); this step strips the
		// leftovers durably. Removal only: a stamped file's [codeintel]
		// values are authoritative, and a full re-marshal always wrote
		// [codeintel] alongside the blocks.
		version: 4,
		renames: []rename{
			{from: k("compression", "code_graph", "enabled"), to: nil, note: "legacy block; codeintel.enabled is authoritative"},
			{from: k("compression", "code_graph", "auto_index"), to: nil, note: "legacy block; codeintel.index.on_start is authoritative"},
			{from: k("compression", "code_graph", "auto_install"), to: nil, note: "in-process index; no binary download"},
			{from: k("compression", "code_graph", "path"), to: nil, note: "no external graph.db"},
			{from: k("intelligence", "code_graph", "enabled"), to: nil, note: "legacy block; codeintel.enabled is authoritative"},
		},
	},
	{
		// Final removal of the flat [org_client.share] obs_* aliases
		// (post-Agent-Access backlog item 12, 2026-09-27) - the same leak
		// step 4 closed for the code-graph blocks. Step 2 moved their
		// VALUES onto [org_client.share.obs] for files that had never been
		// migrated, but the config struct still declared the four flat
		// fields, so every full re-marshal (config.WriteToml) wrote them
		// back into files already stamped >= 2, where step 2 never
		// re-runs. The fields and the in-memory Load mapping are now gone;
		// this step removes the leftovers durably.
		//
		// The rows keep step 2's rename shape rather than a bare removal
		// because Apply's target-wins rule makes that a strip in every
		// re-marshaled file (a full re-marshal always writes the nested
		// keys, so the flat source is dropped and the nested value stays
		// authoritative), while a flat key an operator hand-added to a
		// stamped file with no nested counterpart still lands on the
		// nested key - the value the loader honored until this release,
		// so the migration never silently turns a share tier off or on.
		version: 5,
		renames: []rename{
			{from: k("org_client", "share", "obs_summary"), to: k("org_client", "share", "obs", "summary"), note: "moved to org_client.share.obs.summary (flat alias removed)"},
			{from: k("org_client", "share", "obs_traces"), to: k("org_client", "share", "obs", "traces"), note: "moved to org_client.share.obs.traces (flat alias removed)"},
			{from: k("org_client", "share", "obs_content"), to: k("org_client", "share", "obs", "content"), note: "moved to org_client.share.obs.content (flat alias removed)"},
			{from: k("org_client", "share", "obs_eval_summary"), to: k("org_client", "share", "obs", "eval_summary"), note: "moved to org_client.share.obs.eval_summary (flat alias removed)"},
		},
	},
	{
		// The anonymous monthly totals (the opt-in aggregate rail) were
		// retired in v1.49.1 (decisions log L-476): `observer aggregate`,
		// the You page card and the [aggregate_share] struct are gone, so
		// the loader ignores the section (BurntSushi skips orphan keys, no
		// warning). Default() seeded endpoint, so every full re-marshal
		// wrote the whole section into the file even on a machine that
		// never opted in; this step strips it durably. Removal only: there
		// is no replacement key. The node-local aggregate_submissions and
		// aggregate_consent tables (migration 062) stay in the database.
		version: 6,
		renames: []rename{
			{from: k("aggregate_share", "enabled"), to: nil, note: "anonymous monthly totals retired in v1.49.1"},
			{from: k("aggregate_share", "endpoint"), to: nil, note: "anonymous monthly totals retired in v1.49.1"},
			{from: k("aggregate_share", "allow_custom_endpoint"), to: nil, note: "anonymous monthly totals retired in v1.49.1"},
		},
	},
	{
		// The same rail's component id, egress.aggregate-share, left the
		// catalog in v1.49.1 (internal/components retiredIDs). A
		// [components] block that still adds or removes it draws a doctor
		// warning at every start, so this step drops the id from both
		// lists (v1.49.2 D2-8). The id stays where it is the block's only
		// selection: dropping it would leave the block empty, the
		// unconfigured posture, and on an org-managed node only a
		// configured block lets the organization's opt-in modules run
		// (componentstate BlockSelects), so the strip would switch them
		// off at the next start. The id matches nothing either
		// way, so keeping it changes nothing that runs; doctor says it is
		// retired and why it is kept.
		version: 7,
		items: []itemRemoval{
			{path: k("components", "add"), value: "egress.aggregate-share", note: "component retired in v1.49.1", selection: componentsSelection},
			{path: k("components", "remove"), value: "egress.aggregate-share", note: "component retired in v1.49.1", selection: componentsSelection},
		},
	},
}

// componentsSelection is the [components] block's selection: the keys
// config.ComponentsConfig.Configured reads.
var componentsSelection = [][]string{
	k("components", "distro"),
	k("components", "add"),
	k("components", "remove"),
}

// hollowTables are the tables Apply drops once a removal leaves them with
// no keys, so a stripped file keeps no empty header. A data row per retired
// table, never new control flow.
var hollowTables = [][]string{
	k("compression", "code_graph"),
	k("intelligence", "code_graph"),
	k("aggregate_share"),
}

func k(segs ...string) []string { return segs }

// droppedTargetSet is the note of a rename whose target the file already
// set: the legacy key is dropped and the target stays as it was.
const droppedTargetSet = "dropped; the target was already set"

// configVersionPath is where the schema-version stamp lives.
var configVersionPath = k("observer", "config_version")

// Change records one applied edit for reporting.
type Change struct {
	From string // dotted source path (the array key for "remove-item")
	To   string // dotted target path; "" for a removal
	Kind string // "rename" | "remove" | "remove-item" | "stamp"
	Item string // the element dropped from the array at From ("remove-item" only)
	Note string
}

// Result is the outcome of Apply.
type Result struct {
	Text        string   // migrated text (== input when nothing changed / Skipped)
	Changes     []Change // applied edits (empty when Migrated is false)
	FromVersion int      // config_version read from the input (0 if absent)
	ToVersion   int      // config_version after migration
	Migrated    bool     // true iff ≥1 change was applied and Text differs
	Skipped     bool     // true iff a needed edit was unsafe; Text == input
	SkipReason  string
}

// RetiredKeys returns the dotted path of every key the registry renames
// or removes, deduplicated, in registry order. A retired key must never
// come back as a config struct field: a declared field is re-emitted by
// every full re-marshal (config.WriteToml) into files already stamped past
// the step that removed it, which is exactly the leak steps 4 and 5 close.
// tests/invariant pins that no config.Config TOML path is in this set.
func RetiredKeys() []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range steps {
		for _, rn := range s.renames {
			p := dottedPath(rn.from)
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// LatestVersion is the config_version a fully-migrated file carries.
func LatestVersion() int {
	max := 0
	for _, s := range steps {
		if s.version > max {
			max = s.version
		}
	}
	return max
}

// Apply migrates config.toml text. It reads the [observer]
// config_version (absent ⇒ 0), applies every registry step newer than
// that, and — only when ≥1 real edit is made — stamps config_version to
// LatestVersion(), or to one below the lowest step whose item removal the
// selection guard held (that step is not done yet). A pristine or
// already-current file is returned unchanged (Migrated=false). If any
// required edit cannot be performed by safe line surgery (a
// multiline/array/inline-table value where a scalar is renamed or
// removed, or a list an item removal cannot read as a plain array of
// strings), Apply makes NO change and returns Skipped=true — a migration
// never corrupts the file.
func Apply(text string) (Result, error) {
	doc := parseDocument(text)
	from := 0
	if v, ok := doc.readInt(configVersionPath); ok {
		from = v
	}
	latest := LatestVersion()
	res := Result{Text: text, FromVersion: from, ToVersion: from}
	if from >= latest {
		return res, nil
	}

	// Plan the edits against the ORIGINAL document so precedence and
	// target-existence are computed before any mutation.
	drop := map[int]bool{}
	type up struct {
		path []string
		rhs  string
	}
	var upserts []up
	var changes []Change
	satisfied := map[string]bool{} // target dotted paths already present or pending

	for _, m := range doc.metas {
		if m.kind == kKeyVal {
			satisfied[dottedPath(m.path)] = true
		}
	}

	for _, st := range steps {
		if st.version <= from {
			continue
		}
		for _, rn := range st.renames {
			idx := doc.findKey(rn.from)
			if idx < 0 || drop[idx] {
				continue // legacy key not present, or an earlier step already took it
			}
			// Every touched source line must be a single-line scalar,
			// else we can't safely delete/move it → Skip the whole run.
			if !scalarSafe(doc.metas[idx].rhs) {
				res.Skipped = true
				res.SkipReason = "unsafe value at " + dottedPath(rn.from) + " (multiline/array/inline-table); run `observer config migrate` manually"
				res.Text = text
				res.Changes = nil
				return res, nil
			}
			drop[idx] = true
			if rn.to == nil {
				changes = append(changes, Change{From: dottedPath(rn.from), Kind: "remove", Note: rn.note})
				continue
			}
			toKey := dottedPath(rn.to)
			if satisfied[toKey] {
				// Target already set (in file or by an earlier rename):
				// drop the legacy source, keep the target authoritative.
				changes = append(changes, Change{From: dottedPath(rn.from), To: toKey, Kind: "rename", Note: droppedTargetSet})
				continue
			}
			upserts = append(upserts, up{path: rn.to, rhs: doc.metas[idx].rhs})
			satisfied[toKey] = true
			changes = append(changes, Change{From: dottedPath(rn.from), To: toKey, Kind: "rename", Note: rn.note})
		}
	}

	planned := planItemRemovals(doc, from, drop)
	if planned.unsafeAt != "" {
		res.Skipped = true
		res.SkipReason = "unsafe value at " + planned.unsafeAt + " (not a plain array of strings); run `observer config migrate` manually"
		res.Text = text
		res.Changes = nil
		return res, nil
	}
	items := planned.plans
	changes = append(changes, planned.changes...)

	if len(drop) == 0 && len(upserts) == 0 && len(items) == 0 {
		// Nothing to do (no legacy keys present). Leave the file
		// untouched — pristine configs are never rewritten.
		return res, nil
	}

	// Execute: array edits first (they rewrite lines in place and add
	// whole emptied keys to drop, so every index is still the
	// original's), then deletions, then upserts (each into its table),
	// then clean up hollow legacy tables, then stamp the version.
	for _, it := range items {
		it.apply(doc, drop)
	}
	doc.removeIndices(drop)
	for _, u := range upserts {
		doc.upsertScalar(u.path, u.rhs)
	}
	for _, t := range hollowTables {
		doc.dropEmptyTable(t)
	}
	// A step the selection guard held is not done: stamp below it, so it
	// runs again at a later start, when the block may select something
	// else (v1.49.2 R3-N1). Every step finds its own legacy values, so the
	// steps above it that ran now are no-ops then.
	stamp := latest
	if planned.held > 0 {
		stamp = planned.held - 1
	}
	doc.upsertScalar(configVersionPath, strconv.Itoa(stamp))
	changes = append(changes, Change{From: dottedPath(configVersionPath), Kind: "stamp", Note: "config_version = " + strconv.Itoa(stamp)})

	res.Text = doc.render()
	res.Changes = changes
	res.ToVersion = stamp
	res.Migrated = res.Text != text
	return res, nil
}
