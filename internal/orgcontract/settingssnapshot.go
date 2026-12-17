package orgcontract

import "sort"

// Node -> server SETTINGS SNAPSHOT (headless plan O2,
// docs/plans/headless-node-and-online-dashboard-parity-2026-12-14.md section
// 4.3, operator ruling L-490).
//
// It answers "how is this machine set?" for the owner of a headless machine
// and for an admin looking for drift, with closed values only: each entry is
// an allow-listed dotted config key (internal/settingsnap.Keys, plain-tier
// bools and closed-enum strings of the settings inventory) and its spelling
// ("true", "false", an enum member, or "other" for an out-of-vocabulary
// value). The values are the machine's EFFECTIVE config, as it loads now
// with the governance sidecar applied.
//
// WHAT IT DELIBERATELY DOES NOT CARRY: no path, no host, no URL, no free text,
// no number, no secret, no list and no map value. Those shapes are not on
// the allow-list, so they cannot be spelled. A key outside the list never
// leaves the machine.
//
// Like ComponentPostureRow it is envelope-level, composed by a store function
// seam (internal/store/settingssnapshot.go) so orgpush.go names no node table
// (there is none), and it ships in every share mode: it is configuration
// metadata, not content. An older server ignores the unknown key; an older
// node sends nothing, which the server shows as "not reported", never as
// defaults. The field set is pinned by
// tests/invariant/settings_snapshot_test.go.
type SettingsSnapshotRow struct {
	// Values maps an allow-listed dotted config key to its closed spelling.
	// A key the machine could not read is absent ("not reported").
	Values map[string]string `json:"values,omitempty"`
}

// NormalizeSettingsSnapshot returns r with every entry checked: an entry
// allowed refuses is dropped, and the map is bounded to maxEntries keys in
// sorted order. allowed is internal/settingsnap.ValueAllowed on both sides
// (the node composer and the server writer), so a key or a value outside the
// closed vocabulary can never be stored. A nil allowed drops every entry:
// there is no unchecked path.
func NormalizeSettingsSnapshot(r SettingsSnapshotRow, allowed func(key, value string) bool, maxEntries int) SettingsSnapshotRow {
	out := SettingsSnapshotRow{}
	if allowed == nil || len(r.Values) == 0 {
		return out
	}
	keys := make([]string, 0, len(r.Values))
	for k, v := range r.Values {
		if allowed(k, v) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if maxEntries > 0 && len(keys) > maxEntries {
		keys = keys[:maxEntries]
	}
	if len(keys) == 0 {
		return out
	}
	out.Values = make(map[string]string, len(keys))
	for _, k := range keys {
		out.Values[k] = r.Values[k]
	}
	return out
}
