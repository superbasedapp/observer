package sandboxremote

import "testing"

// TestPlanPullSkipsScratch: a tool's download and cache directories (Codex's
// ~/.codex/.tmp/plugins, node_modules) are not pulled; Gemini's tmp chats
// and Codex's sessions are.
func TestPlanPullSkipsScratch(t *testing.T) {
	roots := []string{"/home/u/.codex", "/home/u/.gemini"}
	listed := []BoxFile{
		{Path: "/home/u/.codex/sessions/2026/11/29/rollout-1.jsonl", Size: 10, Regular: true},
		{Path: "/home/u/.codex/.tmp/plugins/plugins/x/skills/a.md", Size: 10, Regular: true},
		{Path: "/home/u/.codex/.tmp/plugins/plugins/x/plugin.json", Size: 10, Regular: true},
		{Path: "/home/u/.codex/a/node_modules/p/package.json", Size: 10, Regular: true},
		{Path: "/home/u/.gemini/tmp/abc/chats/session-1.json", Size: 10, Regular: true},
	}
	items, skipped := PlanPull(roots, listed, PullLimits{})
	if len(items) != 2 || items[0].BoxPath != listed[0].Path || items[1].BoxPath != listed[4].Path {
		t.Fatalf("items %+v", items)
	}
	n := 0
	for _, s := range skipped {
		if s.Reason == SkipScratch {
			n++
		}
	}
	if n != 3 {
		t.Errorf("skipped %+v", skipped)
	}
}
