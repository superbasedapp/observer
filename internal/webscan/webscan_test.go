package webscan

import "testing"

// TestWebSourceScan pins the scanner on the three spellings it accepts and
// on what it must not accept.
func TestWebSourceScan(t *testing.T) {
	w := &Sources{files: map[string]string{
		"a.tsx": "x",
		"d.tsx": `setBusy("hold")`,
		"e.ts":  `import { QUEUES } from "./q"; act("skip")`,
		"q.ts":  `export const QUEUES = "/api/obs/work-queues"`,
		"c.ts":  `const HOLDS = "/api/sessions/holds"; const OTHER = "/api/sessions/holds/hXld"`,
		"b.ts":  `const BASE = "/api/obs/review-queues"; f(` + "`${BASE}/${id}/next`" + `)`,
	}, lits: map[string][]string{
		"a.tsx": {"/api/guard/policy", "/api/project/{}/cost", normWebPath("/api/org/obs/spans${qs ? ")},
		"b.ts":  {"/api/obs/review-queues", "{}/{}/next"},
		"c.ts":  {"/api/sessions/holds", "/api/sessions/holds/hXld"},
		"q.ts":  {"/api/obs/work-queues"},
	}}
	for _, c := range []struct {
		route string
		want  bool
	}{
		{"GET /api/guard/policy", true},
		{"/api/project/{id}/cost", true},
		{"GET /api/obs/review-queues/{id}/next", true},
		{"POST /api/obs/review-queues/{id}/items/{item}/skip", false}, // "items"/"skip" not spelled
		{"/api/guard/policy/backup", false},
		{"/api/project/{id}/quality", false},
		{"GET /api/org/obs/spans", true},              // a nested template in the query hole
		{"POST /api/sessions/holds/hold", false},      // "/hold" inside "/holds" is not the segment, and d.tsx's "hold" does not import c.ts
		{"POST /api/obs/work-queues/{id}/skip", true}, // e.ts imports q.ts and passes "skip"
	} {
		if got := len(w.Callers(c.route, "")) > 0; got != c.want {
			t.Errorf("callers(%q) = %v, want %v", c.route, got, c.want)
		}
	}
}
