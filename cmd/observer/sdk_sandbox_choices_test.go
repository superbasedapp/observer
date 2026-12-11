//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
)

// TestSDKSandboxBackendChoices: the dashboard list names the backends the
// App sandbox limits group offers for [terminal.sandbox.apps].backend:
// exactly the registry rows that can hold app boxes, in registry order,
// each with its label and whether its driver is selected in this build.
func TestSDKSandboxBackendChoices(t *testing.T) {
	e := newSDKTestEnv(t)
	rec := e.raw("GET", "/api/sdk/apps", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Choices []sdkBackendChoice `json:"backend_choices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode the list: %v", err)
	}
	var want []string
	for _, id := range sandboxbackend.IDs() {
		if c, _ := sandboxbackend.Get(id); c.AppBoxes && c.Offered() {
			want = append(want, id)
		}
	}
	if len(want) == 0 {
		t.Fatal("no registry row holds app boxes; the check proves nothing")
	}
	if len(list.Choices) != len(want) {
		t.Fatalf("choices %+v, want the rows %v", list.Choices, want)
	}
	selected := map[string]bool{}
	for _, r := range sdkBackendRows(e.cfg) {
		selected[r.ID] = r.Selected
	}
	for i, c := range list.Choices {
		row, _ := sandboxbackend.Get(c.ID)
		if c.ID != want[i] || c.Label == "" || c.Label != row.Label {
			t.Errorf("choice %d = %+v, want %s labelled %q", i, c, want[i], row.Label)
		}
		if c.Selected != selected[c.ID] {
			t.Errorf("choice %s selected = %v, the backend pick says %v", c.ID, c.Selected, selected[c.ID])
		}
	}
}
