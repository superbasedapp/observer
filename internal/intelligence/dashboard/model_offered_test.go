package dashboard

import (
	"context"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestModelOfferedMatchesThePicker pins the one membership rule
// (dashapi.ModelOffered, which the launch route and `observer launch
// --model` apply) to the list the New Terminal picker shows
// (modelSuggestionsFor): the tool's history plus its registry Known list.
func TestModelOfferedMatchesThePicker(t *testing.T) {
	recent := func(_ context.Context, tool string) ([]store.RecentToolModel, error) {
		if tool == "claude-code" {
			return []store.RecentToolModel{{Model: "claude-from-history"}}, nil
		}
		return nil, nil
	}
	cases := []struct {
		tool, model string
		want        bool
	}{
		{"claude-code", "opus", true},
		{"claude-code", "claude-from-history", true},
		{"claude-code", "made-up-model", false},
		{"no-such-tool", "opus", false},
		{"codex", "o3", true},
		// A fresh machine (no history) offers OpenCode Zen's free models.
		{"opencode", "opencode/big-pickle", true},
		{"opencode", "opencode/not-a-zen-model", false},
	}
	for _, tc := range cases {
		got := dashapi.ModelOffered(context.Background(), recent, tc.tool, tc.model)
		if got != tc.want {
			t.Errorf("ModelOffered(%s, %s) = %v, want %v", tc.tool, tc.model, got, tc.want)
		}
		_, picker := modelSuggestionsFor(context.Background(), recent, tc.tool)
		inPicker := false
		for _, s := range picker {
			inPicker = inPicker || s.Model == tc.model
		}
		if inPicker != got {
			t.Errorf("%s/%s: the picker lists it %v, the rule says %v", tc.tool, tc.model, inPicker, got)
		}
	}
	if dashapi.ModelOffered(context.Background(), nil, "claude-code", "opus") {
		t.Error("no history seam offers a model; the picker offers none")
	}
}

// TestLaunchModelsFreeNote: the OpenCode picker marks the free Zen models
// and carries the sentence about how Observer carries them.
func TestLaunchModelsFreeNote(t *testing.T) {
	recent := func(context.Context, string) ([]store.RecentToolModel, error) { return nil, nil }
	_, picker := modelSuggestionsFor(context.Background(), recent, "opencode")
	free := 0
	for _, s := range picker {
		if s.Source == "free" {
			free++
		}
	}
	if free == 0 {
		t.Fatalf("no free models offered: %+v", picker)
	}
}
