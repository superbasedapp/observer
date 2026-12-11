package adapter

import (
	"context"
	"strings"
	"testing"
)

// plainAdapter implements Adapter only.
type plainAdapter struct{ calls int }

func (p *plainAdapter) Name() string         { return "plain" }
func (p *plainAdapter) WatchPaths() []string { return nil }
func (p *plainAdapter) IsSessionFile(path string) bool {
	p.calls++
	return strings.HasSuffix(path, ".x")
}

func (p *plainAdapter) ParseSessionFile(context.Context, string, int64) (ParseResult, error) {
	return ParseResult{}, nil
}

// matcherAdapter also implements SessionFileMatcher; nilMatcher makes it
// return no matcher.
type matcherAdapter struct {
	plainAdapter
	nilMatcher bool
	matched    int
}

func (m *matcherAdapter) SessionFileMatcher() func(string) bool {
	if m.nilMatcher {
		return nil
	}
	return func(path string) bool {
		m.matched++
		return strings.HasSuffix(path, ".x")
	}
}

// TestMatcherFor pins the rule the watcher's walks test files with: the
// adapter's own matcher when it offers one, IsSessionFile otherwise
// (including when the matcher it offers is nil).
func TestMatcherFor(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		a           Adapter
		wantMatcher bool
	}{
		{"no capability", &plainAdapter{}, false},
		{"matcher", &matcherAdapter{}, true},
		{"nil matcher", &matcherAdapter{nilMatcher: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := MatcherFor(tc.a)
			if !f("a.x") || f("a.y") {
				t.Fatal("predicate answers wrongly")
			}
			var direct, matched int
			switch a := tc.a.(type) {
			case *plainAdapter:
				direct = a.calls
			case *matcherAdapter:
				direct, matched = a.calls, a.matched
			}
			if tc.wantMatcher && (matched != 2 || direct != 0) {
				t.Errorf("matcher asked %d times and IsSessionFile %d times, want 2 and 0", matched, direct)
			}
			if !tc.wantMatcher && (matched != 0 || direct != 2) {
				t.Errorf("matcher asked %d times and IsSessionFile %d times, want 0 and 2", matched, direct)
			}
		})
	}
}
