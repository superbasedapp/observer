package store

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// telemetry_user_internal_test.go is ported from observer_reporter's
// telemetry_user_test.go (T27) with the lane (fork step F006).

// TestUserQueriesAreScoped holds telemetry_user.go to its rule: the only
// query path is scopedTx (which binds the token hash and time as $1, $2 and
// refuses SQL without telemetry_view_scope($1, $2)), and every SQL text that
// reads a telemetry_ table filters by that scope.
func TestUserQueriesAreScoped(t *testing.T) {
	b, err := os.ReadFile("telemetry_user.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	// Direct database calls appear only inside the scopedTx helpers.
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`pool\.(Query|QueryRow|Exec|Begin)`),
		regexp.MustCompile(`\btx\.(Exec|Begin)`),
	} {
		if m := re.FindString(src); m != "" {
			t.Errorf("telemetry_user.go calls %s directly", m)
		}
	}
	if n := len(regexp.MustCompile(`q\.tx\.(Query|QueryRow)\(`).FindAllString(src, -1)); n != 2 {
		t.Errorf("q.tx.Query/QueryRow appear %d times, want 2 (scopedTx.query and scopedTx.scan)", n)
	}
	if n := len(regexp.MustCompile(`\btx\.(Query|QueryRow)\(`).FindAllString(src, -1)); n != 2 {
		t.Errorf("tx.Query/QueryRow appear %d times, want only the 2 inside scopedTx", n)
	}
	// Every SQL literal that reads a telemetry_ table names the scope.
	for _, lit := range regexp.MustCompile("(?s)`[^`]*`").FindAllString(src, -1) {
		if !strings.Contains(lit, "telemetry_") {
			continue
		}
		if !strings.Contains(lit, "telemetry_view_scope") && !strings.Contains(lit, "inScope(") && !strings.Contains(lit, "viewScopeCall") {
			// A fragment ending in `+inScope(...)+` is joined to the scope at
			// the call; check the literal is followed by it.
			i := strings.Index(src, lit)
			tail := src[i+len(lit) : min(len(src), i+len(lit)+40)]
			scopedWhere := strings.Contains(tail, "+where+") && strings.Contains(src, "where := `event_ts >= $3 AND event_ts < $4 AND ` + inScope(\"\")")
			if !strings.Contains(tail, "inScope(") && !strings.Contains(tail, "viewScopeCall") && !scopedWhere {
				t.Errorf("SQL without the view scope: %.120s", lit)
			}
		}
	}
}

// A scope that did not come from AuthViewToken has no hash: every user query
// refuses it before touching the database.
func TestUserQueriesRefuseAZeroScope(t *testing.T) {
	ctx := context.Background()
	f, _ := ParseOpsFilter("", "", "", time.Now())
	var zero ViewScope
	if _, err := (&Store{}).TelemetryUserOverview(ctx, zero, f, time.Now()); !errors.Is(err, errUnscoped) {
		t.Errorf("overview: %v", err)
	}
	if _, err := (&Store{}).TelemetryUserEvents(ctx, zero, f, "", 1, 10, time.Now()); !errors.Is(err, errUnscoped) {
		t.Errorf("events: %v", err)
	}
	q := scopedTx{sc: ViewScope{hash: strings.Repeat("a", 64)}}
	if _, err := q.args(`SELECT * FROM telemetry_events`, nil); !errors.Is(err, errUnscoped) {
		t.Errorf("unscoped SQL accepted: %v", err)
	}
}

func TestViewTokenShape(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		tok, err := NewViewToken()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(tok, ViewTokenPrefix) || len(tok) != len(ViewTokenPrefix)+52 || seen[tok] {
			t.Fatalf("token %q", tok)
		}
		seen[tok] = true
		n, ok := NormalizeViewToken("  " + strings.ToLower(tok) + "\n")
		if !ok || n != tok {
			t.Fatalf("normalize %q -> %q %v", tok, n, ok)
		}
		if len(ViewTokenID(tok)) != ViewTokenIDLen || ViewTokenID(tok) != HashViewToken(tok)[:ViewTokenIDLen] {
			t.Fatal("id")
		}
	}
	for _, bad := range []string{"", "sbv-", "sbl-0000", "sbv-" + strings.Repeat("U", 52), "sbv-" + strings.Repeat("A", 51)} {
		if _, ok := NormalizeViewToken(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}
