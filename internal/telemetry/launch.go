package telemetry

import (
	"context"
	"fmt"

	"github.com/marmutapp/superbased-observer/internal/termcore"
)

// In-app launch tagging (telemetry plan Step 5.9, the giveaway foundation): a
// session launched from inside the app is one the dashboard's terminal host
// started (a terminal_run) and correlated to the observed session with at
// least termcore.MinLinkConfidence, the same bar the app uses before it
// attaches costs or status to a run. Only the closed tag ("in_app" /
// "external") leaves the machine; run ids, paths and commands never do.

const (
	launchInApp    = "in_app"
	launchExternal = "external"
)

// inAppSessions returns the set of session ids with an established in-app
// launch correlation.
func inAppSessions(ctx context.Context, tx DeriveTx) (map[string]bool, error) {
	ids, err := tx.InAppSessions(ctx, termcore.MinLinkConfidence)
	if err != nil {
		return nil, fmt.Errorf("telemetry: in-app sessions: %w", err)
	}
	out := make(map[string]bool, len(ids))
	for _, sid := range ids {
		out[sid] = true
	}
	return out, nil
}

func launchTag(inApp map[string]bool, sessionID string) string {
	if inApp[sessionID] {
		return launchInApp
	}
	return launchExternal
}
