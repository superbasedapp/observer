package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// envCredits turns usage credits on (off by default).
const envCredits = "SBCI_CREDITS"

// usageCredits is how main reaches usage credits. credits.go sets it at init.
// The public tree has no credits.go (it imports the private billing service,
// so release.sh's import sweep drops it), and there these defaults answer:
// off is a no-op, any other SBCI_CREDITS value is refused rather than
// silently ignored, and there are no `credits` verbs.
var usageCredits = struct {
	// serve is the API's usage credits and its registered billing clients
	// (nil, nil when off).
	serve func(st *store.Store, base string, log *slog.Logger) (api.UsageCredits, map[string]ed25519.PublicKey, error)
	// worker starts the hourly month close.
	worker func(ctx context.Context, log *slog.Logger, st *store.Store) error
	// cmd is the operator's verbs.
	cmd func() *cobra.Command
}{
	serve: func(*store.Store, string, *slog.Logger) (api.UsageCredits, map[string]ed25519.PublicKey, error) {
		return nil, nil, creditsNotBuilt(os.Getenv)
	},
	worker: func(context.Context, *slog.Logger, *store.Store) error { return creditsNotBuilt(os.Getenv) },
	cmd:    func() *cobra.Command { return nil },
}

// creditsNotBuilt refuses SBCI_CREDITS on a build without usage credits.
func creditsNotBuilt(getenv func(string) string) error {
	if v := strings.TrimSpace(getenv(envCredits)); v != "" && v != "off" {
		return fmt.Errorf("observer-cloud: %s=%s needs usage credits, which this build does not include", envCredits, v)
	}
	return nil
}
