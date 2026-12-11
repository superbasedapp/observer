package main

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
)

// envCentralBillingURL turns SandHold's central billing on (off while
// unset). The private client (internal/cloudserver/centralbilling, EnvURL)
// owns it; it is named here so a build without that client can refuse it.
const envCentralBillingURL = "SBCI_CENTRAL_BILLING_URL"

// centralBilling is how main reaches SandHold's central billing (T13 B1).
// centralbilling.go sets it at init. The public tree has no centralbilling.go
// (SandHold's billing API stays private, operator ruling 2026-12-07, so
// release.sh drops it), and there these defaults answer: unset is off, a set
// SBCI_CENTRAL_BILLING_URL is refused rather than silently ignored, and
// there is no `central-billing` verb.
var centralBilling = struct {
	// serve is the API's sign-up record sink (nil when off).
	serve func(getenv func(string) string, log *slog.Logger) (api.CentralBilling, error)
	// cmd is the operator's verbs.
	cmd func() *cobra.Command
}{
	serve: func(getenv func(string) string, _ *slog.Logger) (api.CentralBilling, error) {
		return nil, centralBillingNotBuilt(getenv)
	},
	cmd: func() *cobra.Command { return nil },
}

// centralBillingNotBuilt refuses SBCI_CENTRAL_BILLING_URL on a build without
// central billing. Unset, blank or "/" is off, as the client reads it.
func centralBillingNotBuilt(getenv func(string) string) error {
	if v := strings.TrimSuffix(strings.TrimSpace(getenv(envCentralBillingURL)), "/"); v != "" {
		return fmt.Errorf("observer-cloud: %s=%s needs central billing, which this build does not include", envCentralBillingURL, v)
	}
	return nil
}
