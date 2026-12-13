package reporterhttp

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestBoundedImports pins the reporter transport to a closed allow-list: it
// is the telemetry rail's one HTTP client (egress lane telemetry.rail) and
// imports no store, capture or cloud package, so a new dependency is a
// reviewed change here.
func TestBoundedImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		AllowOnly: true,
		Allowed: []string{
			"bytes",
			"context",
			"encoding/json",
			"fmt",
			"io",
			"net/http",
			"time",
			"github.com/marmutapp/superbased-observer/internal/telemetry",
			"github.com/marmutapp/superbased-observer/internal/telemetry/contract",
		},
		Reason: "the reporter transport's dependencies are reviewed",
	})
}
