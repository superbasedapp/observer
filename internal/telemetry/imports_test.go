package telemetry

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestBoundedImports pins the collector to a closed allow-list. It is pure
// (TEL-S9): it reads and writes the node's database only through its Store
// seam (implemented by internal/store), holds no HTTP client (the reporter
// transport is internal/telemetry/reporterhttp), and imports no capture,
// store or cloud package, so database/sql and net/http are absent here and a
// new dependency is a reviewed change.
func TestBoundedImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		AllowOnly: true,
		Allowed: []string{
			"bytes",
			"compress/gzip",
			"context",
			"crypto/hmac", // the prompt_cycle turn_id under the install's turn key (v1.49.2 S5)
			"crypto/rand",
			"crypto/sha256",
			"encoding/hex",
			"encoding/json",
			"errors",
			"fmt",
			"math",
			"os",
			"regexp",
			"runtime",
			"sort",
			"strconv",
			"strings",
			"time",
			"github.com/marmutapp/superbased-observer/internal/telemetry/contract",
			"github.com/marmutapp/superbased-observer/internal/termcore",
		},
		Reason: "the telemetry collector's dependencies are reviewed",
	})
}
