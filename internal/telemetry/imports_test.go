package telemetry

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestBoundedImports pins the collector to a closed allow-list: it derives
// from the node's own database, sends over the published contract and
// imports no capture, store or cloud package, so a new dependency is a
// reviewed change here.
func TestBoundedImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		AllowOnly: true,
		Allowed: []string{
			"bytes",
			"compress/gzip",
			"context",
			"crypto/rand",
			"crypto/sha256",
			"database/sql",
			"encoding/hex",
			"encoding/json",
			"errors",
			"fmt",
			"io",
			"math",
			"net/http",
			"os",
			"regexp",
			"runtime",
			"sort",
			"strings",
			"time",
			"github.com/marmutapp/superbased-observer/internal/telemetry/contract",
			"github.com/marmutapp/superbased-observer/internal/termcore",
		},
		Reason: "the telemetry collector's dependencies are reviewed",
	})
}
