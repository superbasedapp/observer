package cloudsignin

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins cloudsignin to a closed stdlib allow-list: it is
// a pure decision package shared by the network client, the gateway, the CLI
// and the dashboard, so it can never reach a store, a network or a file.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		AllowOnly: true,
		Allowed: []string{
			"crypto/sha256",
			"encoding/hex",
			"encoding/json",
			"errors",
			"fmt",
			"strings",
			"time",
		},
		Reason: "cloudsignin closed allow-list",
	})
}
