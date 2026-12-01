package platformassistant

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// gatewayRow matches one row of harness-gateway's PLATFORM_PROVIDERS.
// The row's later field (the wires the endpoint answers) is the gateway's
// own: Go reads which presets a harness calls from the gateway's report.
var gatewayRow = regexp.MustCompile(`\{ id: "([^"]+)", kind: "([^"]+)", base_url: "([^"]+)"[^}]*\}`)

// TestPlatformProvidersMatchTheGateway: the harness gateway pins every
// platform call's endpoint to its own copy of this table
// (harness-gateway/src/providers/platform-providers.ts); the two must hold
// the same presets, kinds and endpoints in the same order. The gateway
// source is private-only, so the test skips where it is absent.
func TestPlatformProvidersMatchTheGateway(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile(filepath.Join("..", "..", "harness-gateway", "src", "providers", "platform-providers.ts"))
	if os.IsNotExist(err) {
		t.Skip("harness-gateway is not in this tree")
	}
	if err != nil {
		t.Fatal(err)
	}
	rows := gatewayRow.FindAllStringSubmatch(string(src), -1)
	if len(rows) != len(platformProviders) {
		t.Fatalf("gateway table has %d rows, Go table %d", len(rows), len(platformProviders))
	}
	for i, r := range rows {
		p := platformProviders[i]
		if r[1] != p.ID || r[2] != p.Kind || r[3] != p.BaseURL {
			t.Errorf("row %d: gateway %s %s %s, Go %s %s %s", i, r[1], r[2], r[3], p.ID, p.Kind, p.BaseURL)
		}
	}
}
