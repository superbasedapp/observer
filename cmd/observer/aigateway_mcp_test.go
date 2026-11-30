//go:build !sbo_omit_integration_mcp_server

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/aigwadmin"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/testsupport/aigwfake"
)

// TestAIGatewayMCPToolsAreOffByDefault: the tools are added only with
// [aigateway].mcp_tools on and the machine signed in; the token comes from
// the keychain, never the environment (review items 1 and 3).
func TestAIGatewayMCPToolsAreOffByDefault(t *testing.T) {
	f := newAIGWFixture(t, true)
	cfg, database, cleanup, err := loadConfigAndDB(context.Background(), f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if tools := aigatewayMCPTools(cfg, database, nil); len(tools) != 0 {
		t.Fatalf("default config added %d tools", len(tools))
	}
	cfg.AIGateway.MCPTools = true
	tools := aigatewayMCPTools(cfg, database, nil)
	if len(tools) != 10 {
		t.Fatalf("mcp_tools on added %d tools, want 10", len(tools))
	}
	var status securityMCPTool
	for _, tl := range tools {
		if tl.Name() == "aigateway_status" {
			status = tl
		}
	}
	t.Setenv(aigwadmin.TokenEnv, aigwfake.Token)
	if _, err := status.Invoke(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "token set") {
		t.Fatalf("a token in the environment was used by the MCP server: %v", err)
	}
	if err := aigwKeystore(cfg).Set(aigwadmin.KeystoreRecord, aigwfake.Token); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aigwKeystore(cfg).Delete(aigwadmin.KeystoreRecord) })
	out, err := status.Invoke(context.Background(), nil)
	if err != nil {
		t.Fatalf("status with the kept token: %v", err)
	}
	if st, ok := out.(map[string]any); !ok || st["status"] == nil {
		t.Fatalf("status answer = %#v", out)
	}
}

func TestAIGatewayMCPToolsNeedSignIn(t *testing.T) {
	f := newAIGWFixture(t, false)
	cfg, database, cleanup, err := loadConfigAndDB(context.Background(), f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg.AIGateway = config.AIGatewayConfig{MCPTools: true}
	if tools := aigatewayMCPTools(cfg, database, nil); len(tools) != 0 {
		t.Fatalf("a machine that is not signed in got %d tools", len(tools))
	}
}
