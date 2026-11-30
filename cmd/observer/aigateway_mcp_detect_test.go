//go:build !sbo_omit_integration_mcp_server

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/aigwmcp"
)

func aigwDetectTool(t *testing.T, name string) aigwmcp.Tool {
	t.Helper()
	for _, tl := range aigwmcp.Tools(aigwmcp.Deps{DetectKey: aigwDetectKey}) {
		if tl.Name() == name {
			return tl
		}
	}
	t.Fatalf("no tool %s", name)
	return nil
}

// TestAIGatewayMCPDetectorIsCredscrub: the tools observer serve adds refuse
// through internal/credscrub (the one detector), over lane AIGW-D's
// TestKeyShapes vectors plus real-length admin API tokens and virtual keys;
// the names D allows still pass.
func TestAIGatewayMCPDetectorIsCredscrub(t *testing.T) {
	realBody := strings.Repeat("abcdefgh234567", 4)[:52] // base32 lower, as Mint writes
	refused := []string{
		`{"label":"use sk-ant-api03-abcdefghijklmnopqrstuv please"}`,
		`{"label":"sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX"}`,
		`{"label":"Authorization: bearer abcdefghijklmnop1234"}`,
		`{"label":"Bearer abcdefghijklmnop1234"}`,
		`{"label":"csk-abcdefghijklmnopqrstuv1"}`,
		`{"label":"github_pat_11ABCDEFG0123456789abcdef"}`,
		`{"label":"gho_abcdefghijklmnopqrstuv1234"}`,
		`{"label":"ghp_abcdefghijklmnopqrstuv1234"}`,
		`{"label":"gsk_abcdefghijklmnopqrstuv1234"}`,
		`{"label":"xai-abcdefghijklmnopqrstuv1234"}`,
		`{"label":"AIzaSyA0123456789abcdefghijklmnopqrstu"}`,
		// D's `{"label":"sbo-vk-0123456789abcdef"}` (a 16-character body) is
		// not here: credscrub wants a key body of at least 20 characters, so
		// it refuses a real virtual key (52 characters, below) but not that
		// short stand-in. aigwmcp.DefaultDetectKey keeps it in TestKeyShapes.
		`{"label":"sk-ant-api03-abcdefghijklmnopqrstuv"}`,
		`{"sk-ant-api03-abcdefghijklmnopqrstuv":1}`,
		`{"label":"sbo-vk-` + realBody + `"}`,
		`{"label":"token sbo-at-` + realBody + `"}`,
	}
	for _, args := range refused {
		_, err := aigwDetectTool(t, "aigateway_keys_mint").Invoke(context.Background(), json.RawMessage(args))
		if !errors.Is(err, aigwmcp.ErrKeyInArgs) {
			t.Errorf("%s: err = %v, want ErrKeyInArgs", args, err)
		}
	}
	allowed := []struct{ tool, args string }{
		{"aigateway_keys_mint", `{"label":"sk-small"}`},
		{"aigateway_keys_mint", `{"service":"sk-admins"}`},
		{"aigateway_keys_mint", `{"label":"bearer"}`},
		{"aigateway_keys_mint", `{"label":"AIza demo"}`},
		{"aigateway_policy_set", `{"policy":{"default_allow":["sk-model-v1"],"role_tiers":{"sk-admins":["gpt-5.5"]}}}`},
	}
	for _, a := range allowed {
		if _, err := aigwDetectTool(t, a.tool).Invoke(context.Background(), json.RawMessage(a.args)); err != nil {
			t.Errorf("%s %s refused: %v", a.tool, a.args, err)
		}
	}
}
