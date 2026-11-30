package config

// AIGatewayConfig is [aigateway]: this machine's own choices for
// `observer aigateway`, the CLI that sets up the organization's AI gateway
// (lane AIGW-D). LOCAL-ONLY: never distributed by an org.
type AIGatewayConfig struct {
	// MCPTools adds the aigateway_* tools to `observer serve` (the MCP
	// server an AI client spawns) while this machine is signed in to an
	// organization. Default false: the tools cost schema tokens on every
	// turn, and only a person setting up the gateway needs them. Read once
	// per spawned server.
	MCPTools bool `toml:"mcp_tools"`
}
