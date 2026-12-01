package cloudsession

// env.go names every environment variable a cloud-session flush and the
// superbased plugin's launcher read (lane CCP-A). One owner: the flush
// (cmd/observer), the launcher this package renders, the org settings
// block lane CCP-B renders and the relay settings lane CCP-C renders all
// spell them from here. Only names live here; a value is read at run time
// and a token value is never printed or stored.
//
// The plugin's cloud mode is silent (exit 0, no install, no network) unless
// EnvDestination names a destination offered to the plugin and that
// destination's pluginEnv groups are all set (flush.go destination table).
const (
	// EnvDestination is the destination kind when no --destination is
	// given: org or relay from the plugin; org, node or file by hand.
	EnvDestination = "SBO_CLOUD_SESSION_DESTINATION"
	// EnvURL is the destination base URL (a directory for file).
	EnvURL = "SBO_CLOUD_SESSION_URL"
	// EnvToken is the bearer the destination takes: the member's ship
	// token, or the org plugin token of the org settings block (lane
	// CCP-B), sent the same way (Authorization: Bearer).
	EnvToken = "SBO_CLOUD_SESSION_TOKEN" //nolint:gosec // G101: env var NAME, not a secret
	// EnvTokenFile names a file holding the bearer instead.
	EnvTokenFile = "SBO_CLOUD_SESSION_TOKEN_FILE" //nolint:gosec // G101: env var NAME, not a secret
	// EnvShare is the share posture when no --share is given
	// (full_content or metadata_only; decision CA-D19).
	EnvShare = "SBO_CLOUD_SESSION_SHARE"
	// EnvRelayKey is the node's relay public key (sborpk1_...) the relay
	// destination seals every envelope to (lane CCP-C, internal/cloudrelay).
	// Without it the relay destination ships nothing: there is no unsealed
	// relay path.
	EnvRelayKey = "SBO_CLOUD_SESSION_RELAY_KEY"
	// EnvRelayURL is the relay origin; unset means DefaultRelayURL. It is a
	// separate name from EnvURL so the org destination's URL can never
	// redirect a relay delivery, nor the reverse.
	EnvRelayURL = "SBO_CLOUD_SESSION_RELAY_URL"
	// EnvRelayMAC is the sender MAC secret the node generates when the
	// relay is enabled and shows once on "Add to Claude". The VM binds it
	// into every sealed frame and the node refuses a frame without a valid
	// one; it is never sent to the relay.
	EnvRelayMAC = "SBO_CLOUD_SESSION_RELAY_MAC" //nolint:gosec // G101: env var NAME, not a secret
	// EnvRelayToken is the documented, not recommended, fallback for the
	// relay put token when the cloud environment cannot hold a network
	// secret on the relay host (anything in the VM can read it).
	EnvRelayToken = "SBO_CLOUD_SESSION_RELAY_TOKEN" //nolint:gosec // G101: env var NAME, not a secret
	// EnvGuard is the cloud mode's guard posture (GuardPostures): capture
	// (the default; unset or unknown is capture) runs the gate events for
	// capture only, guard runs the same guard decisions as a local node.
	EnvGuard = "SBO_CLOUD_SESSION_GUARD"
	// EnvMCP set to "1" lets the plugin's MCP server run in a cloud session
	// (it costs the MCP tool schema on every turn, so it is opt-in).
	EnvMCP = "SBO_CLOUD_SESSION_MCP"
)

// PluginEnvNames returns every variable the plugin's cloud mode reads, in a
// fixed order: what lane CCP-B's settings block and lane CCP-C's relay
// settings may set.
func PluginEnvNames() []string {
	return []string{EnvDestination, EnvURL, EnvToken, EnvTokenFile, EnvShare, EnvRelayKey, EnvRelayURL, EnvRelayMAC, EnvRelayToken, EnvGuard, EnvMCP}
}

// DefaultRelayURL is the hosted relay's origin, the relay destination's
// target when EnvRelayURL is unset. Served by the observer-cloud API
// (docs/infrastructure-inventory.md), reached under its own name so a
// network secret on it is scoped to the relay alone.
const DefaultRelayURL = "https://relay.superbased.app"
