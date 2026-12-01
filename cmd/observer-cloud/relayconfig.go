package main

import (
	"errors"
	"strings"
)

// errRelayNoHost refuses a serve with the relay on and no relay host (lane
// CCP-INT finding D8): without SBCI_RELAY_HOST the canonical-host fence has no
// name for the put route, so it would be served on every host the API
// answers, beside the device API.
var errRelayNoHost = errors.New("observer-cloud: SBCI_RELAY=1 needs SBCI_RELAY_HOST (the one host the relay's put route is served on, e.g. relay.superbased.app); refusing to start")

// relayServeConfig reads the sealed relay's switch and host. The relay is on
// only for SBCI_RELAY=1, and then only with a host (fail closed).
func relayServeConfig(getenv func(string) string) (on bool, host string, err error) {
	on = strings.TrimSpace(getenv("SBCI_RELAY")) == "1"
	host = strings.TrimSpace(getenv("SBCI_RELAY_HOST"))
	if on && host == "" {
		return false, "", errRelayNoHost
	}
	return on, host, nil
}
