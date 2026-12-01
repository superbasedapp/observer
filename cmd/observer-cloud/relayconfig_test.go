package main

import (
	"errors"
	"testing"
)

// TestRelayServeConfigFailsClosed (lane CCP-INT finding D8): the relay on with
// no relay host refuses to start; off is off whatever the host says.
func TestRelayServeConfigFailsClosed(t *testing.T) {
	for _, c := range []struct {
		env     map[string]string
		on      bool
		host    string
		refused bool
	}{
		{map[string]string{}, false, "", false},
		{map[string]string{"SBCI_RELAY_HOST": "relay.example.test"}, false, "relay.example.test", false},
		{map[string]string{"SBCI_RELAY": "1"}, false, "", true},
		{map[string]string{"SBCI_RELAY": "1", "SBCI_RELAY_HOST": "  "}, false, "", true},
		{map[string]string{"SBCI_RELAY": "1", "SBCI_RELAY_HOST": " relay.example.test "}, true, "relay.example.test", false},
		{map[string]string{"SBCI_RELAY": "true", "SBCI_RELAY_HOST": "relay.example.test"}, false, "relay.example.test", false},
	} {
		on, host, err := relayServeConfig(func(k string) string { return c.env[k] })
		if on != c.on || host != c.host || errors.Is(err, errRelayNoHost) != c.refused {
			t.Errorf("%v: on=%v host=%q err=%v", c.env, on, host, err)
		}
	}
}
