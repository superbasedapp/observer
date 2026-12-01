package cloudsession

import (
	"context"
	"errors"
	"strings"
)

// relay.go is the relay destination's seam (lane CCP-A declares it, lane
// CCP-C implements it, lane CCP-INT injects it). An individual's cloud
// session cannot reach their laptop node, so the superbased plugin's flush
// hands each envelope to the SuperBased relay instead, which holds it for the
// node to pull (plan of record §6). The seal to the node's key, the sender
// MAC, the relay's wire, its credential and its network code all live in lane
// CCP-C's own packages; this package stays pure, holds no mutable state, and
// only routes an envelope to the shipper its caller passes in.

// RelayTarget is what a relay delivery needs from the environment (env.go):
// the relay origin, the node's public key the envelope is sealed to, and the
// sender MAC secret bound into the sealed frame. Each is opaque here; lane
// CCP-C's shipper checks their form.
type RelayTarget struct {
	// URL is the relay origin (EnvRelayURL, else DefaultRelayURL), as
	// ResolveDestination validated it.
	URL string
	// NodeKey is EnvRelayKey.
	NodeKey string
	// MAC is EnvRelayMAC.
	MAC string
}

// RelayShipFunc delivers one encoded envelope (the org push envelope JSON,
// uncompressed) to the relay. The caller injects it: cmd/observer builds it
// from internal/cloudrelayship (cloudsession_relay_ship.go). It should
// return a *cloudsessionnet.DeliveryError so the coverage table can tell a
// network-level block, a refusal and a retryable failure apart; any other
// error is recorded as a failed, non-retryable delivery.
type RelayShipFunc func(ctx context.Context, t RelayTarget, body []byte) error

// ErrRelayUnavailable is NewRelayDeliverer's answer when the caller passed
// no shipper (a build that wires none).
var ErrRelayUnavailable = errors.New("cloudsession: this observer build has no relay shipper")

// relayDeliverer is the Deliverer of a relay destination.
type relayDeliverer struct {
	t    RelayTarget
	ship RelayShipFunc
}

// NewRelayDeliverer returns the Deliverer of a resolved relay destination
// with the injected shipper. The node key and the MAC are required and must
// each be one token with no whitespace.
func NewRelayDeliverer(d Destination, t RelayTarget, ship RelayShipFunc) (Deliverer, error) {
	if d.Shipper != ShipRelay {
		return nil, errors.New("cloudsession: not a relay destination")
	}
	if ship == nil {
		return nil, ErrRelayUnavailable
	}
	t.URL = d.Endpoint
	t.NodeKey = strings.TrimSpace(t.NodeKey)
	t.MAC = strings.TrimSpace(t.MAC)
	for _, v := range []struct{ name, val string }{{EnvRelayKey, t.NodeKey}, {EnvRelayMAC, t.MAC}} {
		if v.val == "" {
			return nil, errors.New("cloudsession: the relay destination needs " + v.name)
		}
		if strings.ContainsAny(v.val, " \t\r\n") {
			return nil, errors.New("cloudsession: " + v.name + " holds whitespace")
		}
	}
	return &relayDeliverer{t: t, ship: ship}, nil
}

// Deliver hands the envelope to the shipper.
func (r *relayDeliverer) Deliver(ctx context.Context, envelope []byte) (Receipt, error) {
	if len(envelope) == 0 {
		return Receipt{}, errors.New("cloudsession: empty envelope")
	}
	if err := r.ship(ctx, r.t, envelope); err != nil {
		return Receipt{}, err
	}
	return Receipt{}, nil
}
