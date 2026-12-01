package main

import (
	"context"
	"errors"
	"os"

	"github.com/marmutapp/superbased-observer/internal/cloudrelayship"
	"github.com/marmutapp/superbased-observer/internal/cloudsession"
	"github.com/marmutapp/superbased-observer/internal/cloudsessionnet"
)

// cloudsession_relay_ship.go is the ONE implementation of the relay
// destination's shipper (lane CCP-C; docs/cloud-sessions.md "Individual
// delivery through the sealed relay"). The flush command injects shipToRelay
// into the flush's options (cloudSessionFlushOptions.RelayShip); nothing
// assigns a package global. It hands the envelope to cloudrelayship, which
// seals it to the node key in the VM and puts only the sealed frame on the
// relay.
//
// The put token: the recommended setup stores it as a network secret on the
// relay host, so the VM holds none and no Authorization is sent (the egress
// proxy injects it). SBO_CLOUD_SESSION_RELAY_TOKEN is the documented fallback
// for an environment that cannot hold one.
//
// A refusal is mapped onto cloudsessionnet.DeliveryError, the type the flush's
// coverage rules already read (network_blocked, token refused, retryable), so
// the relay destination adds no coverage state of its own.
// shipToRelay is the seam's implementation.
func shipToRelay(ctx context.Context, t cloudsession.RelayTarget, body []byte) error {
	s, err := cloudrelayship.New(cloudrelayship.Options{
		Token:        os.Getenv(cloudsession.EnvRelayToken),
		AgentVersion: version,
	})
	if err != nil {
		return err
	}
	return relayDeliveryError(s.Ship(ctx, t.URL, t.NodeKey, t.MAC, body))
}

// relayDeliveryError maps a ShipError onto the flush's DeliveryError.
func relayDeliveryError(err error) error {
	var se *cloudrelayship.ShipError
	if !errors.As(err, &se) {
		return err
	}
	reason := se.Reason
	if se.Code != "" {
		reason = se.Code + ": " + se.Reason
	}
	return &cloudsessionnet.DeliveryError{
		Status: se.Status, Retryable: se.Retryable,
		NetworkBlocked: se.NetworkBlocked, ConnectStatus: se.ConnectStatus,
		Host: se.Host, Reason: reason,
	}
}

// shipToRelay is a cloudsession.RelayShipFunc.
var _ cloudsession.RelayShipFunc = shipToRelay
