package cloudgateway

import (
	"context"
	"errors"

	"github.com/marmutapp/superbased-observer/internal/cloudclient"
	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/cloudrelayclient"
)

// relay.go is the sealed cloud-session relay's family on the gateway (lane
// CCP-C; docs/cloud-sessions.md "Individual delivery through the sealed
// relay"). It composes internal/cloudrelayclient with the device credential.
//
// Its gate is not a cloud-intelligence consent purpose: the relay moves the
// owner's OWN capture to the owner's OWN computer through ciphertext, so it
// has its own consent record (the dashboard's relay consent screen, stored on
// the node, cloudrelay.ConsentVersion). The gated calls (RelayRegister,
// RelayPull, RelayAck) refuse with ErrRelayNotOptedIn, before any network
// attempt, unless that record is live. Two calls are ungated, and named
// Bootstrap* so it shows at every call site: the status read and the opt-out,
// because turning the relay off (and deleting what waits in it) must always
// work, consent or not.

// RelayConsentSource reads the node's relay consent record.
type RelayConsentSource interface {
	CloudRelayConsent(ctx context.Context) (cloudrelay.Consent, error)
}

// ErrRelayNotOptedIn: the relay's consent record is absent, revoked or for an
// older text.
var ErrRelayNotOptedIn = errors.New("cloudgateway: the cloud-session relay is not turned on (accept the relay consent on the dashboard, or run `observer cloud relay enable`)")

// ErrNoRelayConsentSource: the gateway was opened without a consent source,
// so every gated relay call fails closed.
var ErrNoRelayConsentSource = errors.New("cloudgateway: no relay consent source is configured")

// ErrRelayRegisteredElsewhere: the relay's active inbox is another key than
// the one the node named (lane CCP-INT finding D1). RelayPull and RelayAck
// return it (wrapped) so callers need not import the relay client.
var ErrRelayRegisteredElsewhere = errors.New("cloudgateway: the relay inbox is registered to another key")

// RelayRegistration and RelayRevokeResult name the relay client's answers for
// callers of the gateway (only the gateway imports the client package).
type (
	RelayRegistration = cloudrelayclient.Registration
	RelayRevokeResult = cloudrelayclient.RevokeResult
)

// relayElsewhere maps the relay's 409 relay_registered_elsewhere.
func relayElsewhere(err error) error {
	if cloudrelayclient.RegisteredElsewhere(err) {
		return errors.Join(ErrRelayRegisteredElsewhere, err)
	}
	return err
}

// relayGate checks the consent record, fail-closed.
func (g *Gateway) relayGate(ctx context.Context) error {
	if g.opts.Relay == nil {
		return ErrNoRelayConsentSource
	}
	c, err := g.opts.Relay.CloudRelayConsent(ctx)
	if err != nil {
		return err
	}
	if !cloudrelay.ConsentLive(c) {
		return ErrRelayNotOptedIn
	}
	return nil
}

// withRelay builds the relay client on the device credential and runs fn,
// re-exchanging the API token once when the cloud API rejects the bearer.
func (g *Gateway) withRelay(ctx context.Context, fn func(*cloudrelayclient.Client) error) error {
	cc, err := g.network()
	if err != nil {
		return err
	}
	rc, err := cloudrelayclient.New(g.opts.BaseURL, cc, cloudrelayclient.Options{HTTPClient: g.opts.HTTPClient})
	if err != nil {
		return err
	}
	err = fn(rc)
	var apiErr *cloudrelayclient.APIError
	if !errors.As(err, &apiErr) || !apiErr.TokenRejected(cloudclient.TokenRejectedCode) {
		return err
	}
	if herr := cc.HealToken(ctx); herr != nil {
		return herr
	}
	return fn(rc)
}

// RelayRegister registers the node's relay public key and returns the put
// token (shown once). Gated by the relay consent.
func (g *Gateway) RelayRegister(ctx context.Context, publicKey string) (cloudrelayclient.Registration, error) {
	if err := g.relayGate(ctx); err != nil {
		return cloudrelayclient.Registration{}, err
	}
	var out cloudrelayclient.Registration
	err := g.withRelay(ctx, func(rc *cloudrelayclient.Client) error {
		var e error
		out, e = rc.Register(ctx, publicKey, cloudrelay.ConsentVersion)
		return e
	})
	return out, err
}

// RelayPull leases up to max sealed frames of the node's key keyID (the relay
// serves no other key's frames). Gated by the relay consent.
func (g *Gateway) RelayPull(ctx context.Context, keyID string, max int) ([]cloudrelayclient.Frame, error) {
	if err := g.relayGate(ctx); err != nil {
		return nil, err
	}
	var out []cloudrelayclient.Frame
	err := g.withRelay(ctx, func(rc *cloudrelayclient.Client) error {
		var e error
		out, e = rc.Pull(ctx, keyID, max)
		return e
	})
	return out, relayElsewhere(err)
}

// RelayAck deletes landed frames of the node's key keyID on the relay. Gated
// by the relay consent.
func (g *Gateway) RelayAck(ctx context.Context, keyID string, ids []string) (int64, error) {
	if err := g.relayGate(ctx); err != nil {
		return 0, err
	}
	var n int64
	err := g.withRelay(ctx, func(rc *cloudrelayclient.Client) error {
		var e error
		n, e = rc.Ack(ctx, keyID, ids)
		return e
	})
	return n, relayElsewhere(err)
}

// BootstrapRelayStatus reads the relay inbox. Ungated: it sends nothing of
// the user's and the user's own command asks for it.
func (g *Gateway) BootstrapRelayStatus(ctx context.Context) (cloudrelayclient.Inbox, error) {
	var out cloudrelayclient.Inbox
	err := g.withRelay(ctx, func(rc *cloudrelayclient.Client) error {
		var e error
		out, e = rc.Status(ctx)
		return e
	})
	return out, err
}

// BootstrapRelayRevoke turns the relay off on the service and deletes every
// waiting frame. Ungated: an opt-out must always work.
func (g *Gateway) BootstrapRelayRevoke(ctx context.Context) (cloudrelayclient.RevokeResult, error) {
	var out cloudrelayclient.RevokeResult
	err := g.withRelay(ctx, func(rc *cloudrelayclient.Client) error {
		var e error
		out, e = rc.Revoke(ctx)
		return e
	})
	return out, err
}
