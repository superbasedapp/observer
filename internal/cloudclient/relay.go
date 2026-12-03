package cloudclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/cloudcred"
	"github.com/marmutapp/superbased-observer/internal/cloudpop"
)

// relay.go lends the device credential to the sealed cloud-session relay's
// pull lane (lane CCP-C, internal/cloudrelayclient), which holds its own HTTP
// client and is composed ONLY by the consent-gated internal/cloudgateway. The
// credential never leaves this package: SignRequest attaches the stored bearer
// and a fresh proof of possession to one request the relay client built, and
// HealToken runs the same one-shot re-exchange sendAuthed runs after the
// server rejects the bearer.

// ErrRelayRequestURL is a request whose URL is not under this client's base.
var ErrRelayRequestURL = errors.New("cloudclient: the request is not addressed to the configured cloud base URL")

// SignRequest sets Authorization (the stored API token) and a fresh SBO-PoP
// proof bound to req's method, absolute URL and body. It refuses a request
// addressed anywhere but this client's base URL, so the credential can only
// ever be presented to the cloud service it was issued by.
func (c *Client) SignRequest(req *http.Request, body []byte) error {
	full := req.URL.String()
	if len(full) <= len(c.baseURL) || full[:len(c.baseURL)] != c.baseURL || full[len(c.baseURL)] != '/' {
		return ErrRelayRequestURL
	}
	token, err := c.cred.LoadAPIToken()
	if errors.Is(err, cloudcred.ErrNotFound) {
		return ErrNotAuthenticated
	}
	if err != nil {
		return fmt.Errorf("cloudclient.SignRequest: load api token: %w", err)
	}
	proof, err := cloudpop.Create(cloudpop.CreateParams{
		PrivateKey:  c.dev.priv,
		Method:      req.Method,
		URL:         full,
		AccessToken: token,
		IssuedAt:    c.proofTime(),
		Body:        body,
	})
	if err != nil {
		return fmt.Errorf("cloudclient.SignRequest: mint proof: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(headerPoP, proof)
	return nil
}

// HealToken heals the API token once (the sendAuthed self-heal: the persisted
// WorkOS sign-in, else the device-key renewal of a browser-connected sign-in),
// after the server answered a relay request with
// the bearer-rejected 401. A failed heal latches for the client's lifetime.
func (c *Client) HealToken(ctx context.Context) error {
	if err := c.healLatched(); err != nil {
		return err
	}
	return c.healToken(ctx, errors.New("the relay refused the bearer"), "")
}

// TokenRejectedCode is the server's error code for a bearer it will not
// honour; the relay client compares against it.
const TokenRejectedCode = tokenRejectedCode
