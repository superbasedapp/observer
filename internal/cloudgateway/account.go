package cloudgateway

import (
	"context"
	"errors"

	"github.com/marmutapp/superbased-observer/internal/cloudclient"
)

// account.go is the account lane of the gateway (T10 web/CLI parity): the
// `observer cloud devices|org|billing|account|exports|machines` verbs, which
// do with the device's own credential what the signed-in console does in the
// browser. Like organization discovery (orgs.go) it is the BOOTSTRAP lane: the
// user's own typed command is the authorization, it sends no session-derived
// data (only the account request the user typed), it is never called by a
// daemon loop, and it needs no consent grant. The reachable routes are the
// closed cloudclient.AccountOps table; the service applies the console route's
// own checks to each (cloudserver/api device_account.go).

// AccountRequest is one account call (re-exported so cmd/observer composes
// the gateway only).
type AccountRequest = cloudclient.AccountRequest

// AccountOp names one account route.
type AccountOp = cloudclient.AccountOp

// The account ops, re-exported.
const (
	AccountDevices          = cloudclient.AccountDevices
	AccountDeviceSignOut    = cloudclient.AccountDeviceSignOut
	AccountOrgCreate        = cloudclient.AccountOrgCreate
	AccountOrgSlugCheck     = cloudclient.AccountOrgSlugCheck
	AccountOrgShow          = cloudclient.AccountOrgShow
	AccountOrgRename        = cloudclient.AccountOrgRename
	AccountOrgBilling       = cloudclient.AccountOrgBilling
	AccountOrgDeletion      = cloudclient.AccountOrgDeletion
	AccountOrgDeletionOpen  = cloudclient.AccountOrgDeletionOpen
	AccountOrgDeletionStop  = cloudclient.AccountOrgDeletionStop
	AccountOrgSigninPolicy  = cloudclient.AccountOrgSigninPolicy
	AccountOrgSetSignin     = cloudclient.AccountOrgSetSignin
	AccountBilling          = cloudclient.AccountBilling
	AccountDeletionPrecheck = cloudclient.AccountDeletionPrecheck
	AccountExportCreate     = cloudclient.AccountExportCreate
	AccountExports          = cloudclient.AccountExports
	AccountExportDownload   = cloudclient.AccountExportDownload
	AccountMachines         = cloudclient.AccountMachines
)

// BootstrapAccount sends one account request and returns the service's 2xx
// body. A refusal is a *cloudclient.APIError carrying the service's body.
func (g *Gateway) BootstrapAccount(ctx context.Context, req AccountRequest) ([]byte, error) {
	c, err := g.network()
	if err != nil {
		return nil, err
	}
	return c.Account(ctx, req)
}

// AccountRefusal reports the status and the service's own body of a refused
// account request, so the CLI prints the console's answer verbatim without
// importing the network lane. ok is false for any other error.
func AccountRefusal(err error) (status int, body []byte, ok bool) {
	var apiErr *cloudclient.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode, []byte(apiErr.Body), true
	}
	return 0, nil, false
}
