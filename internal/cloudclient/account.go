package cloudclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// account.go is the device's client of the account routes the Observer Cloud
// console also serves (T10 web/CLI parity): devices, organizations, billing,
// the account deletion precheck, exports and connected machines. The routes
// are a CLOSED table (AccountOps): a caller names an op and its arguments,
// never a path, so this file can reach nothing else on the service. Each call
// is device-authenticated (bearer + fresh PoP) like every /v1 call.
//
// A read is retried on a transport error like any other bootstrap read. A
// write (create, rename, delete, cancel, set) is sent ONCE: a transport error
// after the request left the machine leaves its outcome unknown, and repeating
// a create could make a second organization, so the caller is told instead.

// AccountOp names one account route.
type AccountOp string

// The account ops. The comment of each names its route.
const (
	AccountDevices          AccountOp = "devices"           // GET /v1/devices
	AccountDeviceSignOut    AccountOp = "device-sign-out"   // DELETE /v1/devices/{id}
	AccountOrgCreate        AccountOp = "org-create"        // POST /v1/orgs
	AccountOrgSlugCheck     AccountOp = "org-slug-check"    // GET /v1/orgs/slug-availability?slug=
	AccountOrgShow          AccountOp = "org-show"          // GET /v1/orgs/{id}
	AccountOrgRename        AccountOp = "org-rename"        // PATCH /v1/orgs/{id}
	AccountOrgBilling       AccountOp = "org-billing"       // GET /v1/orgs/{id}/billing
	AccountOrgDeletion      AccountOp = "org-deletion"      // GET /v1/orgs/{id}/deletion
	AccountOrgDeletionOpen  AccountOp = "org-deletion-open" // POST /v1/orgs/{id}/deletion
	AccountOrgDeletionStop  AccountOp = "org-deletion-stop" // DELETE /v1/orgs/{id}/deletion
	AccountOrgSigninPolicy  AccountOp = "org-signin-policy" // GET /v1/orgs/{id}/signin-policy
	AccountOrgSetSignin     AccountOp = "org-signin-set"    // PUT /v1/orgs/{id}/signin-policy
	AccountBilling          AccountOp = "billing"           // GET /v1/billing
	AccountDeletionPrecheck AccountOp = "deletion-precheck" // GET /v1/account/deletion-precheck
	AccountExportCreate     AccountOp = "export-create"     // POST /v1/export
	AccountExports          AccountOp = "exports"           // GET /v1/exports
	AccountExportDownload   AccountOp = "export-download"   // GET /v1/exports/{id}
	AccountMachines         AccountOp = "machines"          // GET /v1/connect/machines
)

// accountRoute is one row of the closed route table: the method, the path
// with at most one "{id}" segment, and the query parameter names the op takes.
type accountRoute struct {
	method string
	path   string
	query  []string
}

// accountRoutes is the closed table.
var accountRoutes = map[AccountOp]accountRoute{
	AccountDevices:          {http.MethodGet, "/v1/devices", nil},
	AccountDeviceSignOut:    {http.MethodDelete, "/v1/devices/{id}", nil},
	AccountOrgCreate:        {http.MethodPost, "/v1/orgs", nil},
	AccountOrgSlugCheck:     {http.MethodGet, "/v1/orgs/slug-availability", []string{"slug"}},
	AccountOrgShow:          {http.MethodGet, "/v1/orgs/{id}", nil},
	AccountOrgRename:        {http.MethodPatch, "/v1/orgs/{id}", nil},
	AccountOrgBilling:       {http.MethodGet, "/v1/orgs/{id}/billing", nil},
	AccountOrgDeletion:      {http.MethodGet, "/v1/orgs/{id}/deletion", nil},
	AccountOrgDeletionOpen:  {http.MethodPost, "/v1/orgs/{id}/deletion", nil},
	AccountOrgDeletionStop:  {http.MethodDelete, "/v1/orgs/{id}/deletion", nil},
	AccountOrgSigninPolicy:  {http.MethodGet, "/v1/orgs/{id}/signin-policy", nil},
	AccountOrgSetSignin:     {http.MethodPut, "/v1/orgs/{id}/signin-policy", nil},
	AccountBilling:          {http.MethodGet, "/v1/billing", nil},
	AccountDeletionPrecheck: {http.MethodGet, "/v1/account/deletion-precheck", nil},
	AccountExportCreate:     {http.MethodPost, "/v1/export", nil},
	AccountExports:          {http.MethodGet, "/v1/exports", nil},
	AccountExportDownload:   {http.MethodGet, "/v1/exports/{id}", nil},
	AccountMachines:         {http.MethodGet, "/v1/connect/machines", nil},
}

// AccountOps lists every op (for the CLI's own table test).
func AccountOps() []AccountOp {
	out := make([]AccountOp, 0, len(accountRoutes))
	for op := range accountRoutes {
		out = append(out, op)
	}
	return out
}

// AccountRequest is one call: the op, the "{id}" value when the route has
// one, the query values the op takes, and a JSON body for a write.
type AccountRequest struct {
	Op    AccountOp
	ID    string
	Query map[string]string
	Body  []byte
}

// ErrUnknownAccountOp is an op outside the closed table.
var ErrUnknownAccountOp = errors.New("cloudclient: unknown account op")

// ErrOutcomeUnknown wraps a transport error on a write: the request may have
// reached the service, so it is not repeated.
var ErrOutcomeUnknown = errors.New("cloudclient: the request may have reached the service; it was not repeated (check before trying again)")

// AccountMethodPath resolves a request to its method and path (with query).
func AccountMethodPath(req AccountRequest) (string, string, error) {
	rt, ok := accountRoutes[req.Op]
	if !ok {
		return "", "", fmt.Errorf("%w: %q", ErrUnknownAccountOp, req.Op)
	}
	path := rt.path
	if strings.Contains(path, "{id}") {
		seg, err := pathSegment(req.ID)
		if err != nil {
			return "", "", err
		}
		path = strings.Replace(path, "{id}", seg, 1)
	} else if req.ID != "" {
		return "", "", fmt.Errorf("cloudclient: op %q takes no id", req.Op)
	}
	q := url.Values{}
	for _, k := range rt.query {
		if v, ok := req.Query[k]; ok {
			q.Set(k, v)
		}
	}
	for k := range req.Query {
		found := false
		for _, a := range rt.query {
			found = found || a == k
		}
		if !found {
			return "", "", fmt.Errorf("cloudclient: op %q takes no query parameter %q", req.Op, k)
		}
	}
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	if rt.method == http.MethodGet && req.Body != nil {
		return "", "", fmt.Errorf("cloudclient: op %q is a read and takes no body", req.Op)
	}
	return rt.method, path, nil
}

// Account sends one account request and returns the service's 2xx body. A
// non-2xx answer is an *APIError carrying the service's own body.
func (c *Client) Account(ctx context.Context, req AccountRequest) ([]byte, error) {
	method, path, err := AccountMethodPath(req)
	if err != nil {
		return nil, err
	}
	write := method != http.MethodGet
	raw, err := c.sendAuthed(ctx, nil, nil, func(attempt int) (*http.Request, error) {
		if write && attempt > 0 {
			return nil, ErrOutcomeUnknown
		}
		return c.buildAuthed(ctx, method, path, req.Body, accountHeaders(req.Body))
	})
	if err != nil {
		return nil, fmt.Errorf("cloudclient.Account %s: %w", req.Op, err)
	}
	return raw, nil
}

// accountHeaders sets the JSON content type on a request with a body.
func accountHeaders(body []byte) map[string]string {
	if body == nil {
		return nil
	}
	return map[string]string{"Content-Type": "application/json"}
}
