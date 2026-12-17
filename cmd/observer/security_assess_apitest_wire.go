//go:build !sbo_omit_security

package main

import (
	"context"
	"log/slog"
	"path/filepath"
	"slices"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassessaccounts"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
	"github.com/marmutapp/superbased-observer/internal/secassessapinet"
)

// security_assess_apitest_wire.go is the cmd wiring of the API access tests (lane
// A5): it builds the dashapi.APITest seam the dashboard's routes use. The seam
// holds the daemon's lifetime context, the keychain-backed test accounts
// (secassessaccounts, service sbo-secassess-api-v1) and the ONE egress function of
// the tests: internal/secassessapinet's Sender, which dials only a loopback
// address. A token goes from the dashboard route into the keychain and from the
// keychain into the Sender's request header at send time, and nowhere else. With
// sbo_omit_security the module's packages are not linked and
// security_assess_apitest_wire_omit.go stands in.

// dashboardAPITest builds the seam. ctx is the daemon's root context and proxyPort the
// port this process's proxy is bound to (0: none).
func dashboardAPITest(ctx context.Context, cfg config.Config, proxyPort int) *dashapi.APITest {
	accounts := secassessaccounts.New(filepath.Join(filepath.Dir(cfg.Observer.DBPath), "secassess-api-accounts"), slog.Default())
	return &dashapi.APITest{
		Ctx:        ctx,
		NewSender:  apitestNewSender(accounts),
		StartToken: llmrtStartToken,
		Accounts: func(project string) map[string]dashapi.APITestAccount {
			out := map[string]dashapi.APITestAccount{}
			for slot, a := range accounts.Describe(project) {
				out[slot] = dashapi.APITestAccount{Label: a.Label, Kind: a.Kind, Header: a.Header}
			}
			return out
		},
		SameToken: func(project string) bool {
			return accounts.SameToken(project, secassessapi.SlotA, secassessapi.SlotB)
		},
		AccountProblem: secassessaccounts.Problem,
		SaveAccount: func(project, slot string, a dashapi.APITestNewAccount) error {
			return accounts.Save(project, slot, a.Label, a.Kind, a.Header, a.Token)
		},
		ClearAccount: accounts.Clear,
		Backend:      accounts.Backend,
		OwnPorts:     apitestOwnPorts(cfg, proxyPort),
	}
}

// apitestOwnPorts is the seam's answer to "which ports does Observer itself
// listen on": the ports the guard already keeps for the node's own dashboard and
// proxy (guardNodePorts: the configured proxy port, the dashboard address and the
// recorded dashboard listeners), the proxy port this process bound, and the TCP
// port of every other listener the daemon holds right now (the receivers, the
// browser listener, the endpoints, the tailnet backend: processDaemonListeners).
// Read each time it is asked, so a listener that started later is seen.
func apitestOwnPorts(cfg config.Config, proxyPort int) func() []int {
	node := guardNodePorts(cfg)
	return func() []int {
		ports := node()
		for _, p := range append([]int{proxyPort}, processDaemonListeners.tcpPorts()...) {
			if p > 0 && p <= 65535 && !slices.Contains(ports, p) {
				ports = append(ports, p)
			}
		}
		return ports
	}
}

// apitestNewSender builds the per-run sender over the accounts store: the
// credential of a slot is read from the keychain at the moment a request goes out.
func apitestNewSender(accounts *secassessaccounts.Store) func(t dashapi.APITestTarget) (func(context.Context, dashapi.APITestRequest) dashapi.APITestAnswer, func()) {
	return func(t dashapi.APITestTarget) (func(context.Context, dashapi.APITestRequest) dashapi.APITestAnswer, func()) {
		base := secassessapi.Base{Origin: t.Origin, Host: t.Host, Port: t.Port}
		s := secassessapinet.New(base, secassessapinet.Config{
			Timeout: time.Duration(t.TimeoutSeconds) * time.Second,
			MaxBody: t.MaxBodyKiB * 1024,
			Credential: func(slot string) (secassessapinet.Cred, bool) {
				c, ok := accounts.Get(t.Project, slot)
				if !ok {
					return secassessapinet.Cred{}, false
				}
				return secassessapinet.Cred{Header: c.Header, Value: c.Value(), Token: c.Token()}, true
			},
		})
		send := func(ctx context.Context, r dashapi.APITestRequest) dashapi.APITestAnswer {
			a := s.Send(ctx, secassessapi.Request{Account: r.Slot, Method: r.Method, Path: r.Path, Body: r.Body})
			out := dashapi.APITestAnswer{
				Status: a.Status, Body: a.Body, BodyBytes: a.BodyBytes, Truncated: a.Truncated, MS: a.MS, Failure: a.Failure,
			}
			for _, h := range a.ReqHeaders {
				out.ReqHeaders = append(out.ReqHeaders, dashapi.APITestHeader{N: h.N, V: h.V})
			}
			for _, h := range a.Headers {
				out.Headers = append(out.Headers, dashapi.APITestHeader{N: h.N, V: h.V})
			}
			return out
		}
		return send, s.Close
	}
}
