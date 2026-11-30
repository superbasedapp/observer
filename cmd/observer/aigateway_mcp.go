//go:build !sbo_omit_integration_mcp_server

package main

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"

	"github.com/marmutapp/superbased-observer/internal/aigwadmin"
	"github.com/marmutapp/superbased-observer/internal/aigwmcp"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/credscrub"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// aigateway_mcp.go composes the AI gateway tools (internal/aigwmcp, lane
// AIGW-D) into `observer serve`. They are added only while this machine is
// signed in to an organization: with no enrolment there is no gateway to
// set up; and only with [aigateway].mcp_tools on (default off) and the
// org.client component active. MCP itself stays opt-in (observer init).
//
// Each call resolves the admin API token afresh from the keychain `observer
// aigateway token set` writes; never from the environment or a tool's
// arguments. No tool writes: the writes return the terminal command.

// aigatewayMCPTools returns the tools to add, none on a machine that is not
// signed in.
func aigatewayMCPTools(cfg config.Config, database *sql.DB, logger *slog.Logger) []securityMCPTool {
	// Off unless the person turned [aigateway].mcp_tools on (the tools cost
	// schema tokens every turn) and the org client component is active in
	// this edition and configuration (review item 3).
	if !cfg.AIGateway.MCPTools || !componentSnapshotForConfig(cfg).ModuleActive("org.client") {
		return nil
	}
	st := store.New(database)
	client := orgclient.New(cfg.OrgClient, st, nil, version, nil, logger)
	if _, err := client.SignedInOrg(context.Background()); err != nil {
		return nil
	}
	deps := aigwmcp.Deps{DetectKey: aigwDetectKey, Open: func(ctx context.Context) (aigwmcp.Session, error) {
		org, err := client.SignedInOrg(ctx)
		if err != nil {
			return aigwmcp.Session{}, errors.New("this machine is no longer signed in to an organization")
		}
		token, err := aigwMCPToken(cfg)
		if err != nil {
			return aigwmcp.Session{}, err
		}
		call := func(ctx context.Context, method, path string, body []byte) (aigwadmin.Reply, error) {
			rep, err := client.AIGatewayAdmin(ctx, token.Reveal(), method, path, body)
			return aigwadmin.Reply{Status: rep.Status, Body: rep.Body}, err
		}
		return aigwmcp.Session{Service: aigwadmin.Service{Call: call, Redactions: []string{token.Reveal()}}, UserID: org.UserID, OrgName: org.OrgName, OrgURL: org.URL}, nil
	}}
	var out []securityMCPTool
	for _, t := range aigwmcp.Tools(deps) {
		out = append(out, t)
	}
	if logger != nil {
		logger.Info("aigateway: MCP tools registered", "count", len(out))
	}
	return out
}

// aigwDetectKey binds the tools' key refusal to the ONE credential detector,
// internal/credscrub (lane AIGW-C), in its Strict mode (the chat gate's): a
// key-shaped token anywhere in s, a credential-named field when s is a JSON
// document, a URL credential. The reason is the rule's name, never the
// value. aigwmcp.DefaultDetectKey stays only as the seam's nil fallback.
func aigwDetectKey(s string) (string, bool) {
	f, found := credscrub.Find(s, credscrub.Strict)
	if !found {
		return "", false
	}
	return f.Rule, true
}

// aigwMCPToken reads the admin token from this machine's keychain only
// (review item 1): never from the environment, which an AI client's MCP
// entry, and so the agent, can set.
func aigwMCPToken(cfg config.Config) (aigwadmin.Token, error) {
	var inputs []aigwadmin.Input
	if v, err := aigwKeystore(cfg).Get(aigwadmin.KeystoreRecord); err == nil {
		inputs = append(inputs, aigwadmin.Input{Source: aigwadmin.SourceKeychain, Present: true, Value: v})
	}
	tok, err := aigwadmin.ResolveToken(inputs)
	if errors.Is(err, aigwadmin.ErrNoToken) {
		return tok, errors.New("no organization admin API token on this machine: ask the user to run `observer aigateway token set` in their own terminal and paste a token with admin:aigateway (never paste it into the AI client)")
	}
	return tok, err
}
