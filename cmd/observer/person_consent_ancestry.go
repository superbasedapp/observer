//go:build !sbo_omit_terminals

package main

import (
	"context"
	"database/sql"
	"os"

	"github.com/marmutapp/superbased-observer/internal/agentlaunch"
	"github.com/marmutapp/superbased-observer/internal/termrun"
)

// person_consent_ancestry.go gives the consent-verb refusal
// (person_consent.go) the full judgement of this CLI process where the
// terminals component is in the build: the launch attribution's own reader
// (launch_initiator.go; one ancestry walker, peerproc.Ancestors), which
// asks, nearest first, whether an ancestor is a live agent session's
// process (the session bridge, written at an agent's SessionStart hook), and
// reads the agent session marker from this process's and its ancestors'
// environment (Linux). Without the component only this process's own
// environment is read (envMarkerCaller).

func init() { thisProcessCaller = ancestryConsentCaller }

// ancestryConsentCaller is thisProcessCaller with the terminals component.
// This process's own marker decides first, with no database opened; the
// node database is opened only if it already exists (never created for a
// refusal), and a node with none is judged without the session bridge.
func ancestryConsentCaller(ctx context.Context, configPath string) consentCaller {
	if c := envMarkerCaller(ctx, configPath); c.agent {
		return c
	}
	var database *sql.DB
	if _, d, cleanup, err := loadConfigAndDBNoCreate(ctx, configPath); err == nil {
		database = d
		defer cleanup()
	}
	return consentCallerVia(ctx, withProcessReaders(launchInitiator{liveSession: liveSessionFor(database)}), os.Getpid())
}

// consentCallerVia judges pid through l, the way a foreground CLI launch is
// attributed (agentlaunch.FrontCLI; the whole chain, no daemon to cut at).
func consentCallerVia(ctx context.Context, l launchInitiator, pid int) consentCaller {
	a := agentlaunch.Attribute(l.facts(ctx, agentlaunch.FrontCLI, pid, false, ""))
	return consentCaller{agent: a.Origin.Initiator == termrun.InitiatorAgent, session: a.Origin.ParentSessionID, rule: a.Rule}
}
