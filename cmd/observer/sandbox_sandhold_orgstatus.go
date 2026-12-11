//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// sandbox_sandhold_orgstatus.go says, from local facts only, which
// connection the SandHold row uses and why the org connection is or is not
// available (SandHold phase 3): the same words for `observer sandbox
// status` (the row's hint) and the dashboard's SandHold card. The probe
// never calls the node or the STS: what only a call can tell (a role
// without use:sandbox, Agent Access or the node not answering) comes from
// the last `connect --org` that failed, kept beside the connection record.

// The org connection's closed reasons.
const (
	sandholdOrgConnected        = "connected"
	sandholdOrgAvailable        = "available"
	sandholdOrgNotInBuild       = "not_in_build"
	sandholdOrgNotEnrolled      = "not_enrolled"
	sandholdOrgAgentAccessOff   = "agent_access_off"
	sandholdOrgNoUseSandbox     = "no_use_sandbox"
	sandholdOrgSTSUnreachable   = "agent_access_unreachable"
	sandholdOrgNodeUnreachable  = "node_unreachable"
	sandholdOrgNodeRefused      = "node_refused"
	sandholdOrgNoPublishedNode  = "no_published_node"
	sandholdOrgKeyStore         = "key_store_unavailable"
	sandholdOrgRegistration     = "registration_refused"
	sandholdOrgServerUnreach    = "org_server_unreachable"
	sandholdOrgChanged          = "org_changed"
	sandholdOrgEnrolmentUnknown = -1
)

// sandholdOrgFacts are what the org connection's state is decided from.
type sandholdOrgFacts struct {
	// built: this build has the org connection (the Agent Access relay).
	built bool
	// enrolled: 1 yes, 0 no, sandholdOrgEnrolmentUnknown when not read.
	enrolled int
	pub      config.TerminalSandboxSandHoldPublished
	conn     *sandhold.Connection
	last     *sandholdOrgCheck
	// enr is the enrolment in force when it was read (nil when not read or
	// not enrolled; enrolled says which).
	enr *store.Enrolment
}

// sandholdOrgState is the org connection's state for people.
type sandholdOrgState struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason"`
	Why       string `json:"why"`
	// Node is the organization's published node ("" for none); Required:
	// the organization requires the org connection.
	Node     string `json:"node,omitempty"`
	Required bool   `json:"required,omitempty"`
}

// sandholdOrgRules decide the state, walked top-down.
var sandholdOrgRules = []struct {
	reason string
	when   func(f sandholdOrgFacts) bool
	words  func(f sandholdOrgFacts) string
	ok     bool
}{
	// An org connection made through an organization this machine is no
	// longer enrolled with (a switch, or the enrolment gone without a
	// leave): every run refuses it, so it never reads as connected.
	{sandholdOrgChanged, func(f sandholdOrgFacts) bool {
		return f.conn.ViaOrg() && (f.enrolled == 0 || (f.enr != nil && !sandholdSameOrg(f.conn, f.enr)))
	}, func(f sandholdOrgFacts) string {
		return "the org connection to " + f.conn.URL + " was made through an Observer organization this machine is no longer enrolled with; connect again: observer sandbox connect --org (or observer sandbox disconnect)"
	}, false},
	// Connected, unless a connect --org failed since: the record stays,
	// but the failure is what the next run meets.
	{sandholdOrgConnected, func(f sandholdOrgFacts) bool {
		return f.conn.ViaOrg() && (f.last == nil || f.last.At.Before(f.conn.ConnectedAt))
	}, func(f sandholdOrgFacts) string {
		return "connected through your Observer org to " + f.conn.URL + " (no key kept)"
	}, true},
	{sandholdOrgNotInBuild, func(f sandholdOrgFacts) bool { return !f.built }, func(sandholdOrgFacts) string {
		return "this build has no org connection (the Agent Access relay is not in it)"
	}, false},
	{sandholdOrgNotEnrolled, func(f sandholdOrgFacts) bool { return f.enrolled == 0 }, func(sandholdOrgFacts) string {
		return "this machine is not enrolled with an Observer org (observer org enroll <url> <token>)"
	}, false},
	{sandholdOrgAgentAccessOff, func(f sandholdOrgFacts) bool {
		return f.pub.Offered && f.pub.Issuer == ""
	}, func(sandholdOrgFacts) string {
		return "your organization's Agent Access is off, so it issues no token for the SandHold node; ask your org admin"
	}, false},
	{sandholdOrgNoUseSandbox, func(f sandholdOrgFacts) bool { return f.last.is(sandholdOrgNoUseSandbox) }, func(f sandholdOrgFacts) string {
		return "your organization refused a token for the node at the last try (" + f.last.when() + "): your role needs use:sandbox (the Sandbox User role); then run observer sandbox connect --org"
	}, false},
	{sandholdOrgSTSUnreachable, func(f sandholdOrgFacts) bool { return f.last.is(sandholdOrgSTSUnreachable) }, func(f sandholdOrgFacts) string {
		return "your organization's Agent Access could not be reached at the last try (" + f.last.when() + "); try again: observer sandbox connect --org"
	}, false},
	{sandholdOrgKeyStore, func(f sandholdOrgFacts) bool { return f.last.is(sandholdOrgKeyStore) }, func(f sandholdOrgFacts) string {
		return "this machine's Agent Access key or enrolment bearer could not be read at the last try (" + f.last.when() + "): the OS keychain is unavailable and the file fallback is unusable here"
	}, false},
	{sandholdOrgRegistration, func(f sandholdOrgFacts) bool { return f.last.is(sandholdOrgRegistration) }, func(f sandholdOrgFacts) string {
		return "your org server refused this machine's Agent Access registration at the last try (" + f.last.when() + "), for example a revoked device or the device limit; ask your org admin, then run observer sandbox connect --org"
	}, false},
	{sandholdOrgServerUnreach, func(f sandholdOrgFacts) bool { return f.last.is(sandholdOrgServerUnreach) }, func(f sandholdOrgFacts) string {
		return "your org server could not be reached to register this machine's Agent Access key at the last try (" + f.last.when() + "); try again: observer sandbox connect --org"
	}, false},
	{sandholdOrgNodeUnreachable, func(f sandholdOrgFacts) bool { return f.last.is(sandholdOrgNodeUnreachable) }, func(f sandholdOrgFacts) string {
		return "the SandHold node did not answer at the last try (" + f.last.when() + "); try again: observer sandbox connect --org"
	}, false},
	{sandholdOrgNodeRefused, func(f sandholdOrgFacts) bool { return f.last.is(sandholdOrgNodeRefused) }, func(f sandholdOrgFacts) string {
		return "the SandHold node refused your organization's token at the last try (" + f.last.when() + "): is the node joined to your org?"
	}, false},
	{sandholdOrgNoPublishedNode, func(f sandholdOrgFacts) bool { return !f.pub.Offered }, func(sandholdOrgFacts) string {
		return "your organization publishes no SandHold node here; observer sandbox connect --org <node-url> works when your org server issues the tokens"
	}, true},
	{sandholdOrgAvailable, func(sandholdOrgFacts) bool { return true }, func(f sandholdOrgFacts) string {
		return "available for " + f.pub.NodeURL + ": observer sandbox connect --org"
	}, true},
}

// sandholdOrgStateFor decides the state. Pure.
func sandholdOrgStateFor(f sandholdOrgFacts) sandholdOrgState {
	s := sandholdOrgState{Node: f.pub.NodeURL, Required: f.pub.Offered && f.pub.RequireOrgConnection}
	for _, r := range sandholdOrgRules {
		if r.when(f) {
			s.Available, s.Reason, s.Why = r.ok, r.reason, sandhold.PlainLine(r.words(f))
			return s
		}
	}
	return s
}

// sandholdOrgEnv loads what `connect --org` decides from: the effective
// sandbox config (with the managed body when in force) and the enrolment.
// A machine with no node database holds no enrolment (nil); a database that
// cannot be opened or read is an error ("could not be checked"), never "no
// longer enrolled" (SH3 round 4 note 3).
var sandholdOrgEnv = func(ctx context.Context, cfgPath string) (config.TerminalSandboxSandHoldPublished, *store.Enrolment, error) {
	cfg, gov, err := config.LoadGovernance(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		return config.TerminalSandboxSandHoldPublished{}, nil, fmt.Errorf("load config: %w", err)
	}
	pub := cliEffectiveSandboxConfig(ctx, cfg, gov.PinsInForce).SandHold.Published
	_, database, cleanup, err := loadConfigAndDBNoCreate(ctx, cfgPath)
	defer cleanup()
	switch {
	case errors.Is(err, errNoNodeDatabase):
		return pub, nil, nil
	case err != nil:
		return pub, nil, fmt.Errorf("the enrolment could not be read: %w", err)
	case database == nil:
		return pub, nil, errors.New("the enrolment could not be read: no database was opened")
	}
	enr, err := store.New(database).LoadEnrolment(ctx)
	if err != nil {
		return pub, nil, fmt.Errorf("the enrolment could not be read: %w", err)
	}
	return pub, enr, nil
}

// ---- leaving the organization ---------------------------------------------

func init() {
	leaveCleanups = append(leaveCleanups, sandholdLeaveCleanup)
	enrolCleanups = append(enrolCleanups, sandholdEnrolCleanup)
}

// sandholdEnrolCleanup ends an org connection made through another
// organization when this machine enrols in a new one (a direct switch, no
// leave in between): the record and the last failed check go. An org
// connection through the same organization, and a direct sign-in, stay.
func sandholdEnrolCleanup(cfg config.Config, enr *store.Enrolment) (string, error) {
	dir := sandholdObserverDir(cfg)
	conn, err := sandholdLoadConnection(dir)
	if err != nil || !conn.ViaOrg() || sandholdSameOrg(conn, enr) {
		return "", nil
	}
	sandholdRecordOrgCheck(dir, "", time.Now())
	if err := sandholdForget(dir); err != nil {
		return "", fmt.Errorf("the SandHold org connection to %s, made through your former organization, was not removed (%w); run: observer sandbox disconnect", conn.URL, err)
	}
	return "Removed the SandHold org connection to " + conn.URL + " (it was made through your former organization).", nil
}

// sandholdLeaveCleanup ends an org connection when the machine leaves its
// organization: the record and the last failed check go (no key was ever
// kept), so the row no longer reads as connected through an organization
// this machine is not in. A direct sign-in is the person's own and stays.
func sandholdLeaveCleanup(cfg config.Config) (string, error) {
	dir := sandholdObserverDir(cfg)
	sandholdRecordOrgCheck(dir, "", time.Now())
	conn, err := sandholdLoadConnection(dir)
	if err != nil || !conn.ViaOrg() {
		return "", nil
	}
	if err := sandholdForget(dir); err != nil {
		return "", fmt.Errorf("the SandHold org connection to %s was not removed (%w); run: observer sandbox disconnect", conn.URL, err)
	}
	return "Removed the SandHold org connection to " + conn.URL + " (it was made through this organization).", nil
}

// ---- the last failed connect --org ------------------------------------------

// sandholdOrgCheck is the last `connect --org` that failed: when and the
// closed reason (no token, no error text).
type sandholdOrgCheck struct {
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

func (c *sandholdOrgCheck) is(reason string) bool { return c != nil && c.Reason == reason }

func (c *sandholdOrgCheck) when() string {
	if c == nil {
		return ""
	}
	return c.At.UTC().Format("2 Jan 15:04 UTC")
}

func sandholdOrgCheckPath(observerDir string) string {
	return filepath.Join(sandholdDir(observerDir), "org-check.json")
}

// sandholdLoadOrgCheck reads the last failed check (nil when none).
func sandholdLoadOrgCheck(observerDir string) *sandholdOrgCheck {
	b, err := hostedReadOwned(sandholdOrgCheckPath(observerDir))
	if err != nil {
		return nil
	}
	var c sandholdOrgCheck
	if json.Unmarshal(b, &c) != nil || c.Reason == "" {
		return nil
	}
	return &c
}

// sandholdRecordOrgCheck keeps (reason != "") or clears the last failed
// check. Best effort: a status line is all it feeds.
func sandholdRecordOrgCheck(observerDir, reason string, now time.Time) {
	defer dropSandboxProbeCache()
	_ = hostedWithState(observerDir, reason != "", func() error {
		if reason == "" {
			err := os.Remove(sandholdOrgCheckPath(observerDir))
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		return hostedWriteOwned(sandholdOrgCheckPath(observerDir), sandholdOrgCheck{At: now.UTC(), Reason: reason})
	})
}

// sandholdOrgHint is the row's "org connection: ..." phrase for `observer
// sandbox status`, from local facts only (the published body in the
// effective config, the connection record, the last failed check): ""
// when the organization publishes no node, this machine is not connected
// through it and no org connect has failed (or the one that failed did so
// because the machine is not enrolled), so an individual node's row reads
// as before.
func sandholdOrgHint(observerDir string, pub config.TerminalSandboxSandHoldPublished) string {
	conn, _ := sandholdLoadConnection(observerDir)
	last := sandholdLoadOrgCheck(observerDir)
	if !pub.Offered && !conn.ViaOrg() && (last == nil || last.is(sandholdOrgNotEnrolled)) {
		return ""
	}
	st := sandholdOrgStateFor(sandholdOrgFacts{
		built: sandholdOrgCredential != nil, enrolled: sandholdOrgEnrolmentUnknown, pub: pub, conn: conn, last: last,
	})
	h := "org connection: " + st.Why
	if st.Required && st.Reason != sandholdOrgConnected {
		h += " (your organization requires it)"
	}
	return h
}

// sandholdJoinHint appends the org phrase to the row's own hint.
func sandholdJoinHint(hint, org string) string {
	switch {
	case org == "":
		return hint
	case hint == "":
		return org
	}
	return strings.TrimRight(hint, ". ") + "; " + org
}

// sandholdOrgView is the dashboard card's org connection state: the
// effective config and the enrolment are read, nothing is called.
func sandholdOrgView(ctx context.Context, cfgPath, observerDir string) *sandholdOrgState {
	pub, enr, err := sandholdOrgEnv(ctx, cfgPath)
	if err != nil {
		return nil
	}
	conn, _ := sandholdLoadConnection(observerDir)
	enrolled := 0
	if enr != nil {
		enrolled = 1
	}
	st := sandholdOrgStateFor(sandholdOrgFacts{
		built: sandholdOrgCredential != nil, enrolled: enrolled, pub: pub, conn: conn, last: sandholdLoadOrgCheck(observerDir), enr: enr,
	})
	return &st
}

// sandholdSameOrg reports that an org connection was made through the
// Observer organization of this enrolment: the same org id and the same
// org server origin. A connection that recorded no organization (made
// before it was recorded) is never the same.
func sandholdSameOrg(conn *sandhold.Connection, enr *store.Enrolment) bool {
	if conn == nil || enr == nil || conn.ObserverOrgServer == "" || conn.ObserverOrgID != enr.OrgID {
		return false
	}
	a, errA := url.Parse(conn.ObserverOrgServer)
	b, errB := url.Parse(enr.OrgServerURL)
	return errA == nil && errB == nil && a.Host != "" && strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}
