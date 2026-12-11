package cloudclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// Linked machines on the telemetry lane: a person links their machines with
// a link code so they show together (in Observer and on the server's
// /machines page). The code lets another machine join and lets a browser see
// the group's content-free usage counts; it is never a credential for this
// install (every call here still carries the telemetry token and a proof).

// TelemetryLinkFeature is the /v1/telemetry/config feature that says the
// server serves the link routes.
const TelemetryLinkFeature = "link"

// TelemetryLinkMachine is one linked machine and its content-free summary.
type TelemetryLinkMachine struct {
	InstallID     string    `json:"install_id"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	ClientVersion string    `json:"client_version"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	JoinedAt      time.Time `json:"joined_at"`
	ActiveDays    int64     `json:"active_days"`
	Sessions      int64     `json:"sessions"`
	SessionHours  float64   `json:"session_hours"`
	Tokens        int64     `json:"tokens"`
	ToolCalls     int64     `json:"tool_calls"`
	PromptCycles  int64     `json:"prompt_cycles"`
	Errors        int64     `json:"errors"`
}

// TelemetryLinkState is this install's link group as the server sees it.
// Code is set only on the answer that issued it (the server keeps a hash);
// CodeHint fingerprints the group's current code.
type TelemetryLinkState struct {
	Linked   bool                   `json:"linked"`
	Self     string                 `json:"self"`
	Days     int                    `json:"days"`
	Machines []TelemetryLinkMachine `json:"machines"`
	CodeHint string                 `json:"code_hint"`
	ViewPath string                 `json:"view_path"`
	Code     string                 `json:"code,omitempty"`
}

// LinkState reads this install's link group.
func (c *TelemetryClient) LinkState(ctx context.Context) (TelemetryLinkState, error) {
	var st TelemetryLinkState
	err := c.authed(ctx, http.MethodGet, "/v1/telemetry/link", nil, nil, &st)
	return st, err
}

// LinkIssue gives this install's group a new link code, creating the group
// when the install is in none. The previous code stops working.
func (c *TelemetryClient) LinkIssue(ctx context.Context) (TelemetryLinkState, error) {
	var st TelemetryLinkState
	err := c.authed(ctx, http.MethodPost, "/v1/telemetry/link", []byte(`{}`), map[string]string{"Content-Type": "application/json"}, &st)
	return st, err
}

// LinkJoin joins the group whose current code is code.
func (c *TelemetryClient) LinkJoin(ctx context.Context, code string) (TelemetryLinkState, error) {
	body, _ := json.Marshal(map[string]string{"code": code})
	var st TelemetryLinkState
	err := c.authed(ctx, http.MethodPost, "/v1/telemetry/link/join", body, map[string]string{"Content-Type": "application/json"}, &st)
	return st, err
}

// LinkLeave takes this install out of its group.
func (c *TelemetryClient) LinkLeave(ctx context.Context) (TelemetryLinkState, error) {
	var st TelemetryLinkState
	err := c.authed(ctx, http.MethodDelete, "/v1/telemetry/link", nil, nil, &st)
	return st, err
}

// LinkRemove removes another install from this install's group.
func (c *TelemetryClient) LinkRemove(ctx context.Context, installID string) (TelemetryLinkState, error) {
	var st TelemetryLinkState
	err := c.authed(ctx, http.MethodDelete, "/v1/telemetry/link/machines/"+url.PathEscape(installID), nil, nil, &st)
	return st, err
}
