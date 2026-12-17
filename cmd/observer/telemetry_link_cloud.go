//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/config"
)

// telemetry_link_cloud.go is the network half of linking machines
// (telemetry_link.go), over the consent-gated cloud telemetry lane.

// telemetryLinkLane opens the lane for a link action after the local
// checks, and confirms the server serves linking (its config lists "link").
// The returned view carries the reason when linking cannot be used.
func telemetryLinkLane(ctx context.Context, cfg config.Config) (*cloudgateway.TelemetryLane, telemetryLinkView, error) {
	v := telemetryLinkView{Machines: []telemetryLinkMachine{}, Endpoint: cfg.Telemetry.EffectiveEndpoint()}
	if r := telemetryLinkPrecheck(cfg); r != "" {
		v.Reason = r
		return nil, v, errTelemetryLinkUnavailable
	}
	lane, err := openTelemetryLane(cfg, func() string {
		if !telemetryShouldStart(cfg) {
			return "off"
		}
		return cfg.Telemetry.EffectiveTier()
	})
	if err != nil {
		return nil, v, err
	}
	ok, err := lane.LinkSupported(ctx)
	if err != nil {
		return nil, v, fmt.Errorf("reach the telemetry server at %s: %w", v.Endpoint, err)
	}
	if !ok {
		v.Reason = fmt.Sprintf("The telemetry server at %s does not offer linking yet. Your machine's usage telemetry works as before.", v.Endpoint)
		return nil, v, errTelemetryLinkUnavailable
	}
	v.Supported, v.WebURL = true, telemetryLinkWebURL(cfg, "")
	return lane, v, nil
}

// fillTelemetryLinkView copies the server's answer into v and keeps the
// local copy of the code in step with it: a fresh code is saved, a code the
// server says was replaced is dropped.
func fillTelemetryLinkView(cfg config.Config, v telemetryLinkView, st cloudgateway.TelemetryLinkState) telemetryLinkView {
	v.Linked, v.Self, v.Days = st.Linked, st.Self, st.Days
	if st.ViewPath != "" {
		v.WebURL = telemetryLinkWebURL(cfg, st.ViewPath)
	}
	switch {
	case !st.Linked:
		removeTelemetryLinkCode(cfg)
	case st.Code != "":
		if code, ok := normalizeTelemetryLinkCode(st.Code); ok {
			_ = writeTelemetryLinkCode(cfg, code)
			v.Code = code
		}
	default:
		if code := readTelemetryLinkCode(cfg); code != "" {
			if telemetryLinkCodeHint(code) == st.CodeHint {
				v.Code = code
			} else {
				removeTelemetryLinkCode(cfg)
			}
		}
	}
	if v.Code != "" {
		v.WebURLWithCode = v.WebURL + "#code=" + url.QueryEscape(v.Code)
	}
	v.Machines = make([]telemetryLinkMachine, 0, len(st.Machines))
	for _, m := range st.Machines {
		v.Machines = append(v.Machines, telemetryLinkMachine{
			InstallID: m.InstallID, This: m.InstallID == st.Self, OS: m.OS, Arch: m.Arch,
			ClientVersion: m.ClientVersion, LastSeen: m.LastSeen, ActiveDays: m.ActiveDays,
			Sessions: m.Sessions, SessionHours: m.SessionHours, Tokens: m.Tokens,
			ToolCalls: m.ToolCalls, PromptCycles: m.PromptCycles, Errors: m.Errors,
		})
	}
	return v
}

// telemetryLinkStatus reads this machine's linked machines. With telemetry
// off it makes no network call and says how to turn it on.
func telemetryLinkStatus(parent context.Context, cfg config.Config) (telemetryLinkView, error) {
	ctx, cancel := telemetryLinkStatusCtx(parent)
	defer cancel()
	lane, v, err := telemetryLinkLane(ctx, cfg)
	if err != nil {
		return v, err
	}
	if !telemetryCloudRegistered(cfg) {
		// No registration of its own: in no group, and an older server
		// would create the record if asked (M4).
		return fillTelemetryLinkView(cfg, v, cloudgateway.TelemetryLinkState{}), nil
	}
	st, err := lane.OwnLinkState(ctx)
	if errors.Is(err, cloudgateway.ErrTelemetryNotRegistered) {
		// Nothing held, so in no group; asking created nothing (N1).
		clearTelemetryCloudRegistered(cfg)
		return fillTelemetryLinkView(cfg, v, cloudgateway.TelemetryLinkState{}), nil
	}
	if err != nil {
		return v, fmt.Errorf("read linked machines: %w", err)
	}
	markTelemetryCloudRegistered(cfg, time.Now())
	return fillTelemetryLinkView(cfg, v, st), nil
}

// telemetryLinkNew makes a new link code (creating the group when this
// machine is in none). The previous code stops working.
func telemetryLinkNew(parent context.Context, cfg config.Config) (telemetryLinkView, error) {
	ctx, cancel := telemetryLinkStatusCtx(parent)
	defer cancel()
	lane, v, err := telemetryLinkLane(ctx, cfg)
	if err != nil {
		return v, err
	}
	st, err := lane.LinkIssue(ctx)
	if err != nil {
		return v, fmt.Errorf("make a link code: %w", err)
	}
	markTelemetryCloudRegistered(cfg, time.Now())
	return fillTelemetryLinkView(cfg, v, st), nil
}

// telemetryLinkJoin links this machine using a code from another one.
func telemetryLinkJoin(parent context.Context, cfg config.Config, raw string) (telemetryLinkView, error) {
	code, ok := normalizeTelemetryLinkCode(raw)
	if !ok {
		return telemetryLinkView{Machines: []telemetryLinkMachine{}}, fmt.Errorf("that does not look like a link code; it starts with sbl- and has 20 letters and digits, such as sbl-7Q2MX-0K4RA-PZ9WE-H3VTN")
	}
	ctx, cancel := telemetryLinkStatusCtx(parent)
	defer cancel()
	lane, v, err := telemetryLinkLane(ctx, cfg)
	if err != nil {
		return v, err
	}
	st, err := lane.LinkJoin(ctx, code)
	if err != nil {
		if status, ec, ok := cloudgateway.TelemetryErrorCode(err); ok && status == 404 && ec == "link_code_invalid" {
			return v, fmt.Errorf("that link code is not valid, or it was replaced by a newer one; make a new code on your other machine")
		}
		return v, fmt.Errorf("join: %w", err)
	}
	markTelemetryCloudRegistered(cfg, time.Now())
	st.Code = code
	return fillTelemetryLinkView(cfg, v, st), nil
}

// telemetryLinkLeave unlinks this machine. It works with telemetry off (it
// is the person's own action on their own data), through the own-data lane:
// the kill switch stops it, and a machine the server holds no record for is
// in no group (TEL-2).
func telemetryLinkLeave(parent context.Context, cfg config.Config) (telemetryLinkView, error) {
	ctx, cancel := telemetryLinkStatusCtx(parent)
	defer cancel()
	if telemetryLoadToken(cfg) != "" {
		return telemetryLinkView{}, fmt.Errorf("this machine sends to a self-hosted telemetry server; it is not linked through the default service")
	}
	lane, err := ownTelemetryLane(cfg)
	if err != nil {
		return telemetryLinkView{}, err
	}
	var st cloudgateway.TelemetryLinkState
	if telemetryCloudRegistered(cfg) {
		// Only the earlier version's record is held otherwise: that key was
		// never in a group, and asking would create a record (M4).
		st, err = lane.OwnLinkLeave(ctx)
	}
	if errors.Is(err, cloudgateway.ErrTelemetryNotRegistered) {
		clearTelemetryCloudRegistered(cfg) // nothing held, so in no group
		st, err = cloudgateway.TelemetryLinkState{}, nil
	}
	if err != nil {
		return telemetryLinkView{}, fmt.Errorf("leave: %w", err)
	}
	removeTelemetryLinkCode(cfg)
	v := telemetryLinkView{Supported: true, Machines: []telemetryLinkMachine{}, Endpoint: cfg.Telemetry.EffectiveEndpoint(), WebURL: telemetryLinkWebURL(cfg, "")}
	return fillTelemetryLinkView(cfg, v, st), nil
}

// telemetryLinkRemove takes another machine out of this machine's group.
func telemetryLinkRemove(parent context.Context, cfg config.Config, installID string) (telemetryLinkView, error) {
	ctx, cancel := telemetryLinkStatusCtx(parent)
	defer cancel()
	lane, v, err := telemetryLinkLane(ctx, cfg)
	if err != nil {
		return v, err
	}
	if !telemetryCloudRegistered(cfg) {
		// No registration of its own, so in no group; nothing asked (M4).
		return v, fmt.Errorf("%s is not linked with this machine", installID)
	}
	st, err := lane.OwnLinkRemove(ctx, installID)
	if err != nil {
		if status, _, ok := cloudgateway.TelemetryErrorCode(err); ok && status == 404 {
			return v, fmt.Errorf("%s is not linked with this machine", installID)
		}
		return v, fmt.Errorf("remove: %w", err)
	}
	return fillTelemetryLinkView(cfg, v, st), nil
}
