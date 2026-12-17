//go:build !sbo_omit_cloud_intelligence && !sbo_omit_telemetry

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/config"
)

// telemetry_view_cloud.go is the network half of view tokens
// (telemetry_view.go), over the cloud telemetry lane. Making, listing and
// revoking a token are the person's own actions on their own data (the
// lane's Own* calls). They need usage telemetry on (telemetryViewPrecheck,
// TEL-1): a view token shows what this machine sends, and asking for one
// with telemetry off would create the server record the person refused.

// errTelemetryViewNothingYet: the server holds no usage for this machine yet,
// so there is nothing for a view token to show. Asking never creates the
// record (N1); the first batch the sender uploads does.
var errTelemetryViewNothingYet = errors.New("the telemetry server holds no usage for this machine yet; make a view token after Observer has sent its first batch (about 15 minutes after telemetry starts)")

// telemetryViewLane opens the lane after the local check and confirms the
// server serves view tokens (its config lists "view").
func telemetryViewLane(ctx context.Context, cfg config.Config) (*cloudgateway.TelemetryLane, telemetryViewState, error) {
	st := telemetryViewState{Tokens: []telemetryViewToken{}, Endpoint: cfg.Telemetry.EffectiveEndpoint(), WebURL: telemetryViewWebURL(cfg, "")}
	if r := telemetryViewPrecheck(cfg); r != "" {
		st.Reason = r
		return nil, st, errTelemetryViewUnavailable
	}
	// With no registration of its own yet, the support check below reads only
	// the server's config, and each action answers locally (M4).
	lane, err := telemetrySupportLane(cfg)
	if err != nil {
		return nil, st, err
	}
	ok, err := lane.OwnViewSupported(ctx)
	if err != nil {
		return nil, st, fmt.Errorf("reach the telemetry server at %s: %w", st.Endpoint, err)
	}
	if !ok {
		st.Reason = fmt.Sprintf("The telemetry server at %s does not offer a web view of your own telemetry yet. `observer telemetry data` shows what it holds.", st.Endpoint)
		return nil, st, errTelemetryViewUnavailable
	}
	st.Supported = true
	return lane, st, nil
}

func telemetryViewTokenFrom(t cloudgateway.TelemetryViewToken) telemetryViewToken {
	return telemetryViewToken{ID: t.ID, Scope: t.Scope, Status: t.Status, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt}
}

func fillTelemetryViewState(cfg config.Config, st telemetryViewState, list cloudgateway.TelemetryViewTokens) telemetryViewState {
	if list.ViewPath != "" {
		st.WebURL = telemetryViewWebURL(cfg, list.ViewPath)
	}
	st.Tokens = make([]telemetryViewToken, 0, len(list.Tokens))
	for _, t := range list.Tokens {
		st.Tokens = append(st.Tokens, telemetryViewTokenFrom(t))
	}
	return st
}

// telemetryViewList is `observer telemetry view-token ls` (and GET
// /api/telemetry/view-token).
func telemetryViewList(parent context.Context, cfg config.Config) (telemetryViewState, error) {
	ctx, cancel := telemetryLinkStatusCtx(parent)
	defer cancel()
	lane, st, err := telemetryViewLane(ctx, cfg)
	if err != nil {
		return st, err
	}
	if !telemetryCloudRegistered(cfg) {
		return st, nil // nothing held, so no tokens; nothing asked (M4)
	}
	list, err := lane.OwnViewTokens(ctx)
	if errors.Is(err, cloudgateway.ErrTelemetryNotRegistered) {
		clearTelemetryCloudRegistered(cfg) // nothing held, so no tokens (N1)
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("list view tokens: %w", err)
	}
	markTelemetryCloudRegistered(cfg, time.Now())
	return fillTelemetryViewState(cfg, st, list), nil
}

// telemetryViewCreate is `observer telemetry view-token create` (and POST
// /api/telemetry/view-token/create): a new token and the page URL with the
// token in its fragment.
func telemetryViewCreate(parent context.Context, cfg config.Config, scope string, ttl time.Duration) (telemetryViewMinted, error) {
	ctx, cancel := telemetryLinkStatusCtx(parent)
	defer cancel()
	lane, st, err := telemetryViewLane(ctx, cfg)
	if err != nil {
		return telemetryViewMinted{telemetryViewState: st}, err
	}
	if !telemetryCloudRegistered(cfg) {
		return telemetryViewMinted{telemetryViewState: st}, errTelemetryViewNothingYet
	}
	m, err := lane.OwnViewTokenCreate(ctx, scope, ttl)
	if err != nil {
		if errors.Is(err, cloudgateway.ErrTelemetryNotRegistered) {
			clearTelemetryCloudRegistered(cfg)
			return telemetryViewMinted{telemetryViewState: st}, errTelemetryViewNothingYet
		}
		if status, code, ok := cloudgateway.TelemetryErrorCode(err); ok && status == 409 && code == "too_many_view_tokens" {
			return telemetryViewMinted{telemetryViewState: st}, fmt.Errorf("this machine already has 10 live view tokens; revoke one first (observer telemetry view-token ls, then revoke <id>)")
		}
		return telemetryViewMinted{telemetryViewState: st}, fmt.Errorf("make a view token: %w", err)
	}
	markTelemetryCloudRegistered(cfg, time.Now())
	if m.ViewPath != "" {
		st.WebURL = telemetryViewWebURL(cfg, m.ViewPath)
	}
	if list, lerr := lane.OwnViewTokens(ctx); lerr == nil {
		st = fillTelemetryViewState(cfg, st, list)
	}
	return telemetryViewMinted{telemetryViewState: st, Token: m.Token, OpenURL: telemetryViewOpenURL(st.WebURL, m.Token), Info: telemetryViewTokenFrom(m.Info)}, nil
}

// telemetryViewRevoke is `observer telemetry view-token revoke <id>|--all`
// (and POST /api/telemetry/view-token/revoke). id "" revokes every one.
func telemetryViewRevoke(parent context.Context, cfg config.Config, id string) (telemetryViewState, int, error) {
	ctx, cancel := telemetryLinkStatusCtx(parent)
	defer cancel()
	lane, st, err := telemetryViewLane(ctx, cfg)
	if err != nil {
		return st, 0, err
	}
	var n int
	if telemetryCloudRegistered(cfg) {
		n, err = lane.OwnViewTokenRevoke(ctx, id)
	} else {
		err = cloudgateway.ErrTelemetryNotRegistered // nothing asked (M4)
	}
	if errors.Is(err, cloudgateway.ErrTelemetryNotRegistered) {
		clearTelemetryCloudRegistered(cfg) // nothing held, so no tokens
		if id == "" {
			return st, 0, nil
		}
		return st, 0, fmt.Errorf("no view token %s on this machine (observer telemetry view-token ls lists them)", id)
	}
	if err != nil {
		if status, _, ok := cloudgateway.TelemetryErrorCode(err); ok && status == 404 {
			return st, 0, fmt.Errorf("no view token %s on this machine (observer telemetry view-token ls lists them)", id)
		}
		return st, 0, fmt.Errorf("revoke: %w", err)
	}
	list, err := lane.OwnViewTokens(ctx)
	if err != nil {
		return st, n, nil
	}
	return fillTelemetryViewState(cfg, st, list), n, nil
}
