package platformassistant

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
	"github.com/marmutapp/superbased-observer/internal/reserve"
)

// Terms is what a reserved turn must send: the bridge descriptor's provider
// fields (with credential "platform" and report_usage on) and the round
// budget it may use. The turn runs with exactly these, or the worst case the
// hold was sized for does not hold.
type Terms struct {
	// Provider is the preset id, Kind and BaseURL its wire kind and fixed
	// endpoint (the harness gateway pins the endpoint to its own table).
	Provider        string
	Kind            string
	BaseURL         string
	Model           string
	Effort          string
	Agent           string
	MaxOutputTokens int64
	MaxPromptTokens int64
	MaxRounds       int
	// Timeout is the turn's deadline (ChatInput.Timeout): the hold stays the
	// org's turn in flight for at least twice it.
	Timeout time.Duration
}

// Hold is an admitted turn. It is opaque to the chat turn except for Terms:
// the turn passes it back to Settle unchanged.
type Hold struct {
	// ID is the ledger's hold id.
	ID string
	// Org is the org the turn is for.
	Org string
	// EstimateUSD is the turn's worst case.
	EstimateUSD float64
	// Terms is what the turn must send.
	Terms Terms
	// price is the list price the turn settles at (the price in force when
	// it was reserved).
	price Price
}

// LedgerReserve is one reservation the ledger decides under its locks.
type LedgerReserve struct {
	Org         string
	Model       string
	Settings    Settings
	Allowance   Allowance
	Worst       WorstCase
	EstimateUSD float64
	// StaleAfter: an open hold older than this no longer counts as a turn in
	// flight (its turn died without settling); it still counts at its
	// estimate until the sweep reconciles it.
	StaleAfter time.Duration
	Now        time.Time
}

// Ledger is the store seam (pastore.Ledger on the host login): Reserve
// locks the windows, reads the Spend, decides through Request and the
// reserve core, and writes the hold when admitted; Close settles a hold by
// the reserve core's settle table, idempotently by id; ReconcileStale closes
// every hold left open since before a time at its estimate.
type Ledger interface {
	Reserve(ctx context.Context, in LedgerReserve) (holdID string, d reserve.Decision, err error)
	Close(ctx context.Context, holdID string, c reserve.Close, u *Usage, now time.Time) (reserve.Settlement, error)
	ReconcileStale(ctx context.Context, olderThan, now time.Time) (int, error)
}

// The meter's inputs, each injected by the composition (pasvc).
type (
	// SettingsSource returns the settings in force: the config overlaid by
	// the staff row of the availability envelope.
	SettingsSource func(ctx context.Context) (Settings, error)
	// AllowanceSource returns an org's plan allowance.
	AllowanceSource func(ctx context.Context, org string) (Allowance, error)
	// KillSwitch reports whether staff closed the assistant for an org (the
	// availability envelope's inference control on route RouteAssistant,
	// for the org or every org): true means closed.
	KillSwitch func(ctx context.Context, org string) (closed bool, err error)
	// GatewayReady reports whether the harness gateway can serve a turn
	// under s on the platform key (ChoiceStatus over its /healthz report:
	// the harness served, tenant-safe and taking the platform key, a usable
	// key for the provider, the harness speaking the provider's wire and
	// taking the effort). Not ready, or not known, means unavailable: no
	// question is spent on a gateway that cannot answer. A not-ready answer
	// carries its reason.
	GatewayReady func(ctx context.Context, s Settings) (ready bool, reason pc.AssistantReason, err error)
)

// RouteAssistant is the inference route the staff kill switch names in the
// availability envelope's org_controls (a platform-wide row closes it for
// every org).
const RouteAssistant = "assistant"

// DefaultStaleAfter is how long an open hold counts as a turn in flight: at
// least twice the longest turn deadline a setting allows (MaxTurnTimeout),
// so the org's slot is never freed while its turn still runs.
const DefaultStaleAfter = 2 * MaxTurnTimeout

// Meter is the ONE entry seam of the chat turn on the platform key: Reserve
// before the turn, Settle after it. It is safe for concurrent use (it holds
// no state of its own; the ledger serializes).
type Meter struct {
	Settings   SettingsSource
	Allowance  AllowanceSource
	KillSwitch KillSwitch
	// GatewayReady is the harness gateway's platform report.
	GatewayReady GatewayReady
	Ledger       Ledger
	// Now is the clock (time.Now when nil).
	Now func() time.Time
	// StaleAfter overrides DefaultStaleAfter when positive; it is never
	// below twice the turn deadline (staleAfter).
	StaleAfter time.Duration
}

// staleAfter is the stale horizon for a turn of deadline timeout: the
// configured horizon, never below twice the deadline.
func (m *Meter) staleAfter(timeout time.Duration) time.Duration {
	stale := m.StaleAfter
	if stale <= 0 {
		stale = DefaultStaleAfter
	}
	return max(stale, 2*timeout)
}

func (m *Meter) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

// fail is the member-facing refusal of a failed input read, with the cause
// kept for the caller's log (CapError.Cause; Error never carries it).
func fail(cause error) error {
	ce := Refusal(CapUnavailable)
	ce.cause = cause
	return ce
}

// gatewayDown is the refusal when the harness gateway (the org-assistant
// sidecar) cannot serve the turn: still CapUnavailable (fail closed, a 503),
// but in words that name that cause (GatewayDownWords) rather than the
// allowance, with the internal cause kept for the caller's log only.
func gatewayDown(cause error) error {
	ce := Refusal(CapUnavailable)
	ce.Message = GatewayDownWords + byok
	ce.cause = cause
	return ce
}

// Reserve admits one turn of org on the platform key, or refuses it. A
// refusal is always a *CapError (errors.As), carrying the sentence the
// member is told; the org's own key is unaffected. Every input it cannot
// read fails closed.
func (m *Meter) Reserve(ctx context.Context, org string, w WorstCase) (Hold, error) {
	if strings.TrimSpace(org) == "" {
		return Hold{}, fail(errors.New("platformassistant.Reserve: an org is required"))
	}
	if m.Settings == nil || m.Allowance == nil || m.KillSwitch == nil || m.GatewayReady == nil || m.Ledger == nil {
		return Hold{}, fail(errors.New("platformassistant.Reserve: the meter is not wired"))
	}
	s, err := m.Settings(ctx)
	if err != nil {
		return Hold{}, fail(fmt.Errorf("platformassistant.Reserve: settings: %w", err))
	}
	if err := s.Validate(); err != nil {
		return Hold{}, fail(fmt.Errorf("platformassistant.Reserve: %w", err))
	}
	if !s.Enabled {
		return Hold{}, Refusal(CapOff)
	}
	closed, err := m.KillSwitch(ctx, org)
	if err != nil {
		return Hold{}, fail(fmt.Errorf("platformassistant.Reserve: kill switch: %w", err))
	}
	if closed {
		return Hold{}, Refusal(CapOff)
	}
	a, err := m.Allowance(ctx, org)
	if err != nil {
		return Hold{}, fail(fmt.Errorf("platformassistant.Reserve: allowance: %w", err))
	}
	if !a.Entitled {
		return Hold{}, Refusal(CapNotEntitled)
	}
	ready, reason, err := m.GatewayReady(ctx, s)
	if err != nil {
		return Hold{}, gatewayDown(fmt.Errorf("platformassistant.Reserve: gateway: %w", err))
	}
	if !ready {
		return Hold{}, gatewayDown(fmt.Errorf("platformassistant.Reserve: the harness gateway cannot serve this choice: %s", Words(reason)))
	}
	rounds := w.rounds(s)
	est := EstimateUSD(s, rounds)
	stale := m.staleAfter(s.TurnTimeout)
	id, d, err := m.Ledger.Reserve(ctx, LedgerReserve{
		Org: org, Model: s.Model, Settings: s, Allowance: a, Worst: WorstCase{PromptBytes: w.PromptBytes, Rounds: rounds},
		EstimateUSD: est, StaleAfter: stale, Now: m.now(),
	})
	if err != nil {
		return Hold{}, fail(fmt.Errorf("platformassistant.Reserve: ledger: %w", err))
	}
	if ce := Explain(d); ce != nil {
		return Hold{}, ce
	}
	return Hold{
		ID: id, Org: org, EstimateUSD: est, price: s.Price,
		Terms: Terms{
			Provider: s.Provider, Kind: s.Kind, BaseURL: s.BaseURL, Model: s.Model, Effort: s.Effort, Agent: s.DefaultAgent,
			MaxOutputTokens: s.MaxOutputTokens, MaxPromptTokens: s.MaxPromptTokens, MaxRounds: rounds,
			Timeout: s.TurnTimeout,
		},
	}, nil
}

// Settle closes a turn's hold on the usage the gateway reported (nil when it
// reported none): closeRules decide. Settling a hold twice is a no-op.
func (m *Meter) Settle(ctx context.Context, h Hold, u *Usage) error {
	if h.ID == "" {
		return errors.New("platformassistant.Settle: the hold has no id")
	}
	if m.Ledger == nil {
		return errors.New("platformassistant.Settle: the meter is not wired")
	}
	c, _ := CloseFor(u, h.price)
	if _, err := m.Ledger.Close(ctx, h.ID, c, u, m.now()); err != nil {
		return fmt.Errorf("platformassistant.Settle: %w", err)
	}
	return nil
}

// Sweep reconciles every hold left open longer than the stale horizon at its
// estimate (a turn that died without settling). Run it on a ticker.
func (m *Meter) Sweep(ctx context.Context) (int, error) {
	if m.Ledger == nil {
		return 0, errors.New("platformassistant.Sweep: the meter is not wired")
	}
	// The longest deadline any setting allows: a sweep never reconciles a
	// hold whose turn may still be running.
	stale := m.staleAfter(MaxTurnTimeout)
	now := m.now()
	return m.Ledger.ReconcileStale(ctx, now.Add(-stale), now)
}
