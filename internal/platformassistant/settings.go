package platformassistant

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

// HardMaxPromptTokens is the bound no setting may raise: every provider call
// of the platform assistant stays under 100K prompt tokens, past which
// claude-haiku-5-5 is priced five times higher (triage section 8, "Cost
// check"). A model's price entry may set a lower long-context threshold,
// never a higher one.
const HardMaxPromptTokens int64 = 100_000

// The defaults of ruling R-FB-4 and the triage's cost check. The one place
// these numbers live: the config's zero values resolve to them, and the
// tests and the docs read them from here.
const (
	DefaultKind              = "anthropic"
	DefaultModel             = "claude-haiku-5-5"
	DefaultEffort            = "high"
	DefaultAgent             = "pi"
	DefaultQuestionsPerMonth = 20
	DefaultOrgDailyUSD       = 0.50
	DefaultGlobalDailyUSD    = 20.0
	DefaultTurnsInFlight     = 1
	DefaultMaxOutputTokens   = 4096
	DefaultMaxRounds         = 8
	// DefaultTurnTimeout is one platform turn's deadline. The stale horizon
	// of a hold (DefaultStaleAfter) is at least twice the longest allowed
	// deadline (MaxTurnTimeout), so the org's one-turn slot is never freed
	// while a turn still runs.
	DefaultTurnTimeout = 120 * time.Second
	// MaxTurnTimeout is the longest turn deadline a setting may ask for.
	MaxTurnTimeout = 5 * time.Minute
	// The list prices of claude-haiku-5-5 up to a 100K-token prompt (USD per
	// million tokens): input, output, a cache read (0.1x input) and a
	// five-minute cache write (1.25x input); five times that above it.
	DefaultPriceInPerMTok         = 0.10
	DefaultPriceOutPerMTok        = 0.50
	DefaultPriceCacheReadPerMTok  = 0.01
	DefaultPriceCacheWritePerMTok = 0.125
	DefaultLongContextFactor      = 5.0
)

// Price is a model's price entry: the list prices the worst case and the
// settled cost use (USD per million tokens) and the long-context rule (a
// call whose prompt passes LongContextTokens is priced LongContextFactor
// times higher). The prompt bound is never above LongContextTokens.
type Price struct {
	InPerMTok         float64
	OutPerMTok        float64
	CacheReadPerMTok  float64
	CacheWritePerMTok float64
	LongContextTokens int64
	LongContextFactor float64
}

// priceTable is the price entries the platform assistant knows. A model not
// listed runs only with an explicit entry from the config (all four prices
// and the long-context rule), so the model and its prices always move
// together.
var priceTable = map[string]Price{
	DefaultModel: {
		InPerMTok: DefaultPriceInPerMTok, OutPerMTok: DefaultPriceOutPerMTok,
		CacheReadPerMTok: DefaultPriceCacheReadPerMTok, CacheWritePerMTok: DefaultPriceCacheWritePerMTok,
		LongContextTokens: HardMaxPromptTokens, LongContextFactor: DefaultLongContextFactor,
	},
}

// PriceFor returns the price entry the table holds for model.
func PriceFor(model string) (Price, bool) {
	p, ok := priceTable[model]
	return p, ok
}

// Settings is the platform assistant in force: what the turn sends (kind,
// model, effort, agent, bounds) and the caps the meter holds it to.
type Settings struct {
	// Enabled is false when the config leaves the assistant off or staff
	// switched it off: no turn is served on the platform key.
	Enabled bool
	// Kind is the provider kind (the org provider vocabulary): anthropic.
	Kind string
	// Model is the platform model id. It is the config's alone: staff never
	// change it, so it never moves without its price entry.
	Model string
	// PricedFor is the model Price is the entry of: Validate refuses
	// settings whose PricedFor is not Model.
	PricedFor string
	// Effort is the reasoning effort the turn asks for (KnownEfforts).
	Effort string
	// DefaultAgent is the harness gateway adapter the turn runs on.
	DefaultAgent string
	// QuestionsPerMonth is the staff cap on one org's questions per UTC
	// month; the plan's allowance applies too, the lower one wins.
	QuestionsPerMonth int64
	// OrgDailyUSD is one org's spend cap per UTC day.
	OrgDailyUSD float64
	// GlobalDailyUSD is the platform's spend cap per UTC day across every
	// org.
	GlobalDailyUSD float64
	// TurnsInFlight is how many of one org's turns may run at once (1: one
	// turn at a time).
	TurnsInFlight int64
	// MaxPromptTokens bounds every provider call's prompt (at most
	// HardMaxPromptTokens and the price entry's LongContextTokens).
	MaxPromptTokens int64
	// MaxOutputTokens caps every provider call's output.
	MaxOutputTokens int64
	// MaxRounds bounds one turn's tool rounds on the platform key (the
	// org's own round setting may be lower; it is never higher here).
	MaxRounds int
	// TurnTimeout is one turn's deadline (at most MaxTurnTimeout).
	TurnTimeout time.Duration
	// Price is the model's price entry.
	Price Price
}

// Defaults returns the settings of ruling R-FB-4 with the assistant off.
func Defaults() Settings {
	p, _ := PriceFor(DefaultModel)
	return Settings{
		Kind: DefaultKind, Model: DefaultModel, PricedFor: DefaultModel, Effort: DefaultEffort, DefaultAgent: DefaultAgent,
		QuestionsPerMonth: DefaultQuestionsPerMonth, OrgDailyUSD: DefaultOrgDailyUSD, GlobalDailyUSD: DefaultGlobalDailyUSD,
		TurnsInFlight: DefaultTurnsInFlight, MaxPromptTokens: HardMaxPromptTokens, MaxOutputTokens: DefaultMaxOutputTokens,
		MaxRounds: DefaultMaxRounds, TurnTimeout: DefaultTurnTimeout,
		Price: p,
	}
}

// KnownEfforts mirrors harness.KnownEfforts (the bridge's vocabulary).
func KnownEfforts() []string { return []string{"low", "medium", "high", "xhigh", "max"} }

// KnownKinds is the provider kinds the platform key may serve. Anthropic
// only: the harness gateway's platform key is one provider's.
func KnownKinds() []string { return []string{"anthropic"} }

// KnownAgents is the harness gateway adapters that take the platform
// credential (harness-gateway AdapterCapabilities.platformCredential).
func KnownAgents() []string { return []string{"pi"} }

// modelID is the shape of a model id: lower-case letters, digits, dot,
// dash and underscore, 1 to 64 characters.
var modelID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ErrSettings marks settings that can never run.
var ErrSettings = errors.New("platformassistant: invalid settings")

// settingsRule is one row of settingsRules.
type settingsRule struct {
	refuse func(s Settings) bool
	reason string
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

// settingsRules is walked top down; the first refusal names the rule. They
// hold whether the assistant is on or off, so a staff row that could never
// run is refused before it is signed.
var settingsRules = []settingsRule{
	{refuse: func(s Settings) bool { return !slices.Contains(KnownKinds(), s.Kind) }, reason: "kind must be anthropic"},
	{refuse: func(s Settings) bool { return !modelID.MatchString(s.Model) }, reason: "model must be a model id"},
	{refuse: func(s Settings) bool { return s.PricedFor != s.Model }, reason: "the model has no price entry: a model other than " + DefaultModel + " needs all four prices and the long-context rule set explicitly"},
	{refuse: func(s Settings) bool { return !slices.Contains(KnownEfforts(), s.Effort) }, reason: "effort must be one of low, medium, high, xhigh or max"},
	{refuse: func(s Settings) bool { return !slices.Contains(KnownAgents(), s.DefaultAgent) }, reason: "default agent must be one that takes the platform credential (pi)"},
	{refuse: func(s Settings) bool { return s.QuestionsPerMonth < 0 }, reason: "questions per month must not be negative"},
	{refuse: func(s Settings) bool { return !finite(s.OrgDailyUSD) || s.OrgDailyUSD < 0 }, reason: "the org daily cap must be a finite amount, not negative"},
	{refuse: func(s Settings) bool { return !finite(s.GlobalDailyUSD) || s.GlobalDailyUSD < 0 }, reason: "the global daily cap must be a finite amount, not negative"},
	{refuse: func(s Settings) bool { return s.OrgDailyUSD > s.GlobalDailyUSD }, reason: "the org daily cap exceeds the global daily cap"},
	{refuse: func(s Settings) bool { return s.TurnsInFlight < 1 }, reason: "turns in flight must be at least 1"},
	{refuse: func(s Settings) bool {
		p := s.Price
		for _, v := range []float64{p.InPerMTok, p.OutPerMTok, p.CacheReadPerMTok, p.CacheWritePerMTok, p.LongContextFactor} {
			if !finite(v) || v < 0 {
				return true
			}
		}
		return false
	}, reason: "prices must be finite and not negative"},
	{refuse: func(s Settings) bool { return s.Price.LongContextTokens < 1 || s.Price.LongContextFactor < 1 }, reason: "the price entry needs its long-context threshold and a factor of at least 1"},
	{refuse: func(s Settings) bool {
		return s.MaxPromptTokens < 1 || s.MaxPromptTokens > HardMaxPromptTokens || s.MaxPromptTokens > s.Price.LongContextTokens
	}, reason: fmt.Sprintf("max prompt tokens must be between 1 and %d and not above the model's long-context threshold", HardMaxPromptTokens)},
	{refuse: func(s Settings) bool { return s.MaxOutputTokens < 1 || s.MaxOutputTokens > 128_000 }, reason: "max output tokens must be between 1 and 128000"},
	{refuse: func(s Settings) bool { return s.MaxRounds < 1 || s.MaxRounds > 64 }, reason: "max rounds must be between 1 and 64"},
	{refuse: func(s Settings) bool { return s.TurnTimeout < 10*time.Second || s.TurnTimeout > MaxTurnTimeout }, reason: "the turn timeout must be between 10 seconds and 5 minutes"},
	{refuse: func(s Settings) bool { return s.Enabled && (s.Price.InPerMTok <= 0 || s.Price.OutPerMTok <= 0) }, reason: "an enabled assistant needs an input and an output price (the worst case cannot be bounded at zero)"},
	{refuse: func(s Settings) bool {
		return s.OrgDailyUSD > 0 && EstimateUSD(s, s.MaxRounds) > s.OrgDailyUSD
	}, reason: "one turn's worst case exceeds the org daily cap: lower the rounds or the output cap, or raise the cap"},
}

// Validate refuses settings that can never run. Every refusal wraps
// ErrSettings.
func (s Settings) Validate() error {
	for _, r := range settingsRules {
		if r.refuse(s) {
			return fmt.Errorf("%w: %s", ErrSettings, r.reason)
		}
	}
	return nil
}

// Override is the staff row's settings: every field the staff set, nil
// where they left the config's value. Enabled false is the kill switch: a
// staff row can always switch the assistant off, and can switch it on only
// where the config enabled it (the key is the gateway's, never the row's).
// The model is not here: it moves only with its price entry, in the config.
type Override struct {
	Enabled           *bool
	Effort            *string
	DefaultAgent      *string
	QuestionsPerMonth *int64
	OrgDailyUSD       *float64
	GlobalDailyUSD    *float64
	TurnsInFlight     *int64
	MaxOutputTokens   *int64
	MaxRounds         *int
}

// Apply overlays o on s, field by field, and returns the result. Enabled
// may only narrow: o.Enabled true never turns on an assistant the config
// left off. A nil o returns s unchanged.
func (s Settings) Apply(o *Override) Settings {
	if o == nil {
		return s
	}
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	if o.Enabled != nil && !*o.Enabled {
		s.Enabled = false
	}
	set(&s.Effort, o.Effort)
	set(&s.DefaultAgent, o.DefaultAgent)
	if o.QuestionsPerMonth != nil {
		s.QuestionsPerMonth = *o.QuestionsPerMonth
	}
	if o.OrgDailyUSD != nil {
		s.OrgDailyUSD = *o.OrgDailyUSD
	}
	if o.GlobalDailyUSD != nil {
		s.GlobalDailyUSD = *o.GlobalDailyUSD
	}
	if o.TurnsInFlight != nil {
		s.TurnsInFlight = *o.TurnsInFlight
	}
	if o.MaxOutputTokens != nil {
		s.MaxOutputTokens = *o.MaxOutputTokens
	}
	if o.MaxRounds != nil {
		s.MaxRounds = *o.MaxRounds
	}
	return s
}
