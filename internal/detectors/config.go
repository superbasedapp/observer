package detectors

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/netpolicy"
)

// Config limits.
const (
	// MaxTimeout bounds a detector's own deadline. A detector sits on the
	// request path before the model call; more than this is a design error,
	// not a slow vendor.
	MaxTimeout = 30 * time.Second
	// MaxCategories bounds Config.Categories.
	MaxCategories = 32
	// MaxCategoryLen bounds one category name.
	MaxCategoryLen = 64
	// MaxEndpointLen bounds Config.Endpoint.
	MaxEndpointLen = 512
	// MaxNameLen bounds Config.Name.
	MaxNameLen = 128
)

// ErrConfig wraps every Config refusal; the message after it is safe to show
// an admin (it never carries a credential, and a config holds none).
var ErrConfig = errors.New("detectors: invalid detector")

var (
	idRE       = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	categoryRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:/-]*$`)
	regionRE   = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
	// guardrailIDRE is Bedrock's guardrail identifier (an id, not an ARN:
	// the ARN form names an account, which the region and key already
	// scope).
	guardrailIDRE = regexp.MustCompile(`^[a-z0-9]{1,64}$`)
	// guardrailVersionRE is a numbered version or DRAFT.
	guardrailVersionRE = regexp.MustCompile(`^([1-9][0-9]{0,7}|DRAFT)$`)
	upstreamIDRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	modelRE            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./:@+-]{0,199}$`)
)

// ValidID reports whether id is a detector id: 1-64 of [a-z0-9_.-], starting
// with a letter or digit.
func ValidID(id string) bool { return idRE.MatchString(id) }

// configError is an admin-safe refusal.
func configError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrConfig, fmt.Sprintf(format, args...))
}

// ValidateConfig checks a detector configuration: the shared rules, then the
// row's own (Adapter.Validate). It never dials: an endpoint is checked for
// shape here, and the dial-time public-only rule in detectorsnet is the
// boundary.
func ValidateConfig(c Config) error {
	if !ValidID(c.ID) {
		return configError("id %q must be 1-64 of a-z, 0-9, '_', '.', '-', starting with a letter or digit", c.ID)
	}
	a, ok := Lookup(c.Kind)
	if !ok {
		return configError("unknown kind %q (want %s)", c.Kind, kindList())
	}
	if len(c.Name) > MaxNameLen {
		return configError("name is longer than %d characters", MaxNameLen)
	}
	if c.Threshold < 0 || c.Threshold > 1 || math.IsNaN(c.Threshold) {
		return configError("threshold must be between 0 and 1")
	}
	if c.TimeoutMillis < 0 || time.Duration(c.TimeoutMillis)*time.Millisecond > MaxTimeout {
		return configError("timeout_ms must be between 0 and %d", MaxTimeout.Milliseconds())
	}
	switch c.FailMode {
	case "", FailModeOpen, FailModeClosed:
	default:
		return configError("fail_mode %q must be open, closed or empty", c.FailMode)
	}
	if len(c.Categories) > MaxCategories {
		return configError("at most %d categories", MaxCategories)
	}
	seen := map[string]bool{}
	for _, cat := range c.Categories {
		if len(cat) > MaxCategoryLen || !categoryRE.MatchString(cat) {
			return configError("category %q must be lowercase letters, digits and _ . : / -, at most %d characters", cat, MaxCategoryLen)
		}
		if seen[cat] {
			return configError("category %q is listed twice", cat)
		}
		seen[cat] = true
	}
	if c.HookMode != "" && !a.Caps.Transform {
		return configError("hook_mode applies only to a detector that can transform")
	}
	switch c.HookMode {
	case "", HookModeDetect, HookModeTransform:
	default:
		return configError("hook_mode %q must be detect or transform", c.HookMode)
	}
	if a.Transport == TransportCustomerURL {
		if err := ValidateEndpoint(c.Endpoint); err != nil {
			return err
		}
	} else if c.Endpoint != "" {
		return configError("endpoint applies only to a detector with an endpoint you run or name")
	}
	if a.Transport == TransportUpstream || a.Transport == TransportEmbedder {
		if !upstreamIDRE.MatchString(c.UpstreamID) {
			return configError("upstream_id must name one of your gateway upstreams")
		}
		if !modelRE.MatchString(c.Model) {
			return configError("model must name the model the upstream serves")
		}
	}
	if a.Validate != nil {
		if err := a.Validate(c); err != nil {
			if errors.Is(err, ErrConfig) {
				return err
			}
			return configError("%v", err)
		}
	}
	return nil
}

// Placement is what ValidateConfigFor needs to know about the org server a
// detector runs on, beyond the configuration itself.
type Placement struct {
	// Pooled: the server serves many organizations from one pool (the
	// managed deployment). Its own cloud identity is not any tenant's, so a
	// detector may not authenticate with it (lead ruling L-226).
	Pooled bool
}

// serverIdentityAuthModes are the Config.AuthMode values that authenticate
// with the org server's OWN identity rather than a credential the
// organization stores: Azure managed identity.
var serverIdentityAuthModes = map[string]bool{AuthModeManagedIdentity: true}

// AuthModeUsesServerIdentity reports whether auth mode mode authenticates
// with the org server's own identity (managed identity) rather than a
// credential the organization stores. A pooled server refuses such a mode
// (placementRules) and does not offer it.
func AuthModeUsesServerIdentity(mode string) bool { return serverIdentityAuthModes[mode] }

// placementRule is one rule of ValidateConfigFor beyond ValidateConfig: a
// configuration refused on a server placed as p.
type placementRule struct {
	name   string
	refuse func(c Config, p Placement) bool
	reason string
}

// placementRules is walked top-down (TestValidateConfigForPlacement has one
// case per row).
var placementRules = []placementRule{
	{
		name:   "server identity on a pooled server",
		refuse: func(c Config, p Placement) bool { return p.Pooled && AuthModeUsesServerIdentity(c.AuthMode) },
		reason: "auth_mode managed_identity uses the server's own Azure identity, which is not your organization's on a server shared by many organizations; use auth_mode key with your resource key",
	},
}

// ValidateConfigFor is ValidateConfig plus the rules of the server's
// placement (placementRules): on a pooled server a detector may not
// authenticate with the server's own identity. Both the store, at config
// write, and detectorsnet, at call time, apply it.
func ValidateConfigFor(c Config, p Placement) error {
	if err := ValidateConfig(c); err != nil {
		return err
	}
	for _, r := range placementRules {
		if r.refuse(c, p) {
			return configError("%s", r.reason)
		}
	}
	return nil
}

// kindList names every kind, for a refusal.
func kindList() string {
	ks := Kinds()
	parts := make([]string, len(ks))
	for i, k := range ks {
		parts[i] = string(k)
	}
	return strings.Join(parts, "|")
}

// ValidateEndpoint checks an admin-typed endpoint's shape: an absolute https
// URL with a host, no user information, no fragment, at most MaxEndpointLen
// bytes, and no literal address outside the public internet. A hostname is
// accepted here whatever it resolves to; detectorsnet's public-only dialer
// refuses a non-public address at dial time (that is the boundary; this is
// the admin's early, readable refusal).
func ValidateEndpoint(raw string) error {
	if raw == "" {
		return configError("endpoint is required")
	}
	if len(raw) > MaxEndpointLen {
		return configError("endpoint is longer than %d characters", MaxEndpointLen)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return configError("endpoint is not a URL")
	}
	if u.Scheme != "https" {
		return configError("endpoint must be an https URL")
	}
	if u.User != nil {
		return configError("endpoint must not carry a user name or password; store the credential separately")
	}
	if u.Fragment != "" || u.Opaque != "" {
		return configError("endpoint must be a plain https URL")
	}
	host := u.Hostname()
	if host == "" {
		return configError("endpoint has no host")
	}
	if netpolicy.IsLoopbackHost(host) {
		return configError("endpoint %s is a loopback address; detectors are reached on public addresses only", host)
	}
	if ip := net.ParseIP(host); ip != nil && netpolicy.ClassifyIP(ip) != netpolicy.ClassPublic {
		return configError("endpoint %s is not a public address; detectors are reached on public addresses only", host)
	}
	return nil
}

// EffectiveTimeout is the deadline of one call: the criterion's timeout_ms
// when set, else the detector's, else the adapter's default, capped at
// MaxTimeout.
func EffectiveTimeout(a Adapter, c Config, criterionMillis int) time.Duration {
	d := a.DefaultTimeout
	if c.TimeoutMillis > 0 {
		d = time.Duration(c.TimeoutMillis) * time.Millisecond
	}
	if criterionMillis > 0 {
		d = time.Duration(criterionMillis) * time.Millisecond
	}
	if d <= 0 || d > MaxTimeout {
		d = MaxTimeout
	}
	return d
}

// EffectiveThreshold is the score threshold: the detector's when set, else
// the adapter's default.
func EffectiveThreshold(a Adapter, c Config) float64 {
	if c.Threshold > 0 {
		return c.Threshold
	}
	return a.DefaultThreshold
}

// CheckInput refuses an input this adapter must not be sent: more than
// MaxInputBytes in total, or a segment over the row's MaxSegmentBytes. The
// caller treats a refusal as a failed call (the fail mode applies); text is
// never truncated to fit.
func CheckInput(a Adapter, in Input) error {
	total := 0
	for i, s := range in.Segments {
		total += len(s)
		if a.MaxSegmentBytes > 0 && len(s) > a.MaxSegmentBytes {
			return fmt.Errorf("detectors: segment %d is %d bytes, over the %s limit of %d", i, len(s), a.Kind, a.MaxSegmentBytes)
		}
	}
	if total > MaxInputBytes {
		return fmt.Errorf("detectors: input is %d bytes, over %d", total, MaxInputBytes)
	}
	return nil
}
