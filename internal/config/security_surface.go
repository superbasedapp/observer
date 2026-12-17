package config

import "fmt"

// SecuritySurfaceConfig is [security.surface]: the limits of the Domains
// check (component security.surface, security gap closure lane C3). Every
// run reads them, so a change needs no restart. They are the developer's:
// an agent can never change one (guard rule R-165, the [security]
// section). The page says when one stopped a run.
type SecuritySurfaceConfig struct {
	// RatePerSecond is the most requests a second sent to one host. 0, the
	// default, is 2. Otherwise 0.1 to 50.
	RatePerSecond float64 `toml:"rate_per_second"`
	// MaxRequestsPerHost is the most requests one host receives in one
	// run. 0, the default, is 500. Otherwise 1 to 100000.
	MaxRequestsPerHost int `toml:"max_requests_per_host"`
}

func validateSecuritySurface(c SecuritySurfaceConfig) error {
	if c.RatePerSecond != 0 && (c.RatePerSecond < 0.1 || c.RatePerSecond > 50) {
		return fmt.Errorf("security.surface.rate_per_second: %v is outside 0.1 to 50 (0 is the default, 2)", c.RatePerSecond)
	}
	if c.MaxRequestsPerHost != 0 && (c.MaxRequestsPerHost < 1 || c.MaxRequestsPerHost > 100000) {
		return fmt.Errorf("security.surface.max_requests_per_host: %d is outside 1 to 100000 (0 is the default, 500)", c.MaxRequestsPerHost)
	}
	return nil
}

// Validate reports a limit outside its range, in the words the config
// loader uses (the Domains card checks a new limit before it writes it).
func (c SecuritySurfaceConfig) Validate() error { return validateSecuritySurface(c) }
