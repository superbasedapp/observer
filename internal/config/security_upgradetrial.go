package config

import "fmt"

// SecurityUpgradeTrialConfig is [security.upgrade_trial]: the limits of
// "Try this upgrade" (security gap closure plan section 3 S7), the
// person-started run that installs, builds and tests a project, applies a
// dependency's smallest fixed version and does it all again in a clone-local
// sandbox workspace. Read with the dependency scan, so security.deps owns it.
type SecurityUpgradeTrialConfig struct {
	// StepTimeoutSeconds is how long one step (an install, a build, a test,
	// the version change) may run before it is stopped and counted as
	// failed. 0 means the default, 900 (15 minutes).
	StepTimeoutSeconds int `toml:"step_timeout_seconds"`
	// OutputTailBytes is how much of each step's output is kept (its end):
	// what the person reads and what "Fix with an agent" is handed when the
	// upgrade broke something. 0 means the default, 16384.
	OutputTailBytes int `toml:"output_tail_bytes"`
	// DiffMaxBytes caps the returned branch's diff shown beside the result.
	// 0 means the default, 262144.
	DiffMaxBytes int `toml:"diff_max_bytes"`
}

// The [security.upgrade_trial] defaults and ceilings.
const (
	DefaultUpgradeTrialStepTimeoutSeconds = 900
	DefaultUpgradeTrialOutputTailBytes    = 16384
	DefaultUpgradeTrialDiffMaxBytes       = 262144
	maxUpgradeTrialStepTimeoutSeconds     = 4 * 3600
	maxUpgradeTrialOutputTailBytes        = 1 << 20
	maxUpgradeTrialDiffMaxBytes           = 8 << 20
)

// Effective returns c with every zero value replaced by its default.
func (c SecurityUpgradeTrialConfig) Effective() SecurityUpgradeTrialConfig {
	if c.StepTimeoutSeconds == 0 {
		c.StepTimeoutSeconds = DefaultUpgradeTrialStepTimeoutSeconds
	}
	if c.OutputTailBytes == 0 {
		c.OutputTailBytes = DefaultUpgradeTrialOutputTailBytes
	}
	if c.DiffMaxBytes == 0 {
		c.DiffMaxBytes = DefaultUpgradeTrialDiffMaxBytes
	}
	return c
}

// validateSecurityUpgradeTrial checks [security.upgrade_trial]: each limit
// 0 (the default) or a positive value under its ceiling.
func validateSecurityUpgradeTrial(c SecurityUpgradeTrialConfig) error {
	for _, l := range []struct {
		key      string
		val, max int
	}{
		{"step_timeout_seconds", c.StepTimeoutSeconds, maxUpgradeTrialStepTimeoutSeconds},
		{"output_tail_bytes", c.OutputTailBytes, maxUpgradeTrialOutputTailBytes},
		{"diff_max_bytes", c.DiffMaxBytes, maxUpgradeTrialDiffMaxBytes},
	} {
		if l.val < 0 || l.val > l.max {
			return fmt.Errorf("config: security.upgrade_trial.%s %d not in 0..%d (0 is the default)", l.key, l.val, l.max)
		}
	}
	return nil
}
