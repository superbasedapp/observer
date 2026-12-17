package planechoice

// guidance.go is the copy rule for every unavailable or refused state the
// node shows (apps seam build contract 2.9, decision D8): never stop at "not
// available". Each state says why, the next step that gets the user what
// they want (a command where one exists, per OS when it differs) and a deep
// link to where that step happens. One row per state; the dashboard keeps a
// mirror (web/src/lib/guidance.ts) and both are pinned by a table test.

// GuidanceState names one unavailable or refused state.
type GuidanceState string

// The node's unavailable and refused states (lane B of the apps seam).
const (
	GuidanceAppsNotInBuild      GuidanceState = "apps_not_in_build"
	GuidanceNoAppConfigured     GuidanceState = "no_app_configured"
	GuidanceCodingOff           GuidanceState = "coding_off"
	GuidanceCodingAppsOnly      GuidanceState = "coding_apps_only"
	GuidanceNoCodingSessions    GuidanceState = "no_coding_sessions"
	GuidanceAppsOnlyRefused     GuidanceState = "apps_only_refused"
	GuidanceCapabilityMismatch  GuidanceState = "capability_mismatch"
	GuidanceKeyNotBound         GuidanceState = "key_not_bound"
	GuidanceServiceMismatch     GuidanceState = "service_mismatch"
	GuidanceSignOutJudgedRemove GuidanceState = "sign_out_judged_removed"
)

// Install commands for the Developer edition, the one that adds AI Apps.
const (
	InstallDeveloperUnix    = "curl -fsSLO https://superbased.app/install.sh && sh install.sh --edition developer"
	InstallDeveloperWindows = "curl.exe -fsSLo install.ps1 https://superbased.app/install.ps1; powershell -ExecutionPolicy Bypass -File install.ps1 -Edition developer"
)

// Guidance is what one state shows.
type Guidance struct {
	State GuidanceState `json:"state"`
	// Why says what is missing or refused.
	Why string `json:"why"`
	// Next is the step that gets the user what they want.
	Next string `json:"next"`
	// Command is the command for Next on Linux and macOS ("" when the step
	// is not a command); CommandWindows the Windows one ("" = same).
	Command        string `json:"command,omitempty"`
	CommandWindows string `json:"command_windows,omitempty"`
	// Link is where the step happens: a dashboard route, a Settings anchor
	// or a docs URL. Never empty.
	Link string `json:"link"`
}

// guidanceTable is the one copy table. Every row has a Why, a Next and a
// Link (TestGuidanceTableEveryStateHasNextStepAndLink).
var guidanceTable = []Guidance{
	{
		State:   GuidanceAppsNotInBuild,
		Why:     "AI Apps isn't in this build.",
		Next:    "Install the Developer edition to add it.",
		Command: InstallDeveloperUnix, CommandWindows: InstallDeveloperWindows,
		Link: "https://superbased.app/docs/getting-started/install#edition-installer",
	},
	{
		State:   GuidanceNoAppConfigured,
		Why:     "No AI app has been configured.",
		Next:    "Turn AI Apps on, then point an app's SDK at this machine.",
		Command: "observer apps on",
		Link:    "/apps",
	},
	{
		State:   GuidanceCodingOff,
		Why:     "Coding agents are switched off.",
		Next:    "Turn the switched-off components back on in Settings > Components.",
		Command: "observer components status",
		Link:    "/settings/components",
	},
	{
		State:   GuidanceCodingAppsOnly,
		Why:     "Coding agents are switched off: this machine runs AI Apps only.",
		Next:    "Capture coding agents again (takes effect at the next start).",
		Command: "observer apps on --full",
		Link:    "/settings?section=observability",
	},
	{
		State:   GuidanceNoCodingSessions,
		Why:     "No coding agent was used here.",
		Next:    "Connect your coding agents, then start a session.",
		Command: "observer init",
		Link:    "https://superbased.app/docs/getting-started/quickstart",
	},
	{
		State:   GuidanceAppsOnlyRefused,
		Why:     "Your organization requires coding-agent capture on this machine, so AI Apps only is not applied.",
		Next:    "Ask your organization's admin to allow AI Apps only for this machine, or keep full capture.",
		Command: "observer apps on --full",
		Link:    "/settings?section=observability",
	},
	{
		State:   GuidanceCapabilityMismatch,
		Why:     "Your organization's AI app policy uses a check this version of Observer cannot run.",
		Next:    "Update Observer to the latest release (a team machine gets it from its organization); the policy applies once it can run.",
		Command: "observer update check",
		Link:    "https://superbased.app/docs/getting-started/install",
	},
	{
		State:   GuidanceKeyNotBound,
		Why:     "This app's SDK key is not bound to an app.",
		Next:    "Bind the key to this app: for your own key from observer sdk sign-in, run the command with the app's service.name (any member may); for a key from superbased-sdk setup, run setup again in the app; an admin can bind any key on the organization's Apps & SDKs page.",
		Command: "observer sdk sign-in --app <service.name>",
		Link:    "https://superbased.app/docs/sdk/quickstart-machine",
	},
	{
		State:   GuidanceServiceMismatch,
		Why:     "The app named a service its SDK key is not bound to.",
		Next:    "Use the service the key is bound to, or run SDK setup for this app.",
		Command: "superbased-sdk setup",
		Link:    "https://superbased.app/docs/sdk/quickstart-machine",
	},
	{
		State: GuidanceSignOutJudgedRemove,
		Why:   "Judged rules are removed, because they need the org's judge.",
		Next:  "Review the local policy after signing out, or sign in again to use the organization's judge.",
		Link:  "/policies",
	},
}

// GuidanceFor returns the guidance of one state; ok is false for a state
// the table does not name.
func GuidanceFor(s GuidanceState) (Guidance, bool) {
	for _, g := range guidanceTable {
		if g.State == s {
			return g, true
		}
	}
	return Guidance{}, false
}

// GuidanceRows returns a copy of the whole table, in order.
func GuidanceRows() []Guidance { return append([]Guidance(nil), guidanceTable...) }
