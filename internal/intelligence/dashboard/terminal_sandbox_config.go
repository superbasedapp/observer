package dashboard

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/integration"
)

// terminalSandboxConfigPayload is the dashboard read/write shape of
// [terminal.sandbox]. It deliberately mirrors the complete v1 config block so
// the UI never has to hide an authority-expanding escape hatch in a raw TOML
// file. The route carrying it is owner-local and confirm-token-gated.
type terminalSandboxConfigPayload struct {
	// Enabled and DefaultOn are pointers so a save that omits them (or
	// sends null) KEEPS the saved values instead of turning sandboxed
	// launches off (SANDHOLD-USE-2); a read always fills both.
	Enabled                *bool    `json:"enabled"`
	Backend                string   `json:"backend"`
	HomeMode               string   `json:"home_mode"`
	DefaultOn              *bool    `json:"default_on"`
	AllowRemoteClone       bool     `json:"allow_remote_clone"`
	RemoteAllowedHosts     []string `json:"remote_allowed_hosts"`
	AllowWorktreeSource    bool     `json:"allow_worktree_source"`
	WorkspacesDir          string   `json:"workspaces_dir"`
	WorkspaceRetentionDays int      `json:"workspace_retention_days"`
	MaskPaths              []string `json:"mask_paths"`
	ExtraROBinds           []string `json:"extra_ro_binds"`
	ExtraRWBinds           []string `json:"extra_rw_binds"`
	PrepTimeoutSeconds     int      `json:"prep_timeout_seconds"`
	// Egress and AllowToolConfigWrites are pointers so a client that
	// predates them (and so omits them) KEEPS the saved values instead of
	// resetting them on every save.
	Egress                *string `json:"egress,omitempty"`
	AllowToolConfigWrites *bool   `json:"allow_tool_config_writes,omitempty"`
	// EgressAllowCIDRs is a pointer for the same reason: a client that
	// predates the private-destination allow-list keeps the saved list.
	EgressAllowCIDRs *[]string `json:"egress_allow_cidrs,omitempty"`
	// EgressAllowHosts is the agent-run host allow-list (lane LEFT-SBX), a
	// pointer for the same reason.
	EgressAllowHosts *[]string `json:"egress_allow_hosts,omitempty"`
	// PassEnv names the extra variables a sandboxed agent may receive
	// (WINFIX2, ledger SBX-WIN-ENV-1), a pointer for the same reason.
	PassEnv *[]string `json:"pass_env,omitempty"`
	// SignInSeedTools are the tools whose sign-in a sandboxed run copies
	// without asking (lane BOXSIGNIN, local-only), a pointer for the same
	// reason. SignInSeedCatalog (read-only, ignored on a save) lists the
	// tools with a grounded sign-in file, for the picker; SignInSeedForbidden
	// (read-only) says the organization forbids seeding, read from the
	// composed managed view (Options.SandboxSignInForbidden).
	SignInSeedTools     *[]string `json:"sign_in_seed_tools,omitempty"`
	SignInSeedCatalog   []string  `json:"sign_in_seed_catalog,omitempty"`
	SignInSeedForbidden bool      `json:"sign_in_seed_forbidden,omitempty"`
	// AllowOSC52Clipboard lets a sandboxed tool's OSC 52 clipboard
	// sequences reach the terminal (ruling P-175; default off), a pointer
	// for the same reason.
	AllowOSC52Clipboard *bool `json:"allow_osc52_clipboard,omitempty"`
	// Backends (the preference order) and MinIsolation (the local floor),
	// sandbox plan v2 section 10, are pointers for the same reason.
	Backends *[]string `json:"backends,omitempty"`
	// LiveRunUpdatePolicy (lane SBX-UPD) is a pointer for the same reason:
	// how soon a deferred update asks about live sandboxed runs.
	LiveRunUpdatePolicy *string `json:"live_run_update_policy,omitempty"`
	MinIsolation        *string `json:"min_isolation,omitempty"`
	// OCI is [terminal.sandbox.oci], the container driver (lane SBX-P3A);
	// a pointer for the same reason: an older client keeps the saved block.
	OCI *terminalSandboxOCIPayload `json:"oci,omitempty"`
	// MXC is [terminal.sandbox.mxc], the Windows driver (lane SBX-P6); a
	// pointer for the same reason.
	MXC *terminalSandboxMXCPayload `json:"mxc,omitempty"`
	// Seatbelt and AppleContainer are the macOS drivers' blocks (lane
	// SBX-P5, beta); pointers for the same reason.
	Seatbelt       *terminalSandboxSeatbeltPayload       `json:"seatbelt,omitempty"`
	AppleContainer *terminalSandboxAppleContainerPayload `json:"apple_container,omitempty"`
	// Landlock is the Landlock-only row's block (lane SBX-P3B, beta); a
	// pointer for the same reason.
	Landlock *terminalSandboxLandlockPayload `json:"landlock,omitempty"`
	// Hosted is [terminal.sandbox.hosted], the hosted rows' shared block
	// (lane SBX-P7, beta); a pointer for the same reason.
	Hosted *terminalSandboxHostedPayload `json:"hosted,omitempty"`
	// VendorForcedNative is [terminal.sandbox].vendor_forced_native (lane
	// SBX-P3D, the native panel); a pointer for the same reason.
	VendorForcedNative *string `json:"vendor_forced_native,omitempty"`
	// Seccomp is [terminal.sandbox].seccomp, Observer's own syscall filter
	// for bwrap and process_lite (lane N2, the Settings toggle of lane O4);
	// a pointer for the same reason.
	Seccomp *bool `json:"seccomp,omitempty"`
	// Setup is [terminal.sandbox.setup], the sandbox installation lifecycle
	// (allow_elevated, decision P-250; the Settings card's toggle, P-254); a
	// pointer for the same reason: an older client keeps the saved block.
	Setup *terminalSandboxSetupPayload `json:"setup,omitempty"`
	// The gateway-row block (lanes O1A and O2, the Settings panel of lane
	// O4): embedded from terminal_sandbox_config_gatewayrow.go, the one
	// dashboard file that names it (the OpenShell boundary invariant).
	terminalSandboxGatewayRowPayload
	// The vm, readopt, wslc, hcs and windows blocks (dashboard CLI parity
	// lane L3): embedded from terminal_sandbox_config_tiers.go.
	terminalSandboxTiersPayload
	// returned_copy_retention_days (SBXD-2): embedded from
	// terminal_sandbox_config_copies.go.
	terminalSandboxCopiesPayload
	// [terminal.sandbox.sandhold] (the SandHold row, beta): embedded from
	// terminal_sandbox_config_sandhold.go.
	terminalSandboxSandHoldPayload
	// [terminal.sandbox.apps] (the SDK sandbox facility's backend and
	// per-app limits, beta): embedded from terminal_sandbox_config_apps.go.
	terminalSandboxAppsPayload
}

// terminalSandboxSetupPayload is the dashboard shape of
// [terminal.sandbox.setup]. Local-only: an organization can never turn it on.
type terminalSandboxSetupPayload struct {
	AllowElevated bool `json:"allow_elevated"`
}

// terminalSandboxLandlockPayload is the dashboard shape of
// [terminal.sandbox.landlock].
type terminalSandboxLandlockPayload struct {
	MinABI int `json:"min_abi"`
}

// terminalSandboxHostedPayload is the dashboard shape of
// [terminal.sandbox.hosted]. No credential is ever part of it.
type terminalSandboxHostedPayload struct {
	MinSessionMinutes int    `json:"min_session_minutes"`
	KeyCustody        string `json:"key_custody"`
	MemoryImages      string `json:"memory_images"`
	CheckpointMinutes int    `json:"checkpoint_minutes"`
	MaxRunMinutes     int    `json:"max_run_minutes"`
	DailyBoxMinutes   int    `json:"daily_box_minutes"`
	// DBExport (the opt-in in-box database export, ruling P-141) is a
	// pointer so a client that predates it keeps the saved value.
	DBExport *bool                 `json:"db_export,omitempty"`
	E2B      hostedProviderPayload `json:"e2b"`
	Modal    hostedProviderPayload `json:"modal"`
	Vercel   hostedProviderPayload `json:"vercel"`
	// Docker (lane SBX-DOCKER) is a pointer so a client that predates the
	// table keeps the saved value.
	Docker *hostedProviderPayload `json:"docker,omitempty"`
	// InstaBox is a pointer so a client that predates the row keeps the
	// saved table.
	InstaBox *hostedProviderPayload `json:"instabox,omitempty"`
	// Daytona (a hosted row) is a pointer so a client that predates
	// it keeps the saved table.
	Daytona *hostedProviderPayload `json:"daytona,omitempty"`
	// diff_against: embedded from terminal_sandbox_config_copies.go.
	terminalSandboxHostedDiffPayload
	// The internet tier's private-range deny (decision SBXD-7), its own block.
	hostedPrivateRangesPayload
	// GuardHooks ([terminal.sandbox.hosted].guard_hooks, lane HOOKS:
	// auto, on or off) is a pointer so a client that predates it keeps the
	// saved value.
	GuardHooks *string `json:"guard_hooks,omitempty"`
	// CloneWhere (the clone location, decision SBXD-5) is a pointer so a
	// client that predates it keeps the saved value.
	CloneWhere *string `json:"clone_where,omitempty"`
	// ModelRoute ([terminal.sandbox.hosted].model_route, SandHold phase 3:
	// "" or "gateway") is a pointer so a client that predates it keeps the
	// saved value.
	ModelRoute *string `json:"model_route,omitempty"`
	// The per-tool key settings (decisions SBXD-1 and SBXD-4): the custody
	// per tool and the two opt-in in-box key sources. Pointers so a client
	// that predates them keeps the saved values; an empty map clears.
	KeyCustodyByTool *map[string]string `json:"key_custody_by_tool,omitempty"`
	ToolKeys         *map[string]bool   `json:"tool_keys,omitempty"`
	LoginSeed        *map[string]bool   `json:"login_seed,omitempty"`
	// KeyTools is read-only (ignored on PUT): the tools these settings can
	// name, from the integration registry, so the panel never names a tool
	// itself.
	KeyTools *hostedKeyToolsPayload `json:"key_tools,omitempty"`
	// LimitsSet says which spend limits config.toml sets (GET), and on a
	// PUT asks to write a limit even at its loaded value
	// (terminal_sandbox_config_limitsset.go).
	LimitsSet *hostedLimitsSetPayload `json:"limits_set,omitempty"`
	// KeptAlive is read-only (ignored on PUT): the two limits as a
	// kept-alive row applies them (0 for none).
	KeptAlive *hostedKeptAlivePayload `json:"kept_alive_limits,omitempty"`
	// upload_non_git and upload_ignore (decision SBXD-8): embedded from
	// terminal_sandbox_config_hostedupload.go.
	terminalSandboxHostedUploadPayload
}

// hostedKeyToolsPayload lists, for the per-tool key settings, the
// sandbox-launchable tools (id and display name) and those whose registry
// row grounds a saved-keys file or a login file.
type hostedKeyToolsPayload struct {
	Tools     []hostedKeyTool `json:"tools"`
	SavedKeys []string        `json:"saved_keys"`
	LoginSeed []string        `json:"login_seed"`
}

type hostedKeyTool struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// hostedKeyToolsFor reads the registry's tool lists for the panel.
func hostedKeyToolsFor() *hostedKeyToolsPayload {
	out := &hostedKeyToolsPayload{Tools: []hostedKeyTool{}}
	for _, c := range integration.Capabilities() {
		if integration.TerminalLaunchable(c) && len(c.Sandbox.StateRW) > 0 {
			out.Tools = append(out.Tools, hostedKeyTool{ID: c.Tool, Name: integration.DisplayName(c.Tool)})
		}
	}
	out.SavedKeys, out.LoginSeed = integration.SandboxKeySourceTools()
	if out.SavedKeys == nil {
		out.SavedKeys = []string{}
	}
	if out.LoginSeed == nil {
		out.LoginSeed = []string{}
	}
	return out
}

// hostedProviderPayload is one provider's table.
type hostedProviderPayload struct {
	Region    string `json:"region"`
	Template  string `json:"template"`
	BoxBinary string `json:"box_binary"`
	// Endpoint and EndpointSPKISHA256 (E2B only, lane SBX-UPD) are
	// pointers so a client that predates them keeps the saved values.
	Endpoint           *string `json:"endpoint,omitempty"`
	EndpointSPKISHA256 *string `json:"endpoint_spki_sha256,omitempty"`
}

func hostedProviderToPayload(c config.TerminalSandboxHostedProviderConfig) hostedProviderPayload {
	ep, spki := c.Endpoint, c.EndpointSPKISHA256
	return hostedProviderPayload{Region: c.Region, Template: c.Template, BoxBinary: c.BoxBinary, Endpoint: &ep, EndpointSPKISHA256: &spki}
}

// keepHostedEndpoints puts the saved endpoint keys back on a provider table
// whose payload omitted them (a client that predates them).
// keepHostedOnPut carries the saved hosted table over what a PUT body leaves
// out: the always-sent provider tables keep the saved endpoints the client
// cannot see, an optional provider table that is absent (a client that
// predates its row) keeps the saved one, and an absent db_export keeps the
// saved value.
func keepHostedOnPut(next *config.TerminalSandboxHostedConfig, body *terminalSandboxHostedPayload, saved config.TerminalSandboxHostedConfig) {
	keepHostedEndpoints(&next.E2B, body.E2B, saved.E2B)
	keepHostedEndpoints(&next.Modal, body.Modal, saved.Modal)
	keepHostedEndpoints(&next.Vercel, body.Vercel, saved.Vercel)
	for _, o := range []struct {
		dst   *config.TerminalSandboxHostedProviderConfig
		sent  *hostedProviderPayload
		saved config.TerminalSandboxHostedProviderConfig
	}{
		{&next.Docker, body.Docker, saved.Docker},
		{&next.InstaBox, body.InstaBox, saved.InstaBox},
		{&next.Daytona, body.Daytona, saved.Daytona},
	} {
		if o.sent == nil {
			*o.dst = o.saved
			continue
		}
		keepHostedEndpoints(o.dst, *o.sent, o.saved)
	}
	if body.DBExport == nil {
		next.DBExport = saved.DBExport
	}
	body.terminalSandboxHostedDiffPayload.keepUnsent(next, saved)
	keepHostedPrivateRanges(next, body.hostedPrivateRangesPayload, saved)
	if body.GuardHooks == nil {
		next.GuardHooks = saved.GuardHooks
	}
	if body.CloneWhere == nil {
		next.CloneWhere = saved.CloneWhere
	}
	if body.ModelRoute == nil {
		next.ModelRoute = saved.ModelRoute
	}
	keepHostedUploadOnPut(next, body.terminalSandboxHostedUploadPayload, saved)
	keepHostedKeySettings(next, body, saved)
}

// keepHostedKeySettings keeps the saved per-tool key settings a PUT body
// leaves out (a client that predates them).
func keepHostedKeySettings(next *config.TerminalSandboxHostedConfig, body *terminalSandboxHostedPayload, saved config.TerminalSandboxHostedConfig) {
	if body.KeyCustodyByTool == nil {
		next.KeyCustodyByTool = saved.KeyCustodyByTool
	}
	if body.ToolKeys == nil {
		next.ToolKeys = saved.ToolKeys
	}
	if body.LoginSeed == nil {
		next.LoginSeed = saved.LoginSeed
	}
}

// hostedKeySettingsPayload copies the per-tool key settings into the
// payload (never nil, so a client sees an empty map, not an absent one).
func hostedKeySettingsPayload(p *terminalSandboxHostedPayload, c config.TerminalSandboxHostedConfig) {
	byTool, toolKeys, loginSeed := map[string]string{}, map[string]bool{}, map[string]bool{}
	for k, v := range c.KeyCustodyByTool {
		byTool[k] = v
	}
	for k, v := range c.ToolKeys {
		toolKeys[k] = v
	}
	for k, v := range c.LoginSeed {
		loginSeed[k] = v
	}
	p.KeyCustodyByTool, p.ToolKeys, p.LoginSeed = &byTool, &toolKeys, &loginSeed
	p.KeyTools = hostedKeyToolsFor()
}

// hostedKeySettingsFromPayload reads the per-tool key settings of a PUT
// body (trimmed; an entry switched off is dropped, so the file stays
// minimal). Absent maps are kept by keepHostedKeySettings.
func hostedKeySettingsFromPayload(out *config.TerminalSandboxHostedConfig, h *terminalSandboxHostedPayload) {
	if h.KeyCustodyByTool != nil && len(*h.KeyCustodyByTool) > 0 {
		out.KeyCustodyByTool = map[string]string{}
		for k, v := range *h.KeyCustodyByTool {
			out.KeyCustodyByTool[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	on := func(m *map[string]bool) map[string]bool {
		if m == nil {
			return nil
		}
		var out map[string]bool
		for k, v := range *m {
			if v {
				if out == nil {
					out = map[string]bool{}
				}
				out[strings.TrimSpace(k)] = true
			}
		}
		return out
	}
	out.ToolKeys, out.LoginSeed = on(h.ToolKeys), on(h.LoginSeed)
}

func keepHostedEndpoints(next *config.TerminalSandboxHostedProviderConfig, sent hostedProviderPayload, saved config.TerminalSandboxHostedProviderConfig) {
	if sent.Endpoint == nil {
		next.Endpoint = saved.Endpoint
	}
	if sent.EndpointSPKISHA256 == nil {
		next.EndpointSPKISHA256 = saved.EndpointSPKISHA256
	}
}

// terminalSandboxSeatbeltPayload is the dashboard shape of
// [terminal.sandbox.seatbelt].
type terminalSandboxSeatbeltPayload struct {
	AllowKeychain bool `json:"allow_keychain"`
	// Driver (lane SBX-UPD): "" means sandbox-exec.
	Driver string `json:"driver,omitempty"`
}

// terminalSandboxAppleContainerPayload is the dashboard shape of
// [terminal.sandbox.apple_container].
type terminalSandboxAppleContainerPayload struct {
	Image     string `json:"image"`
	MemoryMiB int    `json:"memory_mib"`
	CPUs      int    `json:"cpus"`
}

// terminalSandboxMXCPayload is the dashboard shape of [terminal.sandbox.mxc].
type terminalSandboxMXCPayload struct {
	StopGraceSeconds    int `json:"stop_grace_seconds"`
	ProbeTimeoutSeconds int `json:"probe_timeout_seconds"`
}

// terminalSandboxOCIPayload is the dashboard shape of [terminal.sandbox.oci].
type terminalSandboxOCIPayload struct {
	AllowRootful           bool   `json:"allow_rootful"`
	Socket                 string `json:"socket"`
	Image                  string `json:"image"`
	PodmanUserns           string `json:"podman_userns"`
	StopGraceSeconds       int    `json:"stop_grace_seconds"`
	AllowDevcontainerImage bool   `json:"allow_devcontainer_image"`
	InstallCache           bool   `json:"install_cache"`
	// The first-start install-script allowance and version picker (lane
	// LEFT-SBX, ruling P-136). Optional so an older dashboard's PUT (no
	// key) keeps the file's values.
	InstallScripts      *string                               `json:"install_scripts,omitempty"`
	InstallScriptsTools *[]string                             `json:"install_scripts_tools,omitempty"`
	InstallScriptPins   *[]config.TerminalSandboxOCIScriptPin `json:"install_script_pins,omitempty"`
	InstallVersions     *map[string]string                    `json:"install_versions,omitempty"`
	// InstallCatalog is read-only (GET): the install-source tools the
	// pickers offer, each with its built-in script pins.
	InstallCatalog []terminalSandboxInstallCatalogRow `json:"install_catalog,omitempty"`
}

// terminalSandboxInstallCatalogRow is one install-source tool as the Card's
// pickers show it.
type terminalSandboxInstallCatalogRow struct {
	Tool         string                             `json:"tool"`
	Package      string                             `json:"package"`
	Kind         string                             `json:"kind"`
	NeedsScripts bool                               `json:"needs_scripts"`
	DocURL       string                             `json:"doc_url"`
	BuiltinPins  []terminalSandboxInstallBuiltinPin `json:"builtin_pins"`
	// FetchesPackages says the tool's install script installs more
	// packages, so a pin counts only with their registry integrity values
	// (R-014, ruling P-142); the Card then asks for them.
	FetchesPackages bool `json:"script_fetches_packages"`
}

// terminalSandboxInstallBuiltinPin is one script pin Observer ships.
type terminalSandboxInstallBuiltinPin struct {
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	File      string `json:"file"`
	Grounding string `json:"grounding"`
	// Packages counts the fetched artifacts the pin names by integrity.
	Packages int `json:"packages"`
}

// terminalSandboxInstallCatalog is the install-source catalog for the
// Card's pickers (never free text).
func terminalSandboxInstallCatalog() []terminalSandboxInstallCatalogRow {
	var out []terminalSandboxInstallCatalogRow
	for _, src := range integration.InstallSources() {
		row := terminalSandboxInstallCatalogRow{Tool: src.Tool, Package: src.Package, Kind: string(src.Kind), NeedsScripts: src.NeedsInstallScripts, DocURL: src.DocURL, BuiltinPins: []terminalSandboxInstallBuiltinPin{}, FetchesPackages: src.ScriptFetchesPackages}
		for _, p := range src.ScriptPins {
			row.BuiltinPins = append(row.BuiltinPins, terminalSandboxInstallBuiltinPin{Version: p.Version, SHA256: p.SHA256, File: p.File, Grounding: p.Grounding, Packages: len(p.Packages)})
		}
		out = append(out, row)
	}
	return out
}

// handleTerminalSandboxConfig serves GET/PUT
// /api/terminal/sandbox/config. The probe endpoint at /api/terminal/sandbox
// remains a read-only report of the RUNNING daemon; this route edits the
// on-disk config that binds on the next restart.
func (s *Server) handleTerminalSandboxConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleTerminalSandboxConfigGet(w, r)
	case http.MethodPut:
		s.handleTerminalSandboxConfigPut(w, r)
	default:
		http.Error(w, "GET or PUT only", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleTerminalSandboxConfigGet(w http.ResponseWriter, r *http.Request) {
	confirmTok := setConfirmCookie(w, r)
	// The base a save sends back as ?base_etag= (T-639).
	etag, _ := configEtag(s.opts.ConfigPath)
	cfg, err := loadConfigForDashboard(s.opts.ConfigPath)
	if err != nil {
		writeErr(w, fmt.Errorf("load sandbox config: %w", err))
		return
	}
	p := sandboxConfigPayload(cfg.Terminal.Sandbox)
	// The org's forbid lives in the composed managed view, never in the
	// file (lane BOXSIGNIN, audit finding 3).
	if s.opts.SandboxSignInForbidden != nil && s.opts.SandboxSignInForbidden() {
		p.SignInSeedForbidden = true
	}
	writeJSON(w, map[string]any{
		"config_etag":              etag,
		"confirm_token":            confirmTok,
		"config_writable":          s.opts.ConfigPath != "",
		"restart_required_on_save": true,
		"sandbox":                  p,
	})
}

func (s *Server) handleTerminalSandboxConfigPut(w http.ResponseWriter, r *http.Request) {
	if !requireJSONConfirm(w, r) {
		return
	}
	if s.opts.ConfigPath == "" {
		http.Error(w, "config path not configured - server has no file to save to", http.StatusConflict)
		return
	}
	var body terminalSandboxConfigPayload
	if err := decodeJSONBody(r, &body); err != nil {
		http.Error(w, "decode terminal sandbox config: "+err.Error(), http.StatusBadRequest)
		return
	}

	next, err := normalizedSandboxConfig(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// The ONE save pipeline (T-572): the established remoteManageMu ->
	// configWriteMu lock domain, `?dry_run=1` previews the masked diff and
	// writes nothing, `?base_etag=` refuses a file changed since that
	// preview, and the write is validated, read back and audited like every
	// section save.
	var savedMXCTier string // the audit row says when a save loosens the MXC tier floor
	var loadedLimits config.HostedLimitKeys
	var sentLimits *hostedLimitsSetPayload
	if body.Hosted != nil {
		sentLimits = body.Hosted.LimitsSet
	}
	s.commitConfigEdit(w, r, configEdit{
		section: "terminal.sandbox",
		alsoWrite: func(prev, cfg config.Config) ([]config.Patch, []string) {
			return hostedLimitsAlsoWrite(sentLimits, loadedLimits, prev, cfg)
		},
		apply: func(cfg *config.Config) {
			savedMXCTier = cfg.Terminal.Sandbox.Windows.MXCTier
			loadedLimits = cfg.Terminal.Sandbox.Hosted.LimitsSet
			loadedHosted := cfg.Terminal.Sandbox.Hosted
			// The reply's limits_set is the file after this save.
			defer func() {
				cfg.Terminal.Sandbox.Hosted.LimitsSet = hostedLimitsAfterSave(sentLimits, loadedLimits, loadedHosted, cfg.Terminal.Sandbox.Hosted)
			}()
			// Omitted optional fields keep their saved value (see the payload).
			if body.Enabled == nil {
				next.Enabled = cfg.Terminal.Sandbox.Enabled
			}
			if body.DefaultOn == nil {
				next.DefaultOn = cfg.Terminal.Sandbox.DefaultOn
			}
			if body.Egress == nil {
				next.Egress = cfg.Terminal.Sandbox.Egress
			}
			if body.AllowToolConfigWrites == nil {
				next.AllowToolConfigWrites = cfg.Terminal.Sandbox.AllowToolConfigWrites
			}
			if body.EgressAllowCIDRs == nil {
				next.EgressAllowCIDRs = cfg.Terminal.Sandbox.EgressAllowCIDRs
			}
			if body.EgressAllowHosts == nil {
				next.EgressAllowHosts = cfg.Terminal.Sandbox.EgressAllowHosts
			}
			if body.PassEnv == nil {
				next.PassEnv = cfg.Terminal.Sandbox.PassEnv
			}
			if body.SignInSeedTools == nil {
				next.SignInSeedTools = cfg.Terminal.Sandbox.SignInSeedTools
			}
			if body.AllowOSC52Clipboard == nil {
				next.AllowOSC52Clipboard = cfg.Terminal.Sandbox.AllowOSC52Clipboard
			}
			if body.Backends == nil {
				next.Backends = cfg.Terminal.Sandbox.Backends
			}
			if body.MinIsolation == nil {
				next.MinIsolation = cfg.Terminal.Sandbox.MinIsolation
			}
			if body.LiveRunUpdatePolicy == nil {
				next.LiveRunUpdatePolicy = cfg.Terminal.Sandbox.LiveRunUpdatePolicy
			}
			if body.OCI == nil {
				next.OCI = cfg.Terminal.Sandbox.OCI
			} else {
				cur := cfg.Terminal.Sandbox.OCI
				if body.OCI.InstallScripts == nil {
					next.OCI.InstallScripts = cur.InstallScripts
				}
				if body.OCI.InstallScriptsTools == nil {
					next.OCI.InstallScriptsTools = cur.InstallScriptsTools
				}
				if body.OCI.InstallScriptPins == nil {
					next.OCI.InstallScriptPins = cur.InstallScriptPins
				}
				if body.OCI.InstallVersions == nil {
					next.OCI.InstallVersions = cur.InstallVersions
				}
			}
			if body.MXC == nil {
				next.MXC = cfg.Terminal.Sandbox.MXC
			}
			if body.Seatbelt == nil {
				next.Seatbelt = cfg.Terminal.Sandbox.Seatbelt
			}
			if body.AppleContainer == nil {
				next.AppleContainer = cfg.Terminal.Sandbox.AppleContainer
			}
			if body.Landlock == nil {
				next.Landlock = cfg.Terminal.Sandbox.Landlock
			}
			if body.Hosted == nil {
				next.Hosted = cfg.Terminal.Sandbox.Hosted
			} else {
				keepHostedOnPut(&next.Hosted, body.Hosted, cfg.Terminal.Sandbox.Hosted)
			}
			if body.VendorForcedNative == nil {
				next.VendorForcedNative = cfg.Terminal.Sandbox.VendorForcedNative
			}
			if body.Seccomp == nil {
				next.Seccomp = cfg.Terminal.Sandbox.Seccomp
			}
			body.terminalSandboxGatewayRowPayload.keepUnsent(&next, cfg.Terminal.Sandbox)
			body.terminalSandboxTiersPayload.keepUnsent(&next, cfg.Terminal.Sandbox)
			body.terminalSandboxCopiesPayload.keepUnsent(&next, cfg.Terminal.Sandbox)
			body.terminalSandboxSandHoldPayload.keepUnsent(&next, cfg.Terminal.Sandbox)
			body.terminalSandboxAppsPayload.keepUnsent(&next, cfg.Terminal.Sandbox)
			keepUnsentSandboxBlocks(&next, cfg.Terminal.Sandbox, body.Setup != nil)
			cfg.Terminal.Sandbox = next
		},
		auditAction: "terminal_sandbox_config",
		auditDetailFor: func(cfg config.Config) string {
			n := cfg.Terminal.Sandbox
			return fmt.Sprintf(
				"enabled=%v default_on=%v egress=%s egress_allow_cidrs=%d tool_config_writes=%v remote_clone=%v worktree=%v mask_paths=%d ro_binds=%d rw_binds=%d backends=%d min_isolation=%s oci_rootful=%v oci_devcontainer=%v seatbelt_keychain=%v mxc_tier=%s mxc_tier_loosened=%v",
				n.Enabled, n.DefaultOn, n.Egress, len(n.EgressAllowCIDRs), n.AllowToolConfigWrites, n.AllowRemoteClone, n.AllowWorktreeSource,
				len(n.MaskPaths), len(n.ExtraROBinds), len(n.ExtraRWBinds), len(n.Backends), n.MinIsolation, n.OCI.AllowRootful, n.OCI.AllowDevcontainerImage, n.Seatbelt.AllowKeychain,
				n.Windows.MXCTier, mxcTierLoosens(savedMXCTier, n.Windows.MXCTier),
			)
		},
		// restart_required comes from the changed keys' restart classes
		// (configschema annotations: the block binds on the next launch,
		// workspaces_dir needs a restart), never a constant here (D-R4-1).
		extra: func(cfg config.Config) map[string]any {
			return map[string]any{
				"sandbox": sandboxConfigPayload(cfg.Terminal.Sandbox),
			}
		},
		// The save binds on the next launch through the same seam a setup
		// step's Enable uses (sandbox_setup.go applySandboxLive).
		afterWrite: func(config.Config) map[string]any {
			s.applySandboxLive(r)
			return nil
		},
	})
}

func sandboxConfigPayload(c config.TerminalSandboxConfig) terminalSandboxConfigPayload {
	dbExport := c.Hosted.DBExport
	guardHooks := c.Hosted.GuardHooks
	if guardHooks == "" {
		guardHooks = "auto" // the empty value's meaning (guard_hooks)
	}
	cloneWhere := c.Hosted.CloneWhere
	modelRoute := c.Hosted.ModelRoute
	egress := c.Egress
	if egress == "" {
		egress = "internet" // the empty value's meaning ([terminal.sandbox].egress)
	}
	writes := c.AllowToolConfigWrites
	cidrs := nonNilStrings(c.EgressAllowCIDRs)
	hosts := nonNilStrings(c.EgressAllowHosts)
	passEnv := nonNilStrings(c.PassEnv)
	signInTools := nonNilStrings(c.SignInSeedTools)
	osc52 := c.AllowOSC52Clipboard
	backends := nonNilStrings(c.Backends)
	floor := c.MinIsolation
	vendorForced := c.VendorForcedNative
	if vendorForced == "" {
		vendorForced = config.Default().Terminal.Sandbox.VendorForcedNative
	}
	liveRunPolicy := c.LiveRunUpdatePolicy
	installScripts := c.OCI.InstallScripts
	if installScripts == "" {
		installScripts = "pinned"
	}
	installTools := nonNilStrings(c.OCI.InstallScriptsTools)
	installPins := append([]config.TerminalSandboxOCIScriptPin{}, c.OCI.InstallScriptPins...)
	installVersions := map[string]string{}
	for k, v := range c.OCI.InstallVersions {
		installVersions[k] = v
	}
	if liveRunPolicy == "" {
		liveRunPolicy = "defer" // the empty value's meaning (live_run_update_policy)
	}
	seccomp := c.Seccomp
	enabled, defaultOn := c.Enabled, c.DefaultOn
	p := terminalSandboxConfigPayload{
		Enabled:                &enabled,
		Backend:                c.Backend,
		HomeMode:               c.HomeMode,
		DefaultOn:              &defaultOn,
		AllowRemoteClone:       c.AllowRemoteClone,
		RemoteAllowedHosts:     nonNilStrings(c.RemoteAllowedHosts),
		AllowWorktreeSource:    c.AllowWorktreeSource,
		WorkspacesDir:          c.WorkspacesDir,
		WorkspaceRetentionDays: c.WorkspaceRetentionDays,
		MaskPaths:              nonNilStrings(c.MaskPaths),
		ExtraROBinds:           nonNilStrings(c.ExtraROBinds),
		ExtraRWBinds:           nonNilStrings(c.ExtraRWBinds),
		PrepTimeoutSeconds:     c.PrepTimeoutSeconds,
		Egress:                 &egress,
		AllowToolConfigWrites:  &writes,
		EgressAllowCIDRs:       &cidrs,
		EgressAllowHosts:       &hosts,
		PassEnv:                &passEnv,
		SignInSeedTools:        &signInTools,
		SignInSeedCatalog:      integration.SandboxSignInTools(),
		SignInSeedForbidden:    c.SignInSeedForbidden,
		AllowOSC52Clipboard:    &osc52,
		Backends:               &backends,
		MinIsolation:           &floor,
		LiveRunUpdatePolicy:    &liveRunPolicy,
		OCI: &terminalSandboxOCIPayload{
			AllowRootful: c.OCI.AllowRootful, Socket: c.OCI.Socket, Image: c.OCI.Image,
			PodmanUserns: c.OCI.PodmanUserns, StopGraceSeconds: c.OCI.StopGraceSeconds,
			AllowDevcontainerImage: c.OCI.AllowDevcontainerImage, InstallCache: c.OCI.InstallCache,
			InstallScripts: &installScripts, InstallScriptsTools: &installTools, InstallScriptPins: &installPins, InstallVersions: &installVersions,
			InstallCatalog: terminalSandboxInstallCatalog(),
		},
		MXC: &terminalSandboxMXCPayload{
			StopGraceSeconds: c.MXC.StopGraceSeconds, ProbeTimeoutSeconds: c.MXC.ProbeTimeoutSeconds,
		},
		Seatbelt: &terminalSandboxSeatbeltPayload{AllowKeychain: c.Seatbelt.AllowKeychain, Driver: c.Seatbelt.Driver},
		AppleContainer: &terminalSandboxAppleContainerPayload{
			Image: c.AppleContainer.Image, MemoryMiB: c.AppleContainer.MemoryMiB, CPUs: c.AppleContainer.CPUs,
		},
		Landlock:                         &terminalSandboxLandlockPayload{MinABI: c.Landlock.MinABI},
		VendorForcedNative:               &vendorForced,
		Seccomp:                          &seccomp,
		Setup:                            &terminalSandboxSetupPayload{AllowElevated: c.Setup.AllowElevated},
		terminalSandboxGatewayRowPayload: gatewayRowPayloadFor(c),
		terminalSandboxTiersPayload:      tiersPayloadFor(c),
		terminalSandboxCopiesPayload:     copiesPayloadFor(c),
		terminalSandboxSandHoldPayload:   sandholdPayloadFor(c),
		terminalSandboxAppsPayload:       appsPayloadFor(c),
		Hosted: &terminalSandboxHostedPayload{
			MinSessionMinutes: c.Hosted.MinSessionMinutes, KeyCustody: c.Hosted.KeyCustody, MemoryImages: c.Hosted.MemoryImages,
			CheckpointMinutes: c.Hosted.CheckpointMinutes, MaxRunMinutes: c.Hosted.MaxRunMinutes, DailyBoxMinutes: c.Hosted.DailyBoxMinutes,
			DBExport: &dbExport,
			E2B:      hostedProviderToPayload(c.Hosted.E2B), Modal: hostedProviderToPayload(c.Hosted.Modal), Vercel: hostedProviderToPayload(c.Hosted.Vercel),
			Docker:   hostedProviderPayloadPtr(c.Hosted.Docker),
			InstaBox: hostedProviderPayloadPtr(c.Hosted.InstaBox),
			Daytona:  hostedProviderPayloadPtr(c.Hosted.Daytona),

			terminalSandboxHostedDiffPayload: hostedDiffPayloadFor(c.Hosted),
			hostedPrivateRangesPayload:       hostedPrivateRangesToPayload(c.Hosted),
			// lane HOOKS
			GuardHooks: &guardHooks,
			// SBXD-5: the clone location.
			CloneWhere: &cloneWhere,
			// SandHold phase 3: the model route asked for.
			ModelRoute: &modelRoute,
			// Decision SBXD-8's two keys.
			terminalSandboxHostedUploadPayload: hostedUploadToPayload(c.Hosted),
		},
	}
	hostedKeySettingsPayload(p.Hosted, c.Hosted)
	p.Hosted.LimitsSet = hostedLimitsSetToPayload(c.Hosted.LimitsSet)
	p.Hosted.KeptAlive = hostedKeptAliveToPayload(c.Hosted)
	return p
}

// keepUnsentSandboxBlocks puts back the [terminal.sandbox] keys the payload
// has no field for (each has its own route, CLI or pin), so a Settings
// save never resets them (lane O4: a save rebuilt the block from the
// payload, which dropped every key it does not carry). The vm, readopt,
// wslc, hcs and windows blocks are the tiers payload's now, kept by its
// keepUnsent when a save omits them (dashboard CLI parity lane L3).
// sentSetup says the body carried a setup field; without one the saved
// [terminal.sandbox.setup] is kept, so a save from a client that predates
// the allow_elevated toggle never turns it off (P-254).
func keepUnsentSandboxBlocks(next *config.TerminalSandboxConfig, saved config.TerminalSandboxConfig, sentSetup bool) {
	next.ProviderDirect = saved.ProviderDirect
	// The strace switch has its own route (POST
	// /api/terminal/sandbox/ptrace-seize, lane ptrace); this save never
	// writes it, whatever the body says.
	next.SeccompAllowSeize = saved.SeccompAllowSeize
	if !sentSetup {
		next.Setup = saved.Setup
	}
}

// sentBool is a sent switch's value, false when it was not sent (the save
// then keeps the saved value: handleTerminalSandboxConfigPut's apply).
func sentBool(b *bool) bool { return b != nil && *b }

func normalizedSandboxConfig(p terminalSandboxConfigPayload) (config.TerminalSandboxConfig, error) {
	p.Backend = strings.TrimSpace(p.Backend)
	if p.Backend == "" {
		p.Backend = "bwrap"
	}
	p.HomeMode = strings.TrimSpace(p.HomeMode)
	if p.HomeMode == "" {
		p.HomeMode = "tmpfs"
	}
	p.WorkspacesDir = strings.TrimSpace(p.WorkspacesDir)
	p.RemoteAllowedHosts = cleanStringList(p.RemoteAllowedHosts)
	p.MaskPaths = cleanStringList(p.MaskPaths)
	p.ExtraROBinds = cleanStringList(p.ExtraROBinds)
	p.ExtraRWBinds = cleanStringList(p.ExtraRWBinds)

	if p.WorkspacesDir != "" && !filepath.IsAbs(p.WorkspacesDir) {
		return config.TerminalSandboxConfig{}, fmt.Errorf("terminal.sandbox.workspaces_dir %q must be absolute", p.WorkspacesDir)
	}
	for name, paths := range map[string][]string{
		"mask_paths":     p.MaskPaths,
		"extra_ro_binds": p.ExtraROBinds,
		"extra_rw_binds": p.ExtraRWBinds,
	} {
		for _, path := range paths {
			if !filepath.IsAbs(path) {
				return config.TerminalSandboxConfig{}, fmt.Errorf("terminal.sandbox.%s entry %q must be absolute", name, path)
			}
		}
	}

	next := config.TerminalSandboxConfig{
		Enabled:                sentBool(p.Enabled),
		Backend:                p.Backend,
		HomeMode:               p.HomeMode,
		DefaultOn:              sentBool(p.DefaultOn),
		AllowRemoteClone:       p.AllowRemoteClone,
		RemoteAllowedHosts:     p.RemoteAllowedHosts,
		AllowWorktreeSource:    p.AllowWorktreeSource,
		WorkspacesDir:          p.WorkspacesDir,
		WorkspaceRetentionDays: p.WorkspaceRetentionDays,
		MaskPaths:              p.MaskPaths,
		ExtraROBinds:           p.ExtraROBinds,
		ExtraRWBinds:           p.ExtraRWBinds,
		PrepTimeoutSeconds:     p.PrepTimeoutSeconds,
	}
	if p.Egress != nil {
		next.Egress = strings.TrimSpace(*p.Egress)
	}
	if p.AllowToolConfigWrites != nil {
		next.AllowToolConfigWrites = *p.AllowToolConfigWrites
	}
	if p.EgressAllowCIDRs != nil {
		next.EgressAllowCIDRs = cleanStringList(*p.EgressAllowCIDRs)
	}
	if p.EgressAllowHosts != nil {
		next.EgressAllowHosts = cleanStringList(*p.EgressAllowHosts)
	}
	if p.PassEnv != nil {
		next.PassEnv = cleanStringList(*p.PassEnv)
	}
	if p.SignInSeedTools != nil {
		next.SignInSeedTools = cleanStringList(*p.SignInSeedTools)
	}
	if p.AllowOSC52Clipboard != nil {
		next.AllowOSC52Clipboard = *p.AllowOSC52Clipboard
	}
	if p.Backends != nil {
		next.Backends = cleanStringList(*p.Backends)
	}
	if p.MinIsolation != nil {
		next.MinIsolation = strings.TrimSpace(*p.MinIsolation)
	}
	if p.LiveRunUpdatePolicy != nil {
		next.LiveRunUpdatePolicy = strings.TrimSpace(*p.LiveRunUpdatePolicy)
	}
	if p.MXC != nil {
		next.MXC = config.TerminalSandboxMXCConfig{StopGraceSeconds: p.MXC.StopGraceSeconds, ProbeTimeoutSeconds: p.MXC.ProbeTimeoutSeconds}
	}
	if p.OCI != nil {
		oci, err := normalizedSandboxOCIConfig(p.OCI)
		if err != nil {
			return config.TerminalSandboxConfig{}, err
		}
		next.OCI = oci
	}
	if p.Seatbelt != nil {
		next.Seatbelt = config.TerminalSandboxSeatbeltConfig{AllowKeychain: p.Seatbelt.AllowKeychain, Driver: strings.TrimSpace(p.Seatbelt.Driver)}
	}
	if p.AppleContainer != nil {
		next.AppleContainer = config.TerminalSandboxAppleContainerConfig{
			Image: strings.TrimSpace(p.AppleContainer.Image), MemoryMiB: p.AppleContainer.MemoryMiB, CPUs: p.AppleContainer.CPUs,
		}
	}
	if p.Landlock != nil {
		next.Landlock = config.TerminalSandboxLandlockConfig{MinABI: p.Landlock.MinABI}
	}
	// A client that predates the hosted block validates with its defaults
	// here; the save keeps the file's own block (apply).
	hosted, err := hostedBlockFor(p.Hosted)
	if err != nil {
		return config.TerminalSandboxConfig{}, err
	}
	next.Hosted = hosted
	next.VendorForcedNative = config.Default().Terminal.Sandbox.VendorForcedNative
	if p.VendorForcedNative != nil {
		next.VendorForcedNative = strings.TrimSpace(*p.VendorForcedNative)
	}
	if p.Seccomp != nil {
		next.Seccomp = *p.Seccomp
	}
	if p.Setup != nil {
		next.Setup = config.TerminalSandboxSetupConfig{AllowElevated: p.Setup.AllowElevated}
	}
	p.terminalSandboxGatewayRowPayload.applyTo(&next)
	if err := p.terminalSandboxTiersPayload.applyTo(&next); err != nil {
		return config.TerminalSandboxConfig{}, err
	}
	p.terminalSandboxCopiesPayload.applyTo(&next)
	p.terminalSandboxSandHoldPayload.applyTo(&next)
	p.terminalSandboxAppsPayload.applyTo(&next)
	// Validate against an otherwise-default config before taking the write
	// locks so request mistakes are a 400, not an internal-error-shaped 500.
	probe := config.Default()
	probe.Terminal.Sandbox = next
	if err := config.Validate(probe); err != nil {
		return config.TerminalSandboxConfig{}, err
	}
	return next, nil
}

// normalizedSandboxOCIConfig is normalizedSandboxConfig's OCI block: the
// strings trimmed, and every install-script tool, pin and version checked
// against the install-source catalog the pickers offer.
func normalizedSandboxOCIConfig(o *terminalSandboxOCIPayload) (config.TerminalSandboxOCIConfig, error) {
	oci := config.TerminalSandboxOCIConfig{
		AllowRootful: o.AllowRootful, Socket: strings.TrimSpace(o.Socket), Image: strings.TrimSpace(o.Image),
		PodmanUserns: strings.TrimSpace(o.PodmanUserns), StopGraceSeconds: o.StopGraceSeconds,
		AllowDevcontainerImage: o.AllowDevcontainerImage, InstallCache: o.InstallCache,
	}
	if o.InstallScripts != nil {
		oci.InstallScripts = strings.TrimSpace(*o.InstallScripts)
	}
	// The pickers offer only the install-source catalog; anything else
	// is refused, never written (lane LEFT-SBX).
	inCatalog := func(tool string) bool { _, ok := integration.InstallSourceFor(tool); return ok }
	if o.InstallScriptsTools != nil {
		for _, t := range *o.InstallScriptsTools {
			if !inCatalog(t) {
				return config.TerminalSandboxOCIConfig{}, fmt.Errorf("terminal.sandbox.oci.install_scripts_tools entry %q is not an install-source tool", t)
			}
		}
		oci.InstallScriptsTools = *o.InstallScriptsTools
	}
	if o.InstallScriptPins != nil {
		for _, pin := range *o.InstallScriptPins {
			if !inCatalog(pin.Tool) {
				return config.TerminalSandboxOCIConfig{}, fmt.Errorf("terminal.sandbox.oci.install_script_pins tool %q is not an install-source tool", pin.Tool)
			}
		}
		oci.InstallScriptPins = *o.InstallScriptPins
	}
	if o.InstallVersions != nil {
		for t := range *o.InstallVersions {
			if !inCatalog(t) {
				return config.TerminalSandboxOCIConfig{}, fmt.Errorf("terminal.sandbox.oci.install_versions tool %q is not an install-source tool", t)
			}
		}
		oci.InstallVersions = *o.InstallVersions
	}
	return oci, nil
}

// normalizedSandboxHostedConfig is normalizedSandboxConfig's hosted block,
// every string trimmed.
func normalizedSandboxHostedConfig(h *terminalSandboxHostedPayload) config.TerminalSandboxHostedConfig {
	trim := func(c hostedProviderPayload) config.TerminalSandboxHostedProviderConfig {
		out := config.TerminalSandboxHostedProviderConfig{Region: strings.TrimSpace(c.Region), Template: strings.TrimSpace(c.Template), BoxBinary: strings.TrimSpace(c.BoxBinary)}
		if c.Endpoint != nil {
			out.Endpoint = strings.TrimSpace(*c.Endpoint)
		}
		if c.EndpointSPKISHA256 != nil {
			out.EndpointSPKISHA256 = strings.TrimSpace(*c.EndpointSPKISHA256)
		}
		return out
	}
	out := config.TerminalSandboxHostedConfig{
		MinSessionMinutes: h.MinSessionMinutes, KeyCustody: strings.TrimSpace(h.KeyCustody),
		MemoryImages: strings.TrimSpace(h.MemoryImages), CheckpointMinutes: h.CheckpointMinutes,
		MaxRunMinutes: h.MaxRunMinutes, DailyBoxMinutes: h.DailyBoxMinutes,
		DBExport: h.DBExport != nil && *h.DBExport,
		E2B:      trim(h.E2B), Modal: trim(h.Modal), Vercel: trim(h.Vercel),
		Docker:   trimHostedProvider(h.Docker, trim),
		InstaBox: trimHostedProvider(h.InstaBox, trim),
		Daytona:  trimHostedProvider(h.Daytona, trim),
	}
	h.terminalSandboxHostedDiffPayload.applyTo(&out)
	if h.GuardHooks != nil {
		out.GuardHooks = strings.TrimSpace(*h.GuardHooks)
	}
	if h.ModelRoute != nil {
		out.ModelRoute = strings.TrimSpace(*h.ModelRoute)
	}
	// SBXD-5: an absent clone_where validates as the default and then keeps
	// the saved value (keepHostedOnPut).
	out.CloneWhere = config.Default().Terminal.Sandbox.Hosted.CloneWhere
	if h.CloneWhere != nil {
		out.CloneWhere = strings.TrimSpace(*h.CloneWhere)
	}
	hostedKeySettingsFromPayload(&out, h)
	normalizedHostedUpload(&out, h.terminalSandboxHostedUploadPayload)
	return out
}

// trimHostedProvider is trim over an optional table (the zero table when
// the client sent none; the saved one is kept by the caller).
func trimHostedProvider(p *hostedProviderPayload, trim func(hostedProviderPayload) config.TerminalSandboxHostedProviderConfig) config.TerminalSandboxHostedProviderConfig {
	if p == nil {
		return config.TerminalSandboxHostedProviderConfig{}
	}
	return trim(*p)
}

// hostedProviderPayloadPtr is hostedProviderToPayload as a pointer (a table
// the payload carries optionally).
func hostedProviderPayloadPtr(c config.TerminalSandboxHostedProviderConfig) *hostedProviderPayload {
	p := hostedProviderToPayload(c)
	return &p
}

func cleanStringList(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// handleTerminalSandboxInstallVersions serves GET
// /api/terminal/sandbox/install-versions?tool=<id> (lane LEFT-SBX): the
// published versions the Container sandboxes card's version picker offers
// for one install-source tool. 501 without the seam (a build without the
// container driver), 400 for a tool outside the install-source catalog, 502
// when the registry cannot be read.
func (s *Server) handleTerminalSandboxInstallVersions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	if s.opts.SandboxInstallVersions == nil {
		http.Error(w, "the container sandbox driver is not in this build", http.StatusNotImplemented)
		return
	}
	tool := strings.TrimSpace(r.URL.Query().Get("tool"))
	if _, ok := integration.InstallSourceFor(tool); !ok {
		http.Error(w, "not an install-source tool", http.StatusBadRequest)
		return
	}
	vs, err := s.opts.SandboxInstallVersions(r.Context(), tool)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]any{"tool": tool, "versions": vs})
}
