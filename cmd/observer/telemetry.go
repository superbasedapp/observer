//go:build !sbo_omit_telemetry

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/telemetry"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// telemetryDisclosure is what `observer telemetry consent <tier>` prints
// before applying. The wording is part of the consent surface: it states
// exactly what each tier ships and what never leaves.
const telemetryDisclosure = `TELEMETRY: what each tier sends (the sharing ladder's telemetry rungs):

  off         nothing collected, staged, or sent.
  baseline    content-free counters: daily activity, sessions and their
              durations, tool-use counts, token totals by model tier, error
              classes, app version and OS/arch, and for each prompt cycle the
              model and provider family, input and output sizes, cache
              percentage, end-to-end time, whether the turn was your
              prompt, a system nudge or a tool call (classified on this
              machine; only the label is sent) and a turn id (made on this
              machine from a random key, never the prompt), and whether each session
              was started from the app's own terminal. Every field comes from a closed
              list in the published contract (` + contract.Version + `), which refuses any other
              field: never prompt or output text, code, file contents, file
              paths, project names or commands.
  enrichment  reserved for opt-in enrichment; today it sends what baseline sends.
  deep        baseline, and room for truncated, scrubbed command lines (this
              version sends none yet; its own disclosure, shown above when you choose it; 90-day
              server-side cap; purged when you step down).

WHERE:  SuperBased cloud (the telemetry lane at the [telemetry] endpoint,
        cloud.superbased.app by default), or your self-hosted reporter if you
        ran 'observer telemetry register'. A batch about every 15 minutes,
        size-capped.
YOURS:  where the telemetry server offers it, you can link your machines
        with one code ('observer telemetry link', which says whether it
        does). The code shows only these counts.
WHO:    an install id from a key this machine makes only for usage telemetry
        (derived from its cloud device key, which is generated here and kept in
        the OS keychain; no account, nothing hardware-derived). It shares no
        identifier with a SuperBased Cloud sign-in on this machine.
        'observer telemetry data' shows what the server holds;
        'observer telemetry delete --yes' removes it;
        'observer telemetry reset-id --yes' revokes it and starts a new key
        (this also signs the machine out of cloud intelligence).
OFF:    'observer telemetry consent off' or the dashboard switch (Settings,
        Account) stops it at once; the OBSERVER_TELEMETRY=off env var stops
        collection and sending at any time; [telemetry] enabled = false
        ('observer telemetry disable') stops the sending loop. An organization's policy cannot turn
        it on or change it.
`

// newTelemetryCmd is the `observer telemetry` command group (plan §D2):
// show / consent / enable / disable / register / reset-id.
func newTelemetryCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "telemetry",
		Short: "Show and control usage telemetry (content-free; on by default when not signed in)",
		Long: "Inspect and control the usage telemetry collector. On a machine not signed in to\n" +
			"SuperBased Cloud, usage telemetry is on by default after a one-time notice: about\n" +
			"every 15 minutes it sends content-free counts, sizes and timings (never text,\n" +
			"code or file paths) to cloud.superbased.app. A signed-in machine sends only\n" +
			"after you consent (`consent baseline`). `consent off`, the dashboard switch\n" +
			"(Settings, Account) or OBSERVER_TELEMETRY=off stops it; [telemetry] enabled =\n" +
			"false stops the sending loop. OBSERVER_TELEMETRY_ENDPOINT=<https URL> replaces the default endpoint\n" +
			"(a configured [telemetry] endpoint still wins).\n" +
			"`show` reports the current posture; `consent` sets the tier after full\n" +
			"disclosure; `enable`/`disable` gate the daemon batcher; `data` and `delete`\n" +
			"show or remove what the server holds; `register` points the node at a\n" +
			"self-hosted reporter; `reset-id` rotates the install id.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}
	cmd.AddCommand(newTelemetryShowCmd())
	cmd.AddCommand(newTelemetryConsentCmd())
	cmd.AddCommand(newTelemetryEnableCmd())
	cmd.AddCommand(newTelemetryDisableCmd())
	cmd.AddCommand(newTelemetryRegisterCmd())
	cmd.AddCommand(newTelemetryResetIDCmd())
	cmd.AddCommand(newTelemetryDataCmd())
	cmd.AddCommand(newTelemetryDeleteCmd())
	cmd.AddCommand(newTelemetryLinkCmd())
	cmd.AddCommand(newTelemetryViewTokenCmd())
	cmd.AddCommand(newTelemetryNudgeScanCmd())
	return cmd
}

func newTelemetryShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show the current telemetry posture",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(config.LoadOptions{GlobalPath: ""})
			if err != nil {
				return fmt.Errorf("load config: %w", err)
			}
			// The running daemon decides what is sent, with its own
			// environment (telemetry_show.go); this process's answer is
			// only the fallback.
			d, dErr := readDaemonTelemetrySettings(cmd.Context(), "")
			printTelemetryShow(cmd.OutOrStdout(), cfg, d, dErr, config.TelemetryKillSwitchActive())
			return nil
		},
	}
}

// telemetryOffHint is telemetryOffHintFor with this process's kill switch.
func telemetryOffHint(tc config.TelemetryConfig) string {
	return telemetryOffHintFor(tc.EffectiveTier(), tc.Enabled, config.TelemetryKillSwitchActive())
}

// telemetryOffHintFor is the line `telemetry show` ends with when nothing is
// sent: which of the three keys is off, and the one step that turns the
// content-free default back on. Empty when none of them is off.
func telemetryOffHintFor(tier string, enabled, killSwitch bool) string {
	switch {
	case killSwitch:
		return "Telemetry is off: OBSERVER_TELEMETRY is set. Unset it and restart Observer to turn the content-free default back on."
	case tier == contract.TierOff:
		return "Telemetry is off. `observer telemetry consent baseline` turns the content-free default back on."
	case !enabled:
		return "Telemetry is off: the sending loop is disabled. `observer telemetry enable` turns it back on."
	}
	return ""
}

func enabledWord(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

func newTelemetryConsentCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "consent <tier>",
		Short: "Set the consent tier (off|baseline|enrichment|deep) after full disclosure",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			tier := strings.ToLower(strings.TrimSpace(args[0]))
			if !contract.ValidTier(tier) {
				return fmt.Errorf("unknown tier %q; valid: off, baseline, enrichment, deep (legacy: usage, error)", tier)
			}
			// Deep-tier disclosure is explicit at consent time (plan §D2):
			// the CANONICAL contract text is shown verbatim and the consent
			// request is bound to its sha256 — the server records the
			// digest-bound receipt and refuses any other digest (BR-10.7).
			if tier == contract.TierDeep {
				fmt.Fprint(cmd.OutOrStdout(), contract.DeepDisclosure)
				fmt.Fprintln(cmd.OutOrStdout(), "---")
			}
			fmt.Fprint(cmd.OutOrStdout(), telemetryDisclosure)
			res, err := applyTelemetryConsentChange(tier, telemetryViaConsent)
			for _, n := range res.Notes {
				fmt.Fprintln(cmd.OutOrStdout(), n)
			}
			for _, w := range res.Warnings {
				fmt.Fprintln(os.Stderr, "WARN: "+w)
			}
			return err
		},
	}
}

// telemetryConsentChange reports what applyTelemetryConsentChange did:
// the tier before and after, and the lines the person should see (Notes) or
// be warned about (Warnings, already without the "WARN: " prefix).
type telemetryConsentChange struct {
	Previous string   `json:"previous"`
	Tier     string   `json:"tier"`
	Notes    []string `json:"notes,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// applyTelemetryConsentChange is the ONE consent act, shared by
// `observer telemetry consent` and the dashboard's usage telemetry switch:
// it writes the tier, purges staged rows a lower tier may not send, makes
// the telemetry server hold the change in the same act (a raise above
// baseline fails and rolls back when the server cannot record it), and
// moves the "collected from" watermark when the change passes through off.
// The caller shows the disclosure first. It then records the consent (the
// receipt a machine signed in to SuperBased Cloud needs before anything is
// sent) and, for a tier above off, that the notice was shown: the person
// read the disclosure to give it. via names where (telemetryViaConsent for
// the command, telemetryViaDashboard for the switch).
func applyTelemetryConsentChange(tier, via string) (telemetryConsentChange, error) {
	res := telemetryConsentChange{Tier: tier}
	if !contract.ValidTier(tier) {
		return res, fmt.Errorf("unknown tier %q; valid: off, baseline, enrichment, deep (legacy: usage, error)", tier)
	}
	resolved, err := config.ResolveGlobalPath("")
	if err != nil {
		return res, fmt.Errorf("resolve config path: %w", err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: resolved})
	if err != nil {
		return res, fmt.Errorf("load config: %w", err)
	}
	// The tier the config carried BEFORE this consent — the downgrade-
	// from-deep detection below needs the pre-change value.
	prevTier := cfg.Telemetry.EffectiveTier()
	res.Previous = prevTier
	// Downgrades take effect immediately AND purge staged rows the new tier
	// may not emit (plan §D2), even with the loop off.
	if err := applyTelemetryConsent(tier); err != nil {
		return res, err
	}
	// Deep consent must reach the server in the same act: the receipt is the
	// grant. Offline deep consent would create a local tier the server
	// refuses deep events for — fail loudly instead, and roll the local tier
	// back so config and server agree.
	if tier == contract.TierDeep {
		if err := postDeepConsent(&cfg, http.MethodPost, ""); err != nil {
			_ = applyTelemetryConsent(prevTier)
			return res, fmt.Errorf("deep consent needs the telemetry endpoint to record the receipt: %w", err)
		}
	}
	// A downgrade FROM deep must also reach the server in the same act:
	// otherwise the server keeps a live receipt and admits deep events the
	// user just withdrew consent for (live-caught in the BR-10.7 wave). POST
	// /v1/consent routes through RevokeDeep server-side, purging deep raw.
	if prevTier == contract.TierDeep && tier != contract.TierDeep {
		if err := postDeepConsent(&cfg, http.MethodDelete, ""); err != nil {
			// Downgrade still stands locally (durable act), but the user
			// must know the server-side revocation failed.
			res.Warnings = append(res.Warnings, fmt.Sprintf("server-side deep revoke failed (%v); deep data may remain until the 90-day sweep; retry with the telemetry endpoint reachable", err))
		} else {
			res.Notes = append(res.Notes, "server-side deep consent revoked; deep raw purged.")
		}
	}
	// Base-tier changes reach the server in the same act too (the BR-10.7
	// lesson generalized). A raise ABOVE baseline fails loudly (rollback
	// local): the server must hold that consent before anything more is
	// sent. Baseline is the default rung, which every install holds without
	// ever asking the server, so a move to baseline (and any downgrade)
	// stands locally with a warning on server failure; the loop makes the
	// server hold the local tier on its next cycle.
	if tier != contract.TierDeep {
		if err := postBaseConsent(&cfg, tier); err != nil {
			if consentNeedsServer(prevTier, tier) {
				_ = applyTelemetryConsent(prevTier)
				return res, fmt.Errorf("consent needs the telemetry endpoint to reach the server: %w", err)
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("server-side consent update failed (%v): local tier stands; the server ceiling check re-syncs on the next cycle", err))
		}
	}
	// The "collected from" watermark: any consent change through off
	// restarts collection from now. Turning it off records the off moment;
	// turning it on from off records the on moment, so the off period is
	// never counted (telemetry_watermark.go). A raise between two tiers
	// that are on (error to baseline, baseline to enrichment or deep, one
	// branch to the other) moves it too: the higher tier covers only
	// activity after this consent, never the look-back before it (v1.49.2
	// TEL-S10 ruling).
	if tier == contract.TierOff || prevTier == contract.TierOff || !telemetrygate.Admits(prevTier, tier) {
		telemetryMarkNotPermitted(cfg, time.Now())
	}
	// The recorded consent (telemetry_gate.go). Its write failing leaves a
	// signed-in machine off and an unsigned one on the default: say so.
	now := time.Now()
	if err := writeTelemetryConsentReceipt(cfg, contract.EffectiveTier(tier), via, now); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("could not record the consent (%v); on a machine signed in to SuperBased Cloud nothing is sent until it is recorded", err))
	}
	if tier != contract.TierOff {
		if err := recordTelemetryNoticeShown(cfg, via, now); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("could not record that the notice was shown (%v)", err))
		}
	}
	res.Notes = append(res.Notes, fmt.Sprintf("consent tier set to %s.", tier))
	return res, nil
}

// consentNeedsServer reports whether a consent change from prev to next must
// be recorded by the server before it takes effect locally: only a move to
// a tier above the content-free default (deep, enrichment) that prev did not
// already allow, which includes a move between deep and enrichment (TEL-4:
// they are separate branches, not one ladder). Baseline is the default every
// install starts at with no server exchange, so turning telemetry back on
// never depends on the server being reachable; neither does any downgrade.
func consentNeedsServer(prev, next string) bool {
	return telemetrygate.AboveDefault(next) && !telemetrygate.Admits(prev, next)
}

// applyTelemetryConsent persists the tier and purges now-inadmissible rows.
func applyTelemetryConsent(tier string) error {
	resolved, err := config.ResolveGlobalPath("")
	if err != nil {
		return fmt.Errorf("resolve config path: %w", err)
	}
	cfg, err := setTelemetryKey(resolved, "telemetry.tier", tier)
	if err != nil {
		return err
	}
	// Purge staged rows the new tier may not emit, on any change (a
	// downgrade, or a move between deep and enrichment; TEL-4); fail-soft:
	// the config change is the durable act.
	if contract.ValidTier(tier) {
		if database, derr := openTelemetryDB(resolved, cfg); derr == nil {
			c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{Tier: tier})
			if _, perr := c.PurgeAboveTier(context.Background(), tier); perr != nil {
				fmt.Fprintf(os.Stderr, "WARN telemetry purge on downgrade: %v\n", perr)
			}
			_ = database.Close()
		}
	}
	return nil
}

// setTelemetryKey sets one [telemetry] key in the config file at path and
// writes only that key (config.EditFile): the person's file keeps its own
// lines and comments and never grows into a full rendering of every default.
// It returns the config as written.
func setTelemetryKey(path, key, value string) (config.Config, error) {
	cfg, err := config.EditFile(path, func(c *config.Config) error {
		return config.SetConfigKey(c, key, value)
	})
	if err != nil {
		return config.Config{}, fmt.Errorf("save config: %w", err)
	}
	return cfg, nil
}

func newTelemetryEnableCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "enable",
		Short: "Enable the daemon-side collector loop (second key after consent)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return setTelemetryEnabled(true)
		},
	}
}

func newTelemetryDisableCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "disable",
		Short: "Disable the daemon-side collector loop",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return setTelemetryEnabled(false)
		},
	}
}

func setTelemetryEnabled(enabled bool) error {
	resolved, err := config.ResolveGlobalPath("")
	if err != nil {
		return fmt.Errorf("resolve config path: %w", err)
	}
	cfg, err := setTelemetryKey(resolved, "telemetry.enabled", fmt.Sprintf("%t", enabled))
	if err != nil {
		return err
	}
	// Either way collection restarts from now: disabling records the off
	// moment, and enabling must not count the time the loop was disabled.
	telemetryMarkNotPermitted(cfg, time.Now())
	return nil
}

func newTelemetryRegisterCmd() *cobra.Command {
	var code string
	cmd := &cobra.Command{
		Use:   "register",
		Short: "Register this install with a self-hosted reporter (needs an enrollment code)",
		Long: "Register this install with the self-hosted observer_reporter at the\n" +
			"[telemetry] endpoint, using an enrollment code from the reporter's operator\n" +
			"(reporterd admin enroll). The install token is stored 0600 next to the\n" +
			"store and never printed. Not needed for the default cloud lane.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(code) == "" {
				return fmt.Errorf("register: --code is required (ask the reporter operator: reporterd admin enroll <user>)")
			}
			msg, err := telemetryRegisterWithCode(code)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), msg)
			return nil
		},
	}
	cmd.Flags().StringVar(&code, "code", "", "enrollment code from the reporter operator")
	return cmd
}

// telemetryRegisterWithCode is `observer telemetry register --code` (and
// POST /api/telemetry/register): register this install with the self-hosted
// reporter at the [telemetry] endpoint. It returns the line the CLI prints,
// which names the install id, the endpoint and the token's path, never the
// token or the code.
func telemetryRegisterWithCode(code string) (string, error) {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: ""})
	if err != nil {
		return "", fmt.Errorf("load config: %w", err)
	}
	_, iid, err := telemetryRegister(cfg, strings.TrimSpace(code))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("registered install %s with %s; token stored at %s", iid, cfg.Telemetry.EffectiveEndpoint(), telemetryTokenPath(cfg)), nil
}

// telemetryRegister mints an install + token via POST /v1/register and
// stores the token 0600. Idempotent: an existing token file short-circuits.
// On success the collector ADOPTS the server-issued install id (see
// adoptServerInstallID) — the wire identity must be the registered one.
func telemetryRegister(cfg config.Config, code string) (token, installID string, err error) {
	if ep := cfg.Telemetry.ResolveEndpoint(); ep.URL == "" {
		if ep.Warning != "" {
			return "", "", fmt.Errorf("register: %s", ep.Warning)
		}
		return "", "", fmt.Errorf("register: no telemetry endpoint configured")
	}
	if p := telemetryTokenPath(cfg); p != "" {
		if b, rerr := os.ReadFile(p); rerr == nil && len(strings.TrimSpace(string(b))) > 0 {
			return "", "", fmt.Errorf("already registered (token at %s); use reset-id to rotate", p)
		}
	}
	body, _ := json.Marshal(map[string]string{"enrollment_code": strings.TrimSpace(code)})
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(cfg.Telemetry.EffectiveEndpoint(), "/")+"/v1/register",
		strings.NewReader(string(body)))
	if err != nil {
		return "", "", fmt.Errorf("register: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient().Do(req)
	if err != nil {
		return "", "", fmt.Errorf("register: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		InstallID    string `json:"install_id"`
		InstallToken string `json:"install_token"`
		Error        string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", "", fmt.Errorf("register: decode (http %d): %w", resp.StatusCode, err)
	}
	switch out.Error {
	case "enrollment_required":
		return "", "", fmt.Errorf("register: this telemetry server needs an enrollment code; the telemetry server's operator issues it, then run `observer telemetry register --code <code>`")
	case "enrollment_invalid":
		return "", "", fmt.Errorf("register: the telemetry server refused the enrollment code (invalid, used or expired); ask the telemetry server's operator for a new one")
	}
	if out.InstallID == "" || out.InstallToken == "" {
		if out.Error == "bad_schema" {
			return "", "", fmt.Errorf("register: the telemetry server did not accept an enrollment code; it may predate enrollment codes")
		}
		return "", "", fmt.Errorf("register: server returned no identity (http %d %s)", resp.StatusCode, out.Error)
	}
	if err := telemetryStoreToken(cfg, out.InstallToken); err != nil {
		return "", "", err
	}
	if err := adoptServerInstallID(cfg, out.InstallID); err != nil {
		return "", "", fmt.Errorf("register: adopt install id: %w", err)
	}
	return out.InstallToken, out.InstallID, nil
}

// adoptServerInstallID makes the collector use the server-issued install
// id. The ingest plane stores raw_events.install_id with a foreign key into
// ITS installs table, so only the REGISTERED identity is ever admitted; the
// locally minted one (anonymity window before register, plan §D2) exists
// only until this point. Adoption replaces it wholesale: the seq space
// restarts at 1 for the new identity and staged rows under the old identity
// are discarded — they were never sent, so nothing observable is lost.
func adoptServerInstallID(cfg config.Config, serverIID string) error {
	database, err := openTelemetryDB("", cfg)
	if err != nil {
		return err
	}
	defer database.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := store.NewTelemetryStore(database).ReplaceInstallID(ctx, serverIID); err != nil {
		return fmt.Errorf("replace install identity: %w", err)
	}
	return nil
}

// telemetryStoreFor is the telemetry collector's store seam over an open
// node database (TEL-S9): every collector cmd/observer builds is constructed
// over it, so the collector holds no SQL of its own.
func telemetryStoreFor(database *sql.DB) telemetry.Store {
	return store.NewTelemetryStore(database)
}

func newTelemetryResetIDCmd() *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "reset-id",
		Short: "Rotate the install id and start a new turn id sequence (purges staged rows)",
		Long: `reset-id gives this machine a new usage telemetry install id.

Staged events that were not sent yet are dropped and derived again under the
new id. Prompt-cycle turn ids sent under the new id use a new local key, so
they cannot be joined to the old id's.

On the SuperBased Cloud lane (--yes): it revokes the current install on the
server, deletes the record version 1.49.1 sent under this machine's device
key, and replaces the cloud device key, which also signs this machine out of
cloud intelligence. A revoked install's events stay on the server until its
retention ends; run 'observer telemetry delete --yes' first to remove them.

With OBSERVER_TELEMETRY set (the kill switch) nothing reaches the server: the
current install is not revoked, and the record version 1.49.1 sent under the
device key can no longer be revoked or deleted once that key is replaced.

On a self-hosted reporter it drops the install token; run 'observer telemetry
register' to register the new id there.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			msg, err := telemetryResetID(cmd.Context(), yes)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), msg)
			return nil
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "confirm a cloud-lane reset (replaces the device key)")
	return cmd
}

// errTelemetryResetNeedsYes is reset-id's refusal on the cloud lane without
// --yes (the dashboard's confirm).
var errTelemetryResetNeedsYes = errors.New("on the cloud telemetry lane, reset-id revokes this machine's install and replaces its cloud device key, which also signs this machine out of cloud intelligence; re-run with --yes to confirm")

// telemetryResetID is `observer telemetry reset-id` (and POST
// /api/telemetry/reset-id): rotate the install id. yes confirms a cloud-lane
// reset, which replaces the device key. It returns the line the CLI prints.
func telemetryResetID(ctx context.Context, yes bool) (string, error) {
	cfg, database, cleanup, err := openTelemetryCollectorDB()
	if err != nil {
		return "", err
	}
	defer cleanup()
	c := telemetry.NewCollector(telemetryStoreFor(database), telemetry.CollectorConfig{
		Tier: cfg.Telemetry.EffectiveTier(),
	})
	// Cloud lane (no reporter install token): the install id is
	// derived from the device key, so rotating means a new key.
	if telemetryLoadToken(cfg) == "" {
		if !yes {
			return "", errTelemetryResetNeedsYes
		}
		if err := resetCloudTelemetryID(ctx, cfg, c); err != nil {
			return "", err
		}
		if config.TelemetryKillSwitchActive() {
			return "device key cleared and the install id reset locally; OBSERVER_TELEMETRY is set, so nothing reached the server: the earlier install was not revoked, and a record version 1.49.1 sent under the old device key can no longer be reached. Turn ids start a new sequence. Sign in to cloud intelligence again if you use it.", nil
		}
		return "install revoked server-side and the device key cleared; the next batch creates a new key and install id, and turn ids start a new sequence that cannot be joined to the old id's. The old id's events age out. Sign in to cloud intelligence again if you use it.", nil
	}
	fresh, err := c.ResetInstallID(context.Background())
	if err != nil {
		return "", err
	}
	// Drop the stored token: the new identity is unregistered.
	if p := telemetryTokenPath(cfg); p != "" {
		_ = os.Remove(p)
	}
	return fmt.Sprintf("install id rotated to %s; turn ids start a new sequence that cannot be joined to the old id's. Run `observer telemetry register` to re-register.", fresh), nil
}

// --- shared plumbing -------------------------------------------------------

// loadTelemetryConfig loads the config the telemetry verbs act on.
func loadTelemetryConfig() (config.Config, error) {
	resolved, err := config.ResolveGlobalPath("")
	if err != nil {
		return config.Config{}, fmt.Errorf("resolve config path: %w", err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: resolved})
	if err != nil {
		return config.Config{}, fmt.Errorf("load config: %w", err)
	}
	return cfg, nil
}

func httpClient() *http.Client { return &http.Client{Timeout: 30 * time.Second} }

// telemetryTokenPath resolves the install-token file path (relative paths
// resolve against the DB directory).
func telemetryTokenPath(cfg config.Config) string {
	name := cfg.Telemetry.InstallTokenFile
	if name == "" {
		name = "telemetry_install_token"
	}
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(filepath.Dir(cfg.Observer.DBPath), name)
}

// telemetryStoreToken writes the install token 0600.
func telemetryStoreToken(cfg config.Config, token string) error {
	p := telemetryTokenPath(cfg)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("telemetry token dir: %w", err)
	}
	if err := os.WriteFile(p, []byte(token+"\n"), 0o600); err != nil {
		return fmt.Errorf("telemetry token write: %w", err)
	}
	return nil
}

// telemetryToken reads the stored install token.

// openTelemetryCollectorDB opens the daemon DB for a telemetry verb.
func openTelemetryCollectorDB() (config.Config, *sql.DB, func(), error) {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: ""})
	if err != nil {
		return config.Config{}, nil, func() {}, fmt.Errorf("load config: %w", err)
	}
	database, err := openTelemetryDB("", cfg)
	if err != nil {
		return config.Config{}, nil, func() {}, err
	}
	return cfg, database, func() { _ = database.Close() }, nil
}

func openTelemetryDB(_ string, cfg config.Config) (*sql.DB, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	database, err := db.Open(ctx, db.Options{Path: cfg.Observer.DBPath})
	if err != nil {
		return nil, fmt.Errorf("open db %s: %w", cfg.Observer.DBPath, err)
	}
	return database, nil
}

// jitterInterval applies the plan's ±10% cadence jitter. math/rand is the
// right tool: jitter only spreads load, it is not a security decision
// (same posture as the orgclient backoff jitter).
func jitterInterval(base time.Duration) time.Duration {
	if base <= 0 {
		return base
	}
	//nolint:gosec // G404: cadence jitter, not crypto
	f := 0.9 + 0.2*rand.Float64()
	return time.Duration(float64(base) * f)
}

// postDeepConsent records the digest-bound deep consent receipt on the
// server (BR-10.7): POST /v1/consent/deep with the sha256 of the canonical
// disclosure text the user just confirmed. The server refuses any digest
// that does not bind the canonical text, so the receipt proves the user saw
// exactly this wording.
// postDeepConsent records or revokes the digest-bound deep consent on the
// server (BR-10.7): method POST grants (body carries the sha256 of the
// canonical disclosure text the user confirmed — the server refuses any
// other digest), method DELETE revokes (server marks receipts revoked,
// drops the tier to usage, purges deep raw immediately).
func postDeepConsent(cfg *config.Config, method, _ string) error {
	if cfg.Telemetry.EffectiveEndpoint() == "" {
		return fmt.Errorf("no telemetry endpoint configured")
	}
	if telemetryLoadToken(*cfg) == "" {
		// Cloud lane: deep is a tier on the install; revoking deep drops
		// to baseline, which purges deep-only events server-side.
		if method == http.MethodPost {
			return cloudConsentSync(*cfg, contract.TierDeep)
		}
		return cloudConsentSync(*cfg, contract.TierBaseline)
	}
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(fmt.Sprintf(`{"disclosure_digest":%q}`, contract.DeepDisclosureDigest()))
	}
	req, err := http.NewRequest(method,
		trimRight(cfg.Telemetry.EffectiveEndpoint(), "/")+"/v1/consent/deep", body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := telemetryLoadToken(*cfg); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	return fmt.Errorf("server refused deep consent %s (%s): %s", method, resp.Status, strings.TrimSpace(string(data)))
}

// postBaseConsent records a base-tier consent change on the server
// (BR-10.7 generalization): POST /v1/consent {tier} for off/error/usage.
// Downgrades from deep are handled server-side by the same endpoint
// (SetBaseTier routes through RevokeDeep, purging deep raw).
func postBaseConsent(cfg *config.Config, tier string) error {
	if cfg.Telemetry.EffectiveEndpoint() == "" {
		return fmt.Errorf("no telemetry endpoint configured")
	}
	if telemetryLoadToken(*cfg) == "" {
		return cloudConsentSync(*cfg, tier)
	}
	body := fmt.Sprintf(`{"tier":%q}`, tier)
	req, err := http.NewRequest(http.MethodPost,
		trimRight(cfg.Telemetry.EffectiveEndpoint(), "/")+"/v1/consent", strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := telemetryLoadToken(*cfg); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	return &consentRefusedError{Tier: tier, StatusCode: resp.StatusCode, Status: resp.Status, Body: strings.TrimSpace(string(data))}
}

// consentRefusedError is a telemetry server's non-200 answer to a consent
// post. It carries the status so callers can tell a server that has no
// consent route (404) from one that refused the tier.
type consentRefusedError struct {
	Tier       string
	StatusCode int
	Status     string
	Body       string
}

func (e *consentRefusedError) Error() string {
	return fmt.Sprintf("server refused consent %s (%s): %s", e.Tier, e.Status, e.Body)
}
