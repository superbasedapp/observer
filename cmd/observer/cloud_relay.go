//go:build !sbo_omit_cloud_intelligence

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/claudeplugin"
	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/cloudrelaysvc"
	"github.com/marmutapp/superbased-observer/internal/cloudsession"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// cloud_relay.go is `observer cloud relay status|enable|disable|pull`: the
// node side of the sealed cloud-session relay (lane CCP-C, hardened by lane
// CCP-INT; docs/cloud-sessions.md "Individual delivery through the sealed
// relay").
//
//   - enable records the relay consent (the exact text version the owner
//     saw), makes the node's X25519 relay key and the sender MAC secret (both
//     in the node keystore, never in the database; cloud_relay_core.go),
//     registers the public half with the relay through the consent-gated
//     gateway (a new key is registered BEFORE it replaces the old one), and
//     prints the cloud environment settings once:
//     SBO_CLOUD_SESSION_DESTINATION=relay, the public key, the sender MAC
//     secret and the put token to store as a network secret.
//   - pull is the pull lane: it first retries a pending revoke, then runs
//     only when cloudrelay.PullAllowed; it pulls this key's frames, opens
//     them, checks the sender MAC, lands them under the relay's own daily cap
//     and acks; a relay whose inbox is another key stops it ("registered
//     elsewhere").
//   - disable turns the relay off on the service (deleting what waits), then
//     on the node, and deletes the secrets; a relay that cannot be reached
//     leaves a pending revoke that pull retries.
//
// The daemon never runs these in-process: it spawns `observer cloud relay
// pull --quiet` on a ticker while the relay is on or a revoke is pending
// (runCloudRelayPullFromConfig below), the cloudautosync pattern, so the
// daemon links no cloud network package. The dashboard runs
// enable/disable/pull through the same CLI.

// cloudRelayKeyFile is the file an earlier build kept the private key in (it
// is moved into the keystore on first read).
const cloudRelayKeyFile = "cloud-relay.key"

// cloudRelayURLEnv overrides the relay URL the enable output names (staging).
const cloudRelayURLEnv = "SBO_CLOUD_RELAY_URL"

// Where the individual turns the superbased plugin on (plan section 6).
const (
	cloudRelayPluginsURL  = "https://claude.ai/customize/plugins"
	cloudRelayMarketplace = claudeplugin.MarketplaceRepo
	cloudRelayPlugin      = claudeplugin.EnabledKey
)

func cloudRelayKeyPath(cfg config.Config) string {
	return filepath.Join(cloudCredDir(cfg), cloudRelayKeyFile)
}

// cloudRelayPullState is the gate input from local facts only.
func cloudRelayPullState(st store.CloudRelayState, key cloudrelay.KeyPair, keyOK bool, mac cloudrelay.SenderMAC, signedIn bool) cloudrelay.PullState {
	return cloudrelay.PullState{
		Consent:             st.Consent,
		KeyPresent:          keyOK && mac.Valid(),
		Registered:          keyOK && st.KeyID != "" && st.KeyID == key.KeyID(),
		RegisteredElsewhere: !st.RegisteredElsewhereAt.IsZero(),
		SignedIn:            signedIn,
	}
}

func newCloudRelayCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "relay",
		Short: "Receive your Claude Code cloud sessions through the sealed relay",
		Long: "The sealed cloud-session relay (docs/cloud-sessions.md).\n\n" +
			"An individual's Claude Code cloud session cannot reach this computer, so the\n" +
			"superbased plugin seals each capture batch inside the cloud session to this\n" +
			"computer's relay key, with a sender check only this computer and the cloud\n" +
			"environment can make, and leaves the ciphertext on relay.superbased.app. This\n" +
			"computer pulls it, opens it, checks the sender, records it and deletes it\n" +
			"from the relay. Nothing is sent or pulled until you accept the relay consent\n" +
			"(enable).",
	}
	cmd.AddCommand(newCloudRelayStatusCmd(), newCloudRelayEnableCmd(), newCloudRelayDisableCmd(), newCloudRelayPullCmd())
	return cmd
}

// cloudRelayEnv opens config, store, secrets and gateway for a relay command.
type cloudRelayEnv struct {
	cfg     config.Config
	st      *store.Store
	gw      *cloudgateway.Gateway
	sec     cloudRelaySecrets
	cleanup func()
}

func openCloudRelayEnv(ctx context.Context, configPath, baseURL string) (*cloudRelayEnv, error) {
	cfg, database, cleanup, err := loadConfigAndDB(ctx, configPath)
	if err != nil {
		return nil, err
	}
	st := store.New(database)
	gw, err := openCloudGateway(cfg, resolveCloudBaseURL(baseURL, cfg), "", st, nil)
	if err != nil {
		cleanup()
		return nil, err
	}
	sec := cloudRelaySecrets{ks: cloudRelayKeystore(cfg), legacyKeyPath: cloudRelayKeyPath(cfg)}
	return &cloudRelayEnv{cfg: cfg, st: st, gw: gw, sec: sec, cleanup: cleanup}, nil
}

// cloudRelayStatusView is `status --json`. It never carries a secret.
type cloudRelayStatusView struct {
	On                  bool     `json:"on"`
	Reason              string   `json:"reason,omitempty"`
	ConsentVersion      string   `json:"consent_version,omitempty"`
	CurrentConsent      string   `json:"current_consent_version"`
	ConsentTitle        string   `json:"consent_title"`
	ConsentPoints       []string `json:"consent_points"`
	AcceptedAt          string   `json:"accepted_at,omitempty"`
	KeyID               string   `json:"key_id,omitempty"`
	PublicKey           string   `json:"public_key,omitempty"`
	RegisteredAt        string   `json:"registered_at,omitempty"`
	RegisteredElsewhere string   `json:"registered_elsewhere_at,omitempty"`
	PendingRevoke       string   `json:"pending_revoke_at,omitempty"`
	LastPullAt          string   `json:"last_pull_at,omitempty"`
	LastFrames          int64    `json:"last_pull_frames"`
	LastRows            int64    `json:"last_landed_rows"`
	LastRejected        int64    `json:"last_rejected_frames"`
	LastDropped         int64    `json:"last_dropped_frames"`
	LastError           string   `json:"last_error,omitempty"`
	TotalFrames         int64    `json:"total_frames"`
	TotalRows           int64    `json:"total_rows"`
	TotalRejected       int64    `json:"total_rejected"`
	TotalRejectedMAC    int64    `json:"total_rejected_sender_mac"`
	TotalDropped        int64    `json:"total_dropped"`
	LandingCapPerDay    int64    `json:"landing_rows_per_day"`
	RetentionSecs       int64    `json:"retention_seconds"`
	PullEverySecs       int64    `json:"pull_interval_seconds"`
}

func fmtRelayTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func buildCloudRelayStatus(ctx context.Context, e *cloudRelayEnv) (cloudRelayStatusView, error) {
	st, err := e.st.GetCloudRelayState(ctx)
	if err != nil {
		return cloudRelayStatusView{}, err
	}
	key, mac, keyOK, err := e.sec.load()
	if err != nil {
		return cloudRelayStatusView{}, err
	}
	on, reason := cloudrelay.PullAllowed(cloudRelayPullState(st, key, keyOK, mac, e.gw.SignInView().SignedIn()))
	v := cloudRelayStatusView{
		On: on, Reason: reason, ConsentVersion: st.Consent.Version, CurrentConsent: cloudrelay.ConsentVersion,
		ConsentTitle: cloudrelay.ConsentTitle, ConsentPoints: cloudrelay.ConsentPoints,
		AcceptedAt: fmtRelayTime(st.Consent.AcceptedAt), KeyID: st.KeyID, PublicKey: st.PublicKey,
		RegisteredAt: fmtRelayTime(st.RegisteredAt), RegisteredElsewhere: fmtRelayTime(st.RegisteredElsewhereAt),
		PendingRevoke: fmtRelayTime(st.PendingRevokeAt), LastPullAt: fmtRelayTime(st.LastPullAt),
		LastFrames: st.LastFrames, LastRows: st.LastRows, LastRejected: st.LastRejected, LastDropped: st.LastDropped,
		LastError: st.LastError, TotalFrames: st.TotalFrames, TotalRows: st.TotalRows,
		TotalRejected: st.TotalRejected, TotalRejectedMAC: st.TotalRejectedMAC, TotalDropped: st.TotalDropped,
		LandingCapPerDay: cloudrelay.LandingRowsPerDay,
		RetentionSecs:    int64(cloudrelay.Retention / time.Second), PullEverySecs: int64(cloudrelay.PullInterval / time.Second),
	}
	return v, nil
}

// cloudRelayReasonText says a gate reason in plain words.
func cloudRelayReasonText(reason string) string {
	switch reason {
	case cloudrelay.ReasonElsewhere:
		return "registered elsewhere: another computer on this account turned the relay on (or a newer key replaced this one); run `observer cloud relay enable` here to take it back"
	default:
		return reason
	}
}

func newCloudRelayStatusCmd() *cobra.Command {
	var configPath, baseURL string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show whether the relay is on (local state only; no network)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := openCloudRelayEnv(cmd.Context(), configPath, baseURL)
			if err != nil {
				return err
			}
			defer e.cleanup()
			v, err := buildCloudRelayStatus(cmd.Context(), e)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(w).Encode(v)
			}
			if v.On {
				fmt.Fprintf(w, "cloud-session relay: on (key %s, pulled every %s)\n", v.KeyID, cloudrelay.PullInterval)
			} else {
				fmt.Fprintf(w, "cloud-session relay: off (%s)\n", cloudRelayReasonText(v.Reason))
			}
			if v.PendingRevoke != "" {
				fmt.Fprintf(w, "  turning the relay off on the service is pending since %s (retried while Observer runs)\n", v.PendingRevoke)
			}
			if v.LastPullAt != "" {
				fmt.Fprintf(w, "  last pull: %s, %d frame(s), %d row(s) landed, %d rejected, %d dropped%s\n", v.LastPullAt, v.LastFrames, v.LastRows, v.LastRejected, v.LastDropped,
					map[bool]string{true: ", error " + v.LastError, false: ""}[v.LastError != ""])
			}
			fmt.Fprintf(w, "  total: %d frame(s), %d row(s); %d rejected (%d failed the sender check), %d dropped over the daily landing cap\n",
				v.TotalFrames, v.TotalRows, v.TotalRejected, v.TotalRejectedMAC, v.TotalDropped)
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "path to config.toml")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "cloud service base URL")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// cloudRelayEnableView is `enable --json`. Token and SenderMAC are shown once.
type cloudRelayEnableView struct {
	OK            bool              `json:"ok"`
	KeyID         string            `json:"key_id"`
	PublicKey     string            `json:"public_key"`
	Token         string            `json:"token"`
	SenderMAC     string            `json:"sender_mac"`
	RelayURL      string            `json:"relay_url"`
	RelayHost     string            `json:"relay_host"`
	Env           map[string]string `json:"env"`
	EnvOrder      []string          `json:"env_order"`
	OptionalEnv   map[string]string `json:"optional_env"`
	SecretHost    string            `json:"network_secret_host"`
	SecretHeader  string            `json:"network_secret_header"`
	SecretValue   string            `json:"network_secret_value"`
	PluginsURL    string            `json:"plugins_url"`
	Marketplace   string            `json:"marketplace"`
	Plugin        string            `json:"plugin"`
	DroppedFrames int64             `json:"dropped_frames"`
	TokenExpires  string            `json:"token_expires_at,omitempty"`
}

// cloudRelayGuardNote says what the optional guard variable does.
const cloudRelayGuardNote = "optional: " + cloudsession.EnvGuard + "=guard runs the observer's built-in guard in the cloud session: prompts that look like they contain a secret are blocked (it asks once), and risky tool calls are recorded but not blocked, unless that observer's own configuration sets enforce; unset, the cloud session only captures. Your organization's guard policy is not delivered to cloud VMs yet"

// buildCloudRelayEnableView is the "Add to Claude" settings: the variables
// (with the sender MAC secret, shown once), the network secret, and the
// optional guard posture.
func buildCloudRelayEnableView(en cloudRelayEnabled, relayURL string) cloudRelayEnableView {
	ru := strings.TrimRight(strings.TrimSpace(relayURL), "/")
	if ru == "" {
		ru = strings.TrimRight(strings.TrimSpace(os.Getenv(cloudRelayURLEnv)), "/")
	}
	if ru == "" {
		ru = cloudsession.DefaultRelayURL
	}
	host := ru
	if u, err := url.Parse(ru); err == nil && u.Host != "" {
		host = u.Hostname()
	}
	env := map[string]string{
		cloudsession.EnvDestination: string(cloudsession.DestRelay),
		cloudsession.EnvRelayKey:    en.Key.PublicKey(),
		cloudsession.EnvRelayMAC:    en.MAC.String(),
	}
	order := []string{cloudsession.EnvDestination, cloudsession.EnvRelayKey, cloudsession.EnvRelayMAC}
	if ru != cloudsession.DefaultRelayURL {
		env[cloudsession.EnvRelayURL] = ru
		order = append(order, cloudsession.EnvRelayURL)
	}
	return cloudRelayEnableView{
		OK: true, KeyID: en.Key.KeyID(), PublicKey: en.Key.PublicKey(), Token: en.Registration.Token,
		SenderMAC: en.MAC.String(), RelayURL: ru, RelayHost: host, Env: env, EnvOrder: order,
		OptionalEnv: map[string]string{cloudsession.EnvGuard: "guard"},
		SecretHost:  host, SecretHeader: "Authorization", SecretValue: "Bearer " + en.Registration.Token,
		PluginsURL: cloudRelayPluginsURL, Marketplace: cloudRelayMarketplace, Plugin: cloudRelayPlugin,
		DroppedFrames: en.Registration.DroppedFrames, TokenExpires: en.Registration.Inbox.TokenExpiresAt,
	}
}

// printCloudRelayEnable writes the "Add to Claude" steps.
func printCloudRelayEnable(w io.Writer, v cloudRelayEnableView) {
	fmt.Fprintf(w, "cloud-session relay: on (key %s)\n\n", v.KeyID)
	fmt.Fprintf(w, "1. Turn on the plugin %s from the marketplace %s at %s.\n", v.Plugin, v.Marketplace, v.PluginsURL)
	fmt.Fprintln(w, "2. In each Claude Code cloud environment you use, add these environment variables:")
	for _, k := range v.EnvOrder {
		fmt.Fprintf(w, "     %s=%s\n", k, v.Env[k])
	}
	fmt.Fprintf(w, "   %s is the sender secret: shown now, kept on this computer, never sent to the relay.\n", cloudsession.EnvRelayMAC)
	fmt.Fprintf(w, "   (%s)\n", cloudRelayGuardNote)
	fmt.Fprintf(w, "3. And a network secret for host %s, header Authorization, value:\n     Bearer %s\n", v.SecretHost, v.Token)
	fmt.Fprintln(w, "   (shown once; it can only add encrypted batches to your relay inbox, and this computer refuses any without the sender secret)")
}

func newCloudRelayEnableCmd() *cobra.Command {
	var configPath, baseURL, consent, relayURL string
	var asJSON, rotate bool
	cmd := &cobra.Command{
		Use:   "enable --consent " + cloudrelay.ConsentVersion,
		Short: "Accept the relay consent, create this computer's relay key and sender secret and register them",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			w := cmd.OutOrStdout()
			if consent != cloudrelay.ConsentVersion {
				fmt.Fprintln(w, cloudrelay.ConsentTitle)
				for _, p := range cloudrelay.ConsentPoints {
					fmt.Fprintln(w, "  - "+p)
				}
				return fmt.Errorf("to accept, run again with --consent %s", cloudrelay.ConsentVersion)
			}
			ctx := cmd.Context()
			e, err := openCloudRelayEnv(ctx, configPath, baseURL)
			if err != nil {
				return err
			}
			defer e.cleanup()
			now := time.Now().UTC()
			if err := e.st.AcceptCloudRelayConsent(ctx, consent, now); err != nil {
				return err
			}
			en, err := enableCloudRelay(ctx, e.st, e.sec, e.gw, rotate, now)
			if err != nil {
				return err
			}
			v := buildCloudRelayEnableView(en, relayURL)
			if asJSON {
				return json.NewEncoder(w).Encode(v)
			}
			printCloudRelayEnable(w, v)
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "path to config.toml")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "cloud service base URL")
	cmd.Flags().StringVar(&consent, "consent", "", "the relay consent text version you accept ("+cloudrelay.ConsentVersion+")")
	cmd.Flags().StringVar(&relayURL, "relay-url", "", "the relay URL the cloud environment should use (default "+cloudsession.DefaultRelayURL+")")
	cmd.Flags().BoolVar(&rotate, "rotate", false, "make a new relay key, sender secret and token (registered before the old ones are replaced); batches sealed to the old key are deleted")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// cloudRelayLeftoverToken says what a put token the relay could not be told to
// revoke can still do (finding D6: be accurate).
const cloudRelayLeftoverToken = "until the relay is reached, the put token stays valid on the relay (up to its 90-day expiry): whoever holds it can still add encrypted batches to the inbox, which this computer no longer collects; they are deleted after 7 days. Observer retries turning it off while it runs"

func newCloudRelayDisableCmd() *cobra.Command {
	var configPath, baseURL string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "disable",
		Short: "Turn the relay off: delete the relay inbox, everything waiting in it and this computer's relay key and sender secret",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			e, err := openCloudRelayEnv(ctx, configPath, baseURL)
			if err != nil {
				return err
			}
			defer e.cleanup()
			d, err := disableCloudRelay(ctx, e.st, e.sec, e.gw, time.Now().UTC())
			if err != nil {
				return err
			}
			out := map[string]any{"ok": d.RemoteErr == nil, "deleted_frames": d.Result.DeletedFrames, "service_revoked": d.Result.Revoked}
			if d.RemoteErr != nil {
				out["service_error"] = "the relay could not be reached; a revoke is pending: " + cloudRelayLeftoverToken
				out["pending_revoke"] = true
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(w).Encode(out)
			}
			fmt.Fprintf(w, "cloud-session relay: off on this computer (key and sender secret deleted)\n")
			if d.RemoteErr != nil {
				fmt.Fprintf(w, "  the relay could not be reached (%v); turning it off there is pending: %s\n", d.RemoteErr, cloudRelayLeftoverToken)
			} else {
				fmt.Fprintf(w, "  relay inbox deleted with %d waiting batch(es)\n", d.Result.DeletedFrames)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "path to config.toml")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "cloud service base URL")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

// gatewayRelayRemote adapts the gateway's relay family to cloudrelaysvc.
type gatewayRelayRemote struct{ gw *cloudgateway.Gateway }

func (r gatewayRelayRemote) Pull(ctx context.Context, keyID string, max int) ([]cloudrelaysvc.Frame, error) {
	frames, err := r.gw.RelayPull(ctx, keyID, max)
	if errors.Is(err, cloudgateway.ErrRelayRegisteredElsewhere) {
		return nil, cloudrelaysvc.ErrRegisteredElsewhere
	}
	if err != nil {
		return nil, err
	}
	out := make([]cloudrelaysvc.Frame, 0, len(frames))
	for _, f := range frames {
		out = append(out, cloudrelaysvc.Frame{ID: f.FrameID, KeyID: f.KeyID, Ciphertext: f.Ciphertext})
	}
	return out, nil
}

func (r gatewayRelayRemote) Ack(ctx context.Context, keyID string, ids []string) (int64, error) {
	n, err := r.gw.RelayAck(ctx, keyID, ids)
	if errors.Is(err, cloudgateway.ErrRelayRegisteredElsewhere) {
		return n, cloudrelaysvc.ErrRegisteredElsewhere
	}
	return n, err
}

// storeRelayLand is the landing seam: the node's own cloud-session ingest,
// under the relay's own daily landing cap (finding D2).
func storeRelayLand(st *store.Store) cloudrelaysvc.Land {
	return func(ctx context.Context, env orgcontract.PushEnvelope, tokenID string) (int, error) {
		res, err := st.LandRelayEnvelope(ctx, env, tokenID, cloudrelay.LandingRowsPerDay, time.Now())
		var capErr store.RelayLandingCapError
		if errors.As(err, &capErr) {
			return 0, cloudrelaysvc.ErrLandingCap
		}
		return res.Ingest.ActionsInserted + res.Ingest.TokensInserted, err
	}
}

// storeRelayLedger is the frame-record seam (review round 1, findings 5 and
// 6): the store's cloud_relay_frames, the replay set and the failed-landing
// counts.
type storeRelayLedger struct{ st *store.Store }

func (l storeRelayLedger) Seen(ctx context.Context, keyID, frameID string) (cloudrelaysvc.FrameRecord, error) {
	r, err := l.st.CloudRelayFrameSeen(ctx, keyID, frameID)
	return cloudrelaysvc.FrameRecord{Done: r.Done, Attempts: r.Attempts, FirstFailedAt: r.FirstFailedAt, Floor: r.Floor}, err
}

func (l storeRelayLedger) Done(ctx context.Context, keyID, frameID string, sealedAt, now time.Time) error {
	return l.st.CloudRelayFrameDone(ctx, keyID, frameID, sealedAt, now)
}

func (l storeRelayLedger) Failed(ctx context.Context, keyID, frameID string, sealedAt, now time.Time) (cloudrelaysvc.FrameRecord, error) {
	r, err := l.st.CloudRelayFrameFailed(ctx, keyID, frameID, sealedAt, now)
	return cloudrelaysvc.FrameRecord{Done: r.Done, Attempts: r.Attempts, FirstFailedAt: r.FirstFailedAt, Floor: r.Floor}, err
}

// recordCloudRelayPull stores a run's outcome and audit events, and marks the
// relay registered elsewhere when the relay said so.
func recordCloudRelayPull(ctx context.Context, st *store.Store, keyID string, out cloudrelaysvc.Outcome, now time.Time) error {
	ev := make([]store.CloudRelayEvent, 0, len(out.Events))
	for _, e := range out.Events {
		ev = append(ev, store.CloudRelayEvent{At: now, KeyID: keyID, FrameID: e.FrameID, Reason: e.Reason})
	}
	if err := st.RecordCloudRelayPull(ctx, store.CloudRelayPullOutcome{
		Frames: out.Frames, Rows: out.Rows, Rejected: out.Rejected, RejectedMAC: out.RejectedMAC,
		Dropped: out.Dropped, ErrorClass: out.ErrorClass, KeyID: keyID, Events: ev,
	}, now); err != nil {
		return err
	}
	if out.ErrorClass == cloudrelaysvc.ClassRegisteredElsewhere {
		return st.MarkCloudRelayRegisteredElsewhere(ctx, now)
	}
	return nil
}

func newCloudRelayPullCmd() *cobra.Command {
	var configPath, baseURL string
	var asJSON, quiet bool
	cmd := &cobra.Command{
		Use:   "pull",
		Short: "Collect, open and record the batches waiting on the relay (off unless the relay is on)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			e, err := openCloudRelayEnv(ctx, configPath, baseURL)
			if err != nil {
				return err
			}
			defer e.cleanup()
			w := cmd.OutOrStdout()
			// An opt-out first: a revoke the relay missed is retried
			// whatever the consent says (finding D6).
			if done, rerr := retryCloudRelayRevoke(ctx, e.st, e.gw, time.Now().UTC()); done && !quiet && !asJSON {
				fmt.Fprintln(w, "cloud-session relay: the pending revoke reached the relay (inbox and waiting batches deleted)")
			} else if rerr != nil && !quiet && !asJSON {
				fmt.Fprintf(w, "cloud-session relay: the pending revoke is still pending (%v)\n", rerr)
			}
			st, err := e.st.GetCloudRelayState(ctx)
			if err != nil {
				return err
			}
			key, mac, keyOK, err := e.sec.load()
			if err != nil {
				return err
			}
			if ok, reason := cloudrelay.PullAllowed(cloudRelayPullState(st, key, keyOK, mac, e.gw.SignInView().SignedIn())); !ok {
				if asJSON {
					return json.NewEncoder(w).Encode(map[string]any{"ok": false, "skipped": reason})
				}
				if !quiet {
					fmt.Fprintf(w, "cloud-session relay is off (%s): nothing pulled\n", cloudRelayReasonText(reason))
				}
				return nil
			}
			out, perr := cloudrelaysvc.Pull(ctx, key, mac, gatewayRelayRemote{gw: e.gw}, storeRelayLand(e.st), storeRelayLedger{st: e.st}, time.Now)
			if rerr := recordCloudRelayPull(ctx, e.st, key.KeyID(), out, time.Now().UTC()); rerr != nil && perr == nil {
				perr = rerr
			}
			if asJSON {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": perr == nil, "frames": out.Frames, "rows": out.Rows, "rejected": out.Rejected,
					"rejected_sender_mac": out.RejectedMAC, "dropped": out.Dropped,
					"kept": out.Kept, "acked": out.Acked, "error_class": out.ErrorClass,
				})
				return perr
			}
			if !quiet || out.Frames > 0 || perr != nil {
				fmt.Fprintf(w, "cloud-session relay: %d batch(es) pulled, %d row(s) recorded, %d rejected (%d failed the sender check), %d dropped over the landing cap, %d kept for later\n",
					out.Frames, out.Rows, out.Rejected, out.RejectedMAC, out.Dropped, out.Kept)
			}
			if errors.Is(perr, cloudrelaysvc.ErrRegisteredElsewhere) {
				fmt.Fprintln(w, "cloud-session relay: stopped: "+cloudRelayReasonText(cloudrelay.ReasonElsewhere))
			}
			return perr
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "path to config.toml")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "cloud service base URL")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.Flags().BoolVar(&quiet, "quiet", false, "print nothing when there is nothing to do")
	return cmd
}

// --- the daemon ticker -------------------------------------------------------

// cloudRelayPullSpawner runs one `observer cloud relay pull --quiet`.
type cloudRelayPullSpawner func(ctx context.Context, configPath string) ([]byte, error)

func defaultCloudRelayPullSpawner(ctx context.Context, configPath string) ([]byte, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve observer binary: %w", err)
	}
	args := []string{"cloud", "relay", "pull", "--quiet"}
	if configPath != "" {
		args = append(args, "--config", configPath)
	}
	cmd := exec.CommandContext(ctx, self, args...)
	cmd.WaitDelay = 2 * time.Second
	return cmd.CombinedOutput()
}

// cloudRelayActive reports whether a tick should spawn a pull: the consent is
// live and a key is registered here (not elsewhere), or a revoke is pending
// (the child re-checks everything, including the sign-in, through
// cloudrelay.PullAllowed). The zero state is off.
func cloudRelayActive(ctx context.Context, st *store.Store) bool {
	if st == nil {
		return false
	}
	s, err := st.GetCloudRelayState(ctx)
	if err != nil {
		return false
	}
	if !s.PendingRevokeAt.IsZero() {
		return true
	}
	return cloudrelay.ConsentLive(s.Consent) && s.KeyID != "" && s.RegisteredElsewhereAt.IsZero()
}

// runCloudRelayPullFromConfig is the daemon entry point (a fail-soft g.Go in
// start.go). It spawns nothing until the relay is turned on; the state is
// re-read on every tick, so the dashboard's toggle takes effect without a
// restart.
func runCloudRelayPullFromConfig(ctx context.Context, _, errOut io.Writer, configPath string) {
	_, database, cleanup, err := loadConfigAndDB(ctx, configPath)
	if err != nil {
		return
	}
	defer cleanup()
	cloudRelayPullLoop(ctx, store.New(database), configPath, cloudrelay.PullInterval, errOut, defaultCloudRelayPullSpawner)
}

func cloudRelayPullLoop(ctx context.Context, st *store.Store, configPath string, interval time.Duration, errOut io.Writer, spawn cloudRelayPullSpawner) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !cloudRelayActive(ctx, st) {
				continue
			}
			spawnCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			out, err := spawn(spawnCtx, configPath)
			cancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				fmt.Fprintf(errOut, "cloud relay pull: `observer cloud relay pull` failed: %v\n%s", err, cloudAutoSyncTail(out))
			}
		}
	}
}
