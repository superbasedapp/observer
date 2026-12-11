//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	"github.com/marmutapp/superbased-observer/internal/sandboxroute"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// sandbox_sandhold.go is the SandHold row (SandHold phase 1):
// `observer sandbox connect <node-url>` signs this machine in to a SandHold
// node by the node's browser sign-in, `observer sandbox disconnect` revokes
// the key and forgets it, and the row runs a sandboxed terminal on that node
// as one more hosted vendor of the shared core (terminal_sandbox_hosted*.go):
// the same consent, upload, capture relay, teardown and leftover list as the
// other hosted rows, over the node's public API
// (internal/sandboxremote/sandhold Box). The key lives in the keystore (the
// OS keychain, or its hardened owner-only file fallback); the non-secret
// connection record is an owner-only state file, so the row is described
// without opening the keychain or calling the node (invariant I6).
// SANDHOLD_URL and SANDHOLD_API_KEY win over the saved sign-in (CI).

const sandholdComponent = "terminals.sandbox.sandhold"

// sandholdConnectHow is how this machine connects to a node.
const sandholdConnectHow = "press Connect on the SandHold card in Terminals > Settings > Sandboxes, or run `observer sandbox connect <node-url>`, or set " + sandhold.EnvURL + " and " + sandhold.EnvKey

// The row's own probe verdicts (copy keys); a missing connection is the
// shared credential_missing.
const (
	verdictSandholdNotConnected = "credential_missing" //nolint:gosec // G101: a verdict copy key, not a credential
	verdictSandholdKeyExpired   = "credential_expired" //nolint:gosec // G101: a verdict copy key, not a credential
)

func init() {
	// The row's provider table: its template and box_binary from
	// [terminal.sandbox.sandhold], its node from the connection (or
	// SANDHOLD_URL), never a region or an endpoint from a file.
	hostedVendorConfigTable = append(hostedVendorConfigTable, hostedVendorConfigRow{
		vendor: sandboxremote.VendorSandHold,
		read: func(config.TerminalSandboxHostedConfig) config.TerminalSandboxHostedProviderConfig {
			c := sandholdRowConfig()
			return config.TerminalSandboxHostedProviderConfig{Template: c.Template, BoxBinary: c.BoxBinary, Endpoint: sandholdNode(sandholdNodeDir())}
		},
	})
	registerHostedVendor(hostedVendorReg{
		vendor: sandboxremote.VendorSandHold, component: sandholdComponent,
		newClient: func(cred sandboxremote.Credential, endpoint string) (sandboxremote.Client, error) {
			return sandholdNewBox(cred, endpoint)
		},
		localProbe:       sandholdLocalProbe,
		credential:       sandholdHostedCredential,
		credentialSource: sandholdHostedCredentialSource,
		connectHow:       sandholdConnectHow,
		built:            func(r *sandboxRuntime) { sandholdSetState(r.observerDir, r.cfg.SandHold) },
		// A SandHold box is created with timeout_seconds and kept alive
		// through the node's timeout API up to max_lifetime_seconds.
		lifetime: func(d *hostedDriver) (time.Duration, time.Duration) {
			c := d.r.cfg.SandHold
			return time.Duration(c.EffectiveTimeoutSeconds()) * time.Second, time.Duration(c.EffectiveMaxLifetimeSeconds()) * time.Second
		},
		probeHint: func(d *hostedDriver) string {
			return sandholdJoinHint(sandholdProbeAt(d.r.observerDir, d.now()).Hint, sandholdOrgHint(d.r.observerDir, d.r.cfg.SandHold.Published))
		},
		// While the component is not selected the row still says whether
		// this machine is connected: it reads only its own state file.
		inactiveHint: func(r *sandboxRuntime, _ config.Config) string {
			return sandholdJoinHint(sandholdProbeAt(r.observerDir, time.Now()).Hint, sandholdOrgHint(r.observerDir, r.cfg.SandHold.Published))
		},
		// The org's hosted_sandhold body and the sandbox's own host list
		// (IP-5): sandbox_sandhold_policy.go.
		boxPolicy: sandholdBoxPolicy,
		// The coverage rule the list narrowing uses (sandhold.NarrowHosts),
		// so an app box's extension judges its list as the create did.
		hostsOutside: sandhold.ExtraHosts,
		// The gateway model route asks the node for an allow list: whether
		// the node offered this key a limited network for the class (read
		// from the connection record, no network call).
		allowList: func(observerDir, isolation string) sandboxroute.Tristate {
			conn, err := sandholdLoadConnection(observerDir)
			if err != nil || conn == nil {
				return sandboxroute.Unknown
			}
			offered, known := sandhold.AllowListOffered(conn.Offers, vocab.IsoClass(isolation))
			switch {
			case !known:
				return sandboxroute.Unknown
			case offered:
				return sandboxroute.Yes
			}
			return sandboxroute.No
		},
		// SandHold's user-space kernel (gVisor) and VM (Kata) tiers dial
		// out through the node's public-only egress: an admitted private
		// range is never reached from them (SANDHOLD-GW-9). The container
		// tier reaches what the node's operator admitted. "" lets the node
		// place the box: not known.
		privateReach: func(isolation string) sandboxroute.Tristate {
			switch vocab.IsoClass(isolation) {
			case vocab.ClassUserspaceKernel, vocab.ClassHWVM:
				return sandboxroute.No
			case vocab.ClassContainer:
				return sandboxroute.Yes
			}
			return sandboxroute.Unknown
		},
		tiers: func(r *sandboxRuntime) []sandboxselect.NodeTier {
			conn, err := sandholdLoadConnection(r.observerDir)
			if err != nil {
				return nil
			}
			return sandholdNodeTiers(conn)
		},
	})
	sandboxSubcommands = append(sandboxSubcommands, newSandboxConnectCmd, newSandboxDisconnectCmd)
}

// sandholdNewBox is the row's wire client for a resolved credential. The key
// goes only to the node it is bound to (the core checked the binding before
// this).
func sandholdNewBox(cred sandboxremote.Credential, endpoint string) (*sandhold.Box, error) {
	if cred.Source == sandboxremote.SourceMinted {
		// An org connection (sandbox_sandhold_org.go): a fresh token and
		// DPoP proof per call, over the egress-guarded client.
		s, ok := cred.Minted.(sandholdMintedSigner)
		if !ok {
			return nil, errors.New("the SandHold org connection has no signer in this build")
		}
		return sandhold.NewBoxAuth(endpoint, sandhold.DPoP(s), s.HTTPClient())
	}
	return sandhold.NewBox(endpoint, cred.Get(sandhold.EnvKey))
}

// sandholdMintedSigner is an org connection's credential source: it signs
// each call for the node and names the guarded client the calls go over.
type sandholdMintedSigner interface {
	sandhold.DPoPSigner
	HTTPClient() *http.Client
}

// The org connection's seams, set by sandbox_sandhold_org.go (nil in a
// build without the Agent Access relay, which then has no org connection).
var (
	// sandholdOrgCredential mints the credential of an org connection at
	// use time.
	sandholdOrgCredential func(observerDir string, conn *sandhold.Connection) (sandboxremote.Credential, error)
	// sandholdOrgConnect is `observer sandbox connect --org`.
	sandholdOrgConnect func(ctx context.Context, w io.Writer, deps sandholdDeps, cfgPath, raw string) error
)

// sandholdLookupEnv reads SANDHOLD_URL and SANDHOLD_API_KEY (a variable for
// tests).
var sandholdLookupEnv = os.LookupEnv

// sandholdDirMu guards sandholdDirSet, the observer dir the row's node is
// read from (the built driver's, else the default ~/.observer: the CLI
// verbs that list or remove leftover boxes run without a driver), and
// sandholdCfgSet, the built driver's [terminal.sandbox.sandhold] block (the
// defaults before a driver is built).
var (
	sandholdDirMu  sync.Mutex
	sandholdDirSet string
	sandholdCfgSet *config.TerminalSandboxSandHoldConfig
)

func sandholdSetState(dir string, c config.TerminalSandboxSandHoldConfig) {
	sandholdDirMu.Lock()
	sandholdDirSet, sandholdCfgSet = dir, &c
	sandholdDirMu.Unlock()
}

// sandholdRowConfig is the built driver's [terminal.sandbox.sandhold]
// block, else the defaults.
func sandholdRowConfig() config.TerminalSandboxSandHoldConfig {
	sandholdDirMu.Lock()
	defer sandholdDirMu.Unlock()
	if sandholdCfgSet != nil {
		return *sandholdCfgSet
	}
	return config.Default().Terminal.Sandbox.SandHold
}

func sandholdNodeDir() string {
	sandholdDirMu.Lock()
	dir := sandholdDirSet
	sandholdDirMu.Unlock()
	if dir == "" {
		dir, _ = hostedObserverDir()
	}
	return dir
}

// sandholdEnv reads one of the row's variables, trimmed.
func sandholdEnv(name string) string {
	v, _ := sandholdLookupEnv(name)
	return strings.TrimSpace(v)
}

// sandholdNode is the node a launch would use, from local facts only:
// SANDHOLD_URL, else the node of the saved connection; "" for none. An
// address NodeURL refuses is returned as it is, so the row says why.
func sandholdNode(observerDir string) string {
	if raw := sandholdEnv(sandhold.EnvURL); raw != "" {
		if u, err := sandhold.NodeURL(raw); err == nil {
			return u
		}
		return raw
	}
	if conn, err := sandholdLoadConnection(observerDir); err == nil && conn != nil {
		return conn.URL
	}
	return ""
}

// sandholdHostedCredentialSource says where the key would come from without
// reading it (sandhold.Resolve's rules over local facts): "env" for
// SANDHOLD_API_KEY with a node, "keystore" for a saved sign-in to the node
// in use, "" for none.
func sandholdHostedCredentialSource(observerDir string) string {
	conn, err := sandholdLoadConnection(observerDir)
	if err != nil {
		conn = nil
	}
	envURL := sandholdEnv(sandhold.EnvURL)
	if sandholdEnv(sandhold.EnvKey) != "" && (envURL != "" || conn != nil) {
		return sandboxremote.SourceEnv
	}
	if conn == nil {
		return ""
	}
	if conn.ViaOrg() {
		if sandholdOrgCredential == nil {
			return ""
		}
		return sandboxremote.SourceMinted
	}
	if envURL != "" {
		if u, err := sandhold.NodeURL(envURL); err != nil || u != conn.URL {
			return "" // the saved key belongs to the saved node only
		}
	}
	return sandboxremote.SourceKeystore
}

// sandholdHostedCredential reads the key at use time (a launch, the leftover
// list's confirm): sandhold.Resolve over the saved sign-in and the
// environment, bound to the node it belongs to.
func sandholdHostedCredential(observerDir string) (sandboxremote.Credential, error) {
	return sandholdHostedCredentialAs(observerDir, false)
}

// errSandholdOrgAutomatic is sandholdHostedCredentialAs's refusal of a read
// the Sandboxes tab made on its own for an org connection.
var errSandholdOrgAutomatic = errors.New("an org connection's plan is read only when you ask")

// sandholdHostedCredentialAs is sandholdHostedCredential for a call that
// may be automatic (the Sandboxes tab's own plan read): an automatic call
// on an org connection is refused here, from the very record the org
// branch would use, before sandholdOrgCredential, so it makes no key
// registration, builds no token client and exchanges no token (round 4,
// item 1: no window between a check and the build).
func sandholdHostedCredentialAs(observerDir string, automatic bool) (sandboxremote.Credential, error) {
	// An org connection keeps no key: a CI key in the environment still
	// wins (an org that requires the org connection refuses that run at
	// plan time, sandholdBoxPolicy).
	if conn, cerr := sandholdLoadConnection(observerDir); cerr == nil && conn.ViaOrg() && sandholdEnv(sandhold.EnvKey) == "" {
		if automatic {
			return sandboxremote.Credential{}, errSandholdOrgAutomatic
		}
		if sandholdOrgCredential == nil {
			return sandboxremote.Credential{}, fmt.Errorf("%w: this build has no org connection (the Agent Access relay is not in it); connect with a key instead", sandboxremote.ErrCredentialMissing)
		}
		return sandholdOrgCredential(observerDir, conn)
	}
	saved, err := sandholdLoadCredential(observerDir)
	if err != nil && sandholdEnv(sandhold.EnvKey) == "" {
		return sandboxremote.Credential{}, fmt.Errorf("%w: %w", sandboxremote.ErrCredentialMissing, err)
	}
	s, err := sandhold.Resolve(saved, sandholdLookupEnv)
	if err != nil {
		return sandboxremote.Credential{}, fmt.Errorf("%w: %w", sandboxremote.ErrCredentialMissing, err)
	}
	if s.Key == "" || s.URL == "" {
		return sandboxremote.Credential{}, fmt.Errorf("%w: this machine is not connected to a SandHold node; %s", sandboxremote.ErrCredentialMissing, sandholdConnectHow)
	}
	src := sandboxremote.SourceKeystore
	if s.FromEnv {
		src = sandboxremote.SourceEnv
	}
	return sandboxremote.Credential{Provider: sandboxremote.VendorSandHold, Fields: map[string]string{sandhold.EnvKey: s.Key}, Endpoint: s.URL, Source: src}, nil
}

// sandholdLocalProbe is the row's own probe rows, before the shared ladder:
// a connection record that cannot be read, and a saved key past its expiry
// (a CI key in the environment wins over both). Local facts only.
func sandholdLocalProbe(d *hostedDriver) (string, string) {
	if sandholdHostedCredentialSource(d.r.observerDir) == sandboxremote.SourceEnv {
		return "", ""
	}
	p := sandholdProbeAt(d.r.observerDir, d.now())
	if p.Verdict == verdictSandholdKeyExpired || (p.Verdict == verdictSandholdNotConnected && p.Reason != sandhold.NotConnected) {
		return p.Verdict, p.Reason
	}
	return "", ""
}

// sandholdProbeAt is the row's connection state over observerDir.
func sandholdProbeAt(observerDir string, now time.Time) sandboxselect.Probe {
	conn, err := sandholdLoadConnection(observerDir)
	return sandholdProbeFor(conn, err, sandholdEnvKeySet(), now)
}

// sandholdNodeTiers are the isolations the connected node offers this
// machine, as read at connect (Connection.Offers), weakest first; nil when
// not connected or none was read.
func sandholdNodeTiers(conn *sandhold.Connection) []sandboxselect.NodeTier {
	if conn == nil {
		return nil
	}
	var out []sandboxselect.NodeTier
	for _, o := range conn.Offers {
		out = append(out, sandboxselect.NodeTier{
			Tier: strings.ToLower(o.Tier), Title: sandhold.TierTitle(o.Tier), Class: string(o.Class),
			Networks: append([]string(nil), o.Networks...), Targets: append([]string(nil), o.Targets...), Default: o.Default,
		})
	}
	return out
}

// sandholdEnvKeySet reports a CI key in the environment (it wins over a
// saved sign-in, note 41 D3).
func sandholdEnvKeySet() bool { return sandholdEnv(sandhold.EnvKey) != "" }

// sandholdProbeFor says the connection's state from local facts, top-down:
// its Verdict is "" when the connection is usable (the shared ladder then
// decides), and its Hint is the row's note.
func sandholdProbeFor(conn *sandhold.Connection, readErr error, envKey bool, now time.Time) sandboxselect.Probe {
	p := sandboxselect.Probe{Compiled: true, Version: "1", Sources: []string{"live"}}
	switch {
	case readErr != nil:
		p.Verdict = verdictSandholdNotConnected
		p.Reason = "the SandHold connection record could not be read (" + readErr.Error() + "); connect again: observer sandbox connect <node-url>"
		p.Hint = p.Reason
	case conn == nil && envKey:
		p.Hint = "a key is set in " + sandhold.EnvKey + " for the node in " + sandhold.EnvURL + " (it wins over a saved sign-in; not checked here, the probe never calls the node)"
	case conn == nil:
		p.Verdict, p.Reason = verdictSandholdNotConnected, sandhold.NotConnected
		p.Hint = sandhold.NotConnected
	case conn.Expired(now):
		p.Verdict = verdictSandholdKeyExpired
		p.Reason = "the key for " + conn.URL + " expired on " + conn.ExpiresAt.UTC().Format("2 Jan 2006") + "; connect again: observer sandbox connect " + conn.URL
		p.Hint = conn.Summary(now)
	default:
		p.Hint = conn.Summary(now)
		if envKey {
			p.Hint += "; " + sandhold.EnvKey + " is set and wins over this sign-in"
		}
	}
	return p
}

// ---- where the connection is kept -------------------------------------------

// sandholdKeystoreOpen opens the key's store (a variable so tests use a
// file store in a temporary directory, never the OS keychain).
var sandholdKeystoreOpen = func(observerDir string) keystore.Store {
	return hostedKeystoreOpen(sandhold.KeystoreService, hostedCredDir(observerDir))
}

// sandholdDir is the row's state directory.
func sandholdDir(observerDir string) string {
	return hostedProviderDir(observerDir, sandboxbackend.BackendSandHold)
}

// sandholdConnectionPath is the non-secret connection record.
func sandholdConnectionPath(observerDir string) string {
	return filepath.Join(sandholdDir(observerDir), "connection.json")
}

// sandholdLoadConnection reads the connection record: nil and no error when
// this machine is not connected.
func sandholdLoadConnection(observerDir string) (*sandhold.Connection, error) {
	b, err := hostedReadOwned(sandholdConnectionPath(observerDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c sandhold.Connection
	if err := json.Unmarshal(b, &c); err != nil || c.Version != 1 || c.URL == "" {
		return nil, errors.New("the record does not parse")
	}
	return &c, nil
}

// sandholdSaveConnection writes the connection record (owner only, a fresh
// temporary file renamed over the old one) and drops this process's sandbox
// probe cache, so the row's state is read again at once.
func sandholdSaveConnection(observerDir string, c sandhold.Connection) error {
	c.Version = 1
	defer dropSandboxProbeCache()
	return hostedWithState(observerDir, true, func() error {
		return hostedWriteOwned(sandholdConnectionPath(observerDir), c)
	})
}

// sandholdUpdateConnection changes the connection record with fn, only when
// a record names node, and reports whether it was written. The read, the
// change and the write are one hold of the hosted state lock, so a
// Disconnect or another connect cannot land between them and have the old
// record written back.
func sandholdUpdateConnection(observerDir, node string, fn func(*sandhold.Connection)) bool {
	written := false
	_ = hostedWithState(observerDir, true, func() error {
		conn, err := sandholdLoadConnection(observerDir)
		if err != nil || conn == nil || conn.URL != node {
			return nil
		}
		fn(conn)
		conn.Version = 1
		if err := hostedWriteOwned(sandholdConnectionPath(observerDir), *conn); err != nil {
			return err
		}
		written = true
		return nil
	})
	if written {
		dropSandboxProbeCache()
	}
	return written
}

// sandholdLoadCredential reads the saved key: nil and no error when none is
// saved.
func sandholdLoadCredential(observerDir string) (*sandhold.Credential, error) {
	raw, err := sandholdKeystoreOpen(observerDir).Get(sandhold.KeystoreRecord)
	if errors.Is(err, keystore.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the SandHold key could not be read from the keystore: %w", err)
	}
	c, err := sandhold.DecodeCredential([]byte(raw))
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// sandholdSaveCredential stores the key in the keystore and says where, in
// plain words.
func sandholdSaveCredential(observerDir string, c sandhold.Credential) (string, error) {
	b, err := sandhold.EncodeCredential(c)
	if err != nil {
		return "", err
	}
	ks := sandholdKeystoreOpen(observerDir)
	if err := ks.Set(sandhold.KeystoreRecord, string(b)); err != nil {
		return "", fmt.Errorf("the SandHold key could not be stored: %w", err)
	}
	if ks.Backend() == "keychain" {
		return "this machine's keychain (service " + sandhold.KeystoreService + ")", nil
	}
	return "an owner-only file under " + hostedCredDir(observerDir) + " (this machine has no usable keychain)", nil
}

// sandholdForget removes the key and the connection record. A key already
// gone still removes the record, so the row never reads as connected with
// nothing behind it. It drops this process's sandbox probe cache, as a save
// does.
func sandholdForget(observerDir string) error {
	defer dropSandboxProbeCache()
	if err := sandholdKeystoreOpen(observerDir).Delete(sandhold.KeystoreRecord); err != nil && !errors.Is(err, keystore.ErrNotFound) {
		return fmt.Errorf("the SandHold key could not be removed from the keystore: %w", err)
	}
	return hostedWithState(observerDir, false, func() error {
		err := os.Remove(sandholdConnectionPath(observerDir))
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	})
}

// ---- observer sandbox connect / disconnect ----------------------------------

// sandholdDeps are the seams of the two commands (tests set them).
type sandholdDeps struct {
	observerDir string
	openBrowser func(string)
	sleep       func(ctx context.Context, d time.Duration) error
	now         func() time.Time
	hostname    func() (string, error)
	lookupEnv   func(string) (string, bool)
}

// sandholdObserverDir is the one directory the row's connection lives in:
// the observer dir of the database the config names ([observer] db_path),
// the same one the sandbox runtime reads at launch. The CLI, the dashboard
// card and the connect routes all read and write it there.
func sandholdObserverDir(cfg config.Config) string { return sandboxObserverDirFor(cfg) }

func sandholdDefaultDeps(cfgPath string) (sandholdDeps, error) {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		return sandholdDeps{}, fmt.Errorf("load config: %w", err)
	}
	return sandholdDeps{
		observerDir: sandholdObserverDir(cfg),
		openBrowser: openBrowser, now: time.Now, hostname: os.Hostname, lookupEnv: os.LookupEnv,
	}, nil
}

func newSandboxConnectCmd() *cobra.Command {
	var (
		cfgPath   string
		noBrowser bool
		viaOrg    bool
	)
	cmd := &cobra.Command{
		Use:   "connect [<node-url>]",
		Short: "Connect this machine to your SandHold node: approve it on the node's page, and Observer keeps the key in the keychain",
		Long: "Connect this machine to a SandHold node you run. The SandHold card's Connect button (Terminals > Settings > Sandboxes) does the same.\n\n" +
			"Observer asks the node for a sign-in code, shows you the node's approval page and the code (and opens the page when\n" +
			"it is on the node you named), and waits while you approve this machine there. The key the node then gives is kept in\n" +
			"this machine's keychain and sent only to that node. Observer prints who you are signed in as and which isolation tiers\n" +
			"the node offers. With no node named, SANDHOLD_URL or the saved connection's node is used; there is no default node.\n" +
			"SANDHOLD_URL and SANDHOLD_API_KEY, when both are set, win over a saved sign-in (CI).\n\n" +
			"With --org, an enrolled member of an Observer org connects through the org instead: no key is kept, and every\n" +
			"call carries a short-lived token from the org's Agent Access, bound to this machine's key. The node is the one\n" +
			"your organization published (or the one named, when the org server itself issues the tokens). Your role needs\n" +
			"use:sandbox, and the org needs Agent Access on.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			deps, err := sandholdDefaultDeps(cfgPath)
			if err != nil {
				return fmt.Errorf("sandbox connect: %w", err)
			}
			raw := ""
			if len(args) == 1 {
				raw = args[0]
			}
			if viaOrg {
				if sandholdOrgConnect == nil {
					return errors.New("sandbox connect --org: this build has no org connection (the Agent Access relay is not in it)")
				}
				return sandholdOrgConnect(cmd.Context(), cmd.OutOrStdout(), deps, cfgPath, raw)
			}
			return runSandholdConnect(cmd.Context(), cmd.OutOrStdout(), deps, raw, noBrowser)
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "config file (default ~/.observer/config.toml)")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the approval page's address without opening a browser")
	cmd.Flags().BoolVar(&viaOrg, "org", false, "connect through your Observer org (an enrolled member with use:sandbox): no key is kept")
	return cmd
}

func newSandboxDisconnectCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "disconnect",
		Short: "Disconnect this machine from its SandHold node: revoke the key at the node and forget it here",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			deps, err := sandholdDefaultDeps(cfgPath)
			if err != nil {
				return fmt.Errorf("sandbox disconnect: %w", err)
			}
			return runSandholdDisconnect(cmd.Context(), cmd.OutOrStdout(), deps)
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "config file (default ~/.observer/config.toml)")
	return cmd
}

// sandholdBrowserSafe is the shape of a page address the browser opener may
// be given (on Windows it passes through cmd's start): letters, digits and
// URL punctuation only, no quote, ampersand, percent, caret, pipe or
// bracket of a shell or cmd. The node's page (/app/#/device?code=XXXX-XXXX)
// fits; anything else is printed for the person to open.
var sandholdBrowserSafe = regexp.MustCompile(`^https?://[A-Za-z0-9.\-:\[\]]+(/[A-Za-z0-9/#?=._~+@:\-]*)?$`)

// sandholdClientID is what the machine calls itself on the approval page.
func sandholdClientID(hostname func() (string, error)) string {
	id := "Observer"
	if hostname != nil {
		if h, err := hostname(); err == nil && strings.TrimSpace(h) != "" {
			id += " on " + sandhold.PlainLine(h)
		}
	}
	if len(id) > 60 {
		id = id[:60]
	}
	return id
}

// runSandholdDisconnect is `observer sandbox disconnect`.
func runSandholdDisconnect(ctx context.Context, w io.Writer, deps sandholdDeps) error {
	out := sandhold.PlainWriter(w)
	// The last failed org connect described a connection this person is
	// ending: it goes too, so the row does not keep its reason.
	defer sandholdRecordOrgCheck(deps.observerDir, "", time.Now())
	saved, err := sandholdLoadCredential(deps.observerDir)
	conn, _ := sandholdLoadConnection(deps.observerDir)
	if err != nil {
		// A key that cannot be read cannot be revoked from here: forget it
		// and say where to revoke it.
		if ferr := sandholdForget(deps.observerDir); ferr != nil {
			return fmt.Errorf("sandbox disconnect: %w", ferr)
		}
		node := "the node"
		if conn != nil {
			node = conn.URL
		}
		fmt.Fprintf(out, "The saved key could not be read (%s), so it was not revoked; it is removed from this machine.\n  To fix: revoke it in %s's portal under API access.\n", sandhold.PlainLine(err.Error()), node)
		return nil
	}
	if saved == nil {
		if conn != nil {
			if err := sandholdForget(deps.observerDir); err != nil {
				return fmt.Errorf("sandbox disconnect: %w", err)
			}
			if conn.ViaOrg() {
				fmt.Fprintf(out, "Disconnected from %s. It was an org connection, so no key was kept; tokens already issued expire within minutes.\n", conn.URL)
				return nil
			}
			fmt.Fprintf(out, "No key was kept for %s; its connection record is removed.\n", conn.URL)
			return nil
		}
		fmt.Fprintln(out, "This machine is not connected to a SandHold node.")
		return nil
	}
	revoked := "The key could not be revoked at the node"
	ok := false
	if saved.KeyID == "" {
		revoked += " (no key id was saved with it)"
	} else if err := sandhold.NewClient(saved.URL, saved.Key).RevokeKey(ctx, saved.KeyID); err != nil {
		revoked += " (" + sandhold.PlainLine(err.Error()) + ")"
	} else {
		revoked, ok = "The key is revoked at the node", true
	}
	if err := sandholdForget(deps.observerDir); err != nil {
		return fmt.Errorf("sandbox disconnect: %s, but it could not be removed from this machine: %w", revoked, err)
	}
	fmt.Fprintf(out, "Disconnected from %s. %s and removed from this machine.\n", saved.URL, revoked)
	if !ok {
		fmt.Fprintf(out, "  To fix: revoke it in the node's portal: %s/app (API access)\n", saved.URL)
	}
	return nil
}
