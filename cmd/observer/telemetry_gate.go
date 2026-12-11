package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// telemetry_gate.go gathers the local facts internal/telemetrygate decides on,
// and owns the two small records that feed it. Every telemetry path asks
// telemetryDecision: the daemon's start, the supervisor, every loop cycle, the
// cloud lane's consent source, the dashboard and `observer telemetry show`.
//
// Both records are files next to the store, like the install token, the
// "collected from" watermark and the old notice marker:
//
//   - telemetry_consent: the consent the person last recorded (`observer
//     telemetry consent <tier>` or the dashboard switch): "<tier>\n<RFC 3339
//     UTC>\n<via>\n". A signed-in machine sends only with one that matches
//     the configured tier.
//   - telemetry_notice_v3: the one-time notice was shown to the person and
//     recorded as shown: "<RFC 3339 UTC>\n<via>\n". Written only when a
//     person saw it: the daemon printed it on a terminal, the dashboard
//     rendered it, VS Code showed it, or the consent act showed the
//     disclosure. Version 3 (v1.49.1) replaces telemetry_notice_v2, which was
//     written whenever the notice was printed, a service log included, so an
//     upgraded install sees the notice (and records it) once more.
//   - telemetry_cloud_registered: the default cloud telemetry server holds a
//     record for this machine: "<RFC 3339 UTC>\n". Written after the first
//     call that creates or reaches that record succeeds (the sender's first
//     exchange, a consent sync, a link), removed after the record is deleted
//     or the install revoked. Without it, `consent off` and the person's own
//     data actions stay local: there is nothing on the server to tell or
//     show, and reaching it would create the record they meant to refuse
//     (TEL-2).

const (
	telemetryConsentReceiptFile = "telemetry_consent"
	// telemetryNoticeMarker records that the notice was shown to the person.
	// Bump the version when the notice changes so it is shown once more.
	telemetryNoticeMarker = "telemetry_notice_v3"
	// telemetryCloudRegisteredFile records that the cloud telemetry server
	// holds a record for this machine.
	telemetryCloudRegisteredFile = "telemetry_cloud_registered"
)

// Where a notice or consent was shown and recorded.
const (
	telemetryViaTerminal  = "terminal"
	telemetryViaDashboard = "dashboard"
	telemetryViaVSCode    = "vscode"
	telemetryViaConsent   = "consent"
)

// The two local refusals of the person's own cloud telemetry actions (TEL-2):
// neither reaches the network.
var (
	errTelemetryKillSwitch  = errors.New("the telemetry kill switch (" + config.KillSwitchEnv + ") is on, so nothing is sent to the telemetry server; unset it to reach the server")
	errTelemetryNothingHeld = errors.New("this machine has not sent usage telemetry to the telemetry server, so the server holds nothing for it")
)

// telemetrySignedIn reports whether this machine holds a SuperBased Cloud
// sign-in (telemetry_cloudlane.go; a build without the cloud lane cannot sign
// in and answers false). An error means the sign-in could not be read; the
// facts record it as unknown (telemetrygate.Facts.SignInUnknown), which never
// turns the default on. A var so tests can set it.
var telemetrySignedIn = telemetryCloudSignedIn

// readTelemetrySignIn sets the sign-in facts.
func readTelemetrySignIn(cfg config.Config, f *telemetrygate.Facts) {
	signedIn, err := telemetrySignedIn(cfg)
	f.SignedIn, f.SignInUnknown = signedIn, err != nil && !signedIn
}

// telemetryDecision is the one decision every telemetry path follows.
func telemetryDecision(cfg config.Config) telemetrygate.Decision {
	return telemetrygate.Decide(telemetryFacts(cfg))
}

// telemetryDecisionShown is telemetryDecision for a screen that shows every
// fact: it reads the sign-in even when an earlier rule decided, and returns
// the facts beside the decision.
func telemetryDecisionShown(cfg config.Config) (telemetrygate.Decision, telemetrygate.Facts) {
	f := telemetryFacts(cfg)
	readTelemetrySignIn(cfg, &f)
	return telemetrygate.Decide(f), f
}

// telemetryFacts gathers the facts. The credential store is read only when
// the sign-in can still change the answer.
func telemetryFacts(cfg config.Config) telemetrygate.Facts {
	f := telemetrygate.Facts{
		KillSwitch:     config.TelemetryKillSwitchActive(),
		Enabled:        cfg.Telemetry.Enabled,
		Tier:           cfg.Telemetry.EffectiveTier(),
		ConsentTier:    readTelemetryConsentReceipt(cfg).Tier,
		NoticeRecorded: telemetryNoticeRecorded(cfg),
	}
	if telemetrygate.NeedsSignIn(f) {
		readTelemetrySignIn(cfg, &f)
	}
	return f
}

// telemetryShouldStart reports whether telemetry may collect, stage and send
// now (telemetryDecision). It is checked at start, by the supervisor and
// again every cycle, so a change (the kill switch, consent, a sign-in, the
// notice recorded) applies on the next cycle without a restart.
func telemetryShouldStart(cfg config.Config) bool { return telemetryDecision(cfg).On }

// telemetryRecordDir is the directory the records live in (the store's), or
// "" when the config names no store: nothing is read or written then, so a
// bare config never drops a record into the working directory.
func telemetryRecordDir(cfg config.Config) string {
	if strings.TrimSpace(cfg.Observer.DBPath) == "" {
		return ""
	}
	return filepath.Dir(cfg.Observer.DBPath)
}

// telemetryRunningView is the on-disk config as the running daemon applies
// it: the records belong to the store the daemon opened at start (a changed
// db_path takes a restart), so they are read beside that store.
func telemetryRunningView(disk, running config.Config) config.Config {
	if strings.TrimSpace(running.Observer.DBPath) != "" {
		disk.Observer.DBPath = running.Observer.DBPath
	}
	return disk
}

// telemetryConsentReceipt is the recorded consent.
type telemetryConsentReceipt struct {
	Tier string
	At   time.Time
	Via  string
}

// readTelemetryConsentReceipt returns the recorded consent (zero when none).
func readTelemetryConsentReceipt(cfg config.Config) telemetryConsentReceipt {
	dir := telemetryRecordDir(cfg)
	if dir == "" {
		return telemetryConsentReceipt{}
	}
	b, err := os.ReadFile(filepath.Join(dir, telemetryConsentReceiptFile))
	if err != nil {
		return telemetryConsentReceipt{}
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	r := telemetryConsentReceipt{Tier: strings.TrimSpace(lines[0])}
	if len(lines) > 1 {
		r.At, _ = time.Parse(time.RFC3339, strings.TrimSpace(lines[1]))
	}
	if len(lines) > 2 {
		r.Via = strings.TrimSpace(lines[2])
	}
	return r
}

// writeTelemetryConsentReceipt records the consent the person just gave.
func writeTelemetryConsentReceipt(cfg config.Config, tier, via string, now time.Time) error {
	return writeTelemetryRecord(cfg, telemetryConsentReceiptFile, tier+"\n"+now.UTC().Format(time.RFC3339)+"\n"+via+"\n")
}

// telemetryNoticeRecorded reports whether the notice was shown and recorded.
func telemetryNoticeRecorded(cfg config.Config) bool {
	dir := telemetryRecordDir(cfg)
	if dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, telemetryNoticeMarker))
	return err == nil
}

// recordTelemetryNoticeShown records that the notice was shown to the person.
// Only a path where a person saw it calls this.
func recordTelemetryNoticeShown(cfg config.Config, via string, now time.Time) error {
	return writeTelemetryRecord(cfg, telemetryNoticeMarker, now.UTC().Format(time.RFC3339)+"\n"+via+"\n")
}

func writeTelemetryRecord(cfg config.Config, name, body string) error {
	dir := telemetryRecordDir(cfg)
	if dir == "" {
		return errors.New("telemetry: no store path to record " + name + " beside")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
}

// telemetryCloudRegistered reports whether the cloud telemetry server holds
// a record for this machine (telemetry_cloud_registered).
func telemetryCloudRegistered(cfg config.Config) bool {
	dir := telemetryRecordDir(cfg)
	if dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, telemetryCloudRegisteredFile))
	return err == nil
}

// markTelemetryCloudRegistered records that the cloud telemetry server now
// holds a record for this machine. Fail-soft: a missing record only keeps a
// later `consent off` local, and the next send writes it again.
func markTelemetryCloudRegistered(cfg config.Config, now time.Time) {
	if telemetryCloudRegistered(cfg) {
		return
	}
	_ = writeTelemetryRecord(cfg, telemetryCloudRegisteredFile, now.UTC().Format(time.RFC3339)+"\n")
}

// clearTelemetryCloudRegistered records that the cloud telemetry server no
// longer holds a record for this machine (deleted, or the install revoked).
func clearTelemetryCloudRegistered(cfg config.Config) {
	if dir := telemetryRecordDir(cfg); dir != "" {
		_ = os.Remove(filepath.Join(dir, telemetryCloudRegisteredFile))
	}
}
