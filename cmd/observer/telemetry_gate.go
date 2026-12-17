//go:build !sbo_omit_telemetry

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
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
//   - telemetry_notice_v<N> (telemetryNoticeMarker, N =
//     telemetryNoticeVersion): the one-time notice was shown to the person
//     and recorded as shown: "<RFC 3339 UTC>\n<via>\n". Written only when a
//     person saw it: the daemon printed it on a terminal, the dashboard
//     rendered it, VS Code showed it, or the consent act showed the
//     disclosure. Version 3 (v1.49.1) replaced telemetry_notice_v2, which was
//     written whenever the notice was printed, a service log included.
//     Version 4 (v1.49.2) is the corrected notice (the turn id is made from a
//     random key, the telemetry-only key; it promises no machines page or
//     linking, which depend on the telemetry server), so every
//     install shows it, and records it, before it sends again; a
//     telemetry_notice_v3 left beside the store no longer counts.
//   - telemetry_cloud_registered: the default cloud telemetry server holds a
//     record for this machine: "<RFC 3339 UTC>\n". Written after the first
//     call that creates or reaches that record succeeds (the sender's first
//     exchange, a consent sync, a link), removed after the record is deleted
//     or the install revoked. Without it, `consent off` and the person's own
//     data actions stay local: there is nothing on the server to tell or
//     show, and reaching it would create the record they meant to refuse
//     (TEL-2). Since v1.49.2 it names the record of the key this machine
//     makes only for usage telemetry; the person's own data actions ask the
//     server not to create one, so a stale record is corrected, not acted on.
//   - telemetry_key_v2: this machine's telemetry uses that key (v1.49.2
//     TEL-S3): "<RFC 3339 UTC>\n". Written the first time a v1.49.2 path
//     reads these records. If telemetry_cloud_registered was there then, an
//     earlier version made it under the device key itself, so it is renamed
//     telemetry_cloud_registered_v1: that old record is deleted the next
//     time telemetry runs or on `observer telemetry delete --yes`, and the
//     file is removed once the server holds nothing under the old key.

const (
	telemetryConsentReceiptFile = "telemetry_consent"
	// telemetryCloudRegisteredFile records that the cloud telemetry server
	// holds a record for this machine.
	telemetryCloudRegisteredFile = "telemetry_cloud_registered"
	// telemetryKeyV2File records that this machine's telemetry uses the key
	// v1.49.2 derives for it (TEL-S3).
	telemetryKeyV2File = "telemetry_key_v2"
	// telemetryLegacyRegisteredFile records that an earlier version left a
	// record under the device key itself, still to be removed.
	telemetryLegacyRegisteredFile = "telemetry_cloud_registered_v1"
)

// telemetryNoticeMarker records that the notice of telemetryNoticeVersion
// was shown to the person. It follows the version, so bumping
// telemetryNoticeVersion is the one change that shows the notice once more.
var telemetryNoticeMarker = "telemetry_notice_v" + strconv.Itoa(telemetryNoticeVersion)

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
	errTelemetryNothingHeld = errors.New("this machine has no record of sending usage telemetry to the telemetry server, so the server was not asked; " +
		"if this machine sent before (a changed db_path, a removed record), ask the server anyway with " +
		"observer telemetry data --force, which notes what it finds so observer telemetry delete --yes can then delete it")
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

// telemetryLocalDecision is the decision on this machine's own facts, with
// the facts, for the daemon loop (the server is asked only when it is on).
func telemetryLocalDecision(cfg config.Config) (telemetrygate.Facts, telemetrygate.Decision) {
	f := telemetryFacts(cfg)
	return f, telemetrygate.Decide(f)
}

// telemetryWithServer folds the telemetry server's last answers this daemon
// recorded (telemetry_runtime.go; none outside the daemon) into f and
// decides again: the effective state (node e2e F3).
func telemetryWithServer(f telemetrygate.Facts) (telemetrygate.Facts, telemetrygate.Decision) {
	f.Server, _ = telemetryServer.get()
	return f, telemetrygate.Decide(f)
}

// telemetryStatus is what a status screen shows: the decision on this
// machine's own settings (Local), the decision with the telemetry server's
// last answers folded in (Effective: what the daemon really does now), and
// the facts behind them.
type telemetryStatus struct {
	Local     telemetrygate.Decision
	Effective telemetrygate.Decision
	Facts     telemetrygate.Facts
	// CheckedAt is when the daemon last asked the server (zero: never, or
	// not the daemon).
	CheckedAt time.Time
}

// telemetryDecisionShown is the decision for a screen that shows every fact:
// it reads the sign-in even when an earlier rule decided, and folds in the
// telemetry server's last answers this daemon recorded (telemetry_runtime.go;
// none outside the daemon), so the screen shows the effective state (node e2e
// F3: a server pause used to read "on").
func telemetryDecisionShown(cfg config.Config) telemetryStatus {
	f := telemetryFacts(cfg)
	readTelemetrySignIn(cfg, &f)
	st := telemetryStatus{Local: telemetrygate.Decide(f)}
	f.Server, st.CheckedAt = telemetryServer.get()
	st.Effective, st.Facts = telemetrygate.Decide(f), f
	return st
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

// telemetryNoticeRecorded reports whether the notice was shown and recorded:
// the marker beside the store (whatever db_path names) is one
// recordTelemetryNoticeShown wrote. An empty file (a bare touch), a directory,
// a symlink or any other body does not count, so the notice is shown again
// (v1.49.2 FMR1-1, FMR2-1/2). The guard's R-165 rows refuse an agent's
// write to the default path; this check covers every path, a custom db_path
// included, which a command-line rule cannot see.
func telemetryNoticeRecorded(cfg config.Config) bool {
	dir := telemetryRecordDir(cfg)
	if dir == "" {
		return false
	}
	return validTelemetryNoticeMarker(filepath.Join(dir, telemetryNoticeMarker))
}

// maxTelemetryNoticeMarker bounds the marker read: a real one is about 30
// bytes.
const maxTelemetryNoticeMarker = 256

// validTelemetryNoticeMarker reports whether path is a regular file (not a
// directory or a symlink, checked on the open file too) whose body is
// "<RFC 3339 time>\n<where it was shown>\n", the place being one of the
// telemetryVia* values.
func validTelemetryNoticeMarker(path string) bool {
	// G703 (both calls): a false positive; path is the store's directory
	// from this machine's own config joined with a constant record name,
	// only read, and checked to be a regular file first.
	li, err := os.Lstat(path) //nolint:gosec // G703: see above
	if err != nil || !li.Mode().IsRegular() || li.Size() > maxTelemetryNoticeMarker {
		return false
	}
	f, err := os.Open(path) //nolint:gosec // G703: see above
	if err != nil {
		return false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !os.SameFile(li, fi) {
		return false // replaced between the two looks
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTelemetryNoticeMarker+1))
	if err != nil || len(b) > maxTelemetryNoticeMarker {
		return false
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n")), "\n")
	if len(lines) != 2 {
		return false
	}
	if at, err := time.Parse(time.RFC3339, strings.TrimSpace(lines[0])); err != nil || at.IsZero() {
		return false
	}
	switch strings.TrimSpace(lines[1]) {
	case telemetryViaTerminal, telemetryViaDashboard, telemetryViaVSCode, telemetryViaConsent:
		return true
	}
	return false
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
// a record for this machine (telemetry_cloud_registered) under its telemetry
// key.
func telemetryCloudRegistered(cfg config.Config) bool {
	dir := telemetryRecordDir(cfg)
	if dir == "" {
		return false
	}
	moveTelemetryKeyRecords(dir, time.Now())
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
		moveTelemetryKeyRecords(dir, time.Now())
		_ = os.Remove(filepath.Join(dir, telemetryCloudRegisteredFile))
	}
}

// telemetryLegacyRecordPending reports whether an earlier version left a
// record on the cloud telemetry server under the device key itself that is
// still to be removed (telemetry_cloud_registered_v1).
func telemetryLegacyRecordPending(cfg config.Config) bool {
	dir := telemetryRecordDir(cfg)
	if dir == "" {
		return false
	}
	moveTelemetryKeyRecords(dir, time.Now())
	_, err := os.Stat(filepath.Join(dir, telemetryLegacyRegisteredFile))
	return err == nil
}

// clearTelemetryLegacyRecord records that the server holds nothing under the
// device key itself any more.
func clearTelemetryLegacyRecord(cfg config.Config) {
	if dir := telemetryRecordDir(cfg); dir != "" {
		_ = os.Remove(filepath.Join(dir, telemetryLegacyRegisteredFile))
	}
}

// moveTelemetryKeyRecords moves the records to the v1.49.2 telemetry key
// once (TEL-S3): a telemetry_cloud_registered written by an earlier version
// named a record under the device key itself, so it becomes
// telemetry_cloud_registered_v1, and telemetry_key_v2 says the move is done.
// Local files only; it is idempotent and fail-soft (a failed rename is tried
// again next time, before telemetry_key_v2 is written).
func moveTelemetryKeyRecords(dir string, now time.Time) {
	v2 := filepath.Join(dir, telemetryKeyV2File)
	if _, err := os.Stat(v2); err == nil {
		return
	}
	reg := filepath.Join(dir, telemetryCloudRegisteredFile)
	if _, err := os.Stat(reg); err == nil {
		if err := os.Rename(reg, filepath.Join(dir, telemetryLegacyRegisteredFile)); err != nil {
			return
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return // reading never creates the store's directory
	}
	_ = os.WriteFile(v2, []byte(now.UTC().Format(time.RFC3339)+"\n"), 0o600)
}
