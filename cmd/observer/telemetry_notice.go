package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// telemetryNotice is shown once to the person before the first batch
// (TEL-S1): by the daemon on a terminal, the dashboard banner or VS Code. It
// states why it is on, what is sent, where, and how to see, delete or stop it.
const telemetryNotice = `Usage telemetry is on (baseline tier). It is on by default because this
  machine is not signed in to SuperBased Cloud; on a signed-in machine it waits
  for your consent.
  Your machines: see this machine's usage at %[1]s/machines, and link your other
  machines (observer telemetry link) to compare them from any device.
  What is sent: content-free counters only: daily activity, session counts and
  durations, tool-use counts, token totals, error classes, and per prompt the
  model and provider family, token sizes, cache share, end-to-end time and a
  label (your prompt, system nudge or tool call) classified on this machine.
  Never prompt or output text, code, file contents, file paths, project names
  or commands.
  Where: %[1]s, identified by an install id derived from this machine's device
  key (no account). First batch in about %[2]s, then about every 15 minutes.
  See it:   observer telemetry data
  Delete:   observer telemetry delete --yes
  Turn off: observer telemetry consent off   (or OBSERVER_TELEMETRY=off)
  An organization's policy cannot turn it on or change it.
  Details:  observer privacy
`

// telemetryNoticeReporter is the notice for a node registered with a
// self-hosted reporter: the install is the one that reporter registered, and
// what it holds is read and deleted through that reporter, not through
// 'observer telemetry data' and 'delete' (which serve the cloud lane only).
const telemetryNoticeReporter = `Usage telemetry is on (baseline tier). It is on by default because this
  machine is not signed in to SuperBased Cloud; on a signed-in machine it waits
  for your consent.
  Your machines: see this machine's usage at %[1]s/machines, and link your other
  machines (observer telemetry link) to compare them from any device.
  What is sent: content-free counters only: daily activity, session counts and
  durations, tool-use counts, token totals, error classes, and per prompt the
  model and provider family, token sizes, cache share, end-to-end time and a
  label (your prompt, system nudge or tool call) classified on this machine.
  Never prompt or output text, code, file contents, file paths, project names
  or commands.
  Where: %[1]s, the telemetry server this machine was registered with
  ('observer telemetry register'). First batch in about %[2]s, then about every
  15 minutes.
  See or delete it: through that server (its operator, or its /v1/me routes).
  Turn off: observer telemetry consent off   (or OBSERVER_TELEMETRY=off)
  Details:  observer privacy
`

// telemetryNoticeIsTerminal reports whether w is a terminal a person is
// looking at (a var so tests can set it).
var telemetryNoticeIsTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd())) //nolint:gosec // G115: a descriptor number
}

// telemetryNoticeText renders the notice for cfg.
func telemetryNoticeText(cfg config.Config) string {
	every := time.Duration(cfg.Telemetry.BatchIntervalSeconds) * time.Second
	if every <= 0 {
		every = 15 * time.Minute
	}
	text := telemetryNotice
	if telemetryLoadToken(cfg) != "" {
		text = telemetryNoticeReporter
	}
	return fmt.Sprintf(text, cfg.Telemetry.EffectiveEndpoint(), every.Round(time.Second))
}

// offerTelemetryNotice shows the one-time notice when telemetry waits only
// for it (telemetrygate.RuleNoticePending). On a terminal a person sees, it
// prints the notice and records it as shown, so telemetry may start. Anywhere
// else (a service, a daemon VS Code spawned) printing is not showing: it logs
// that telemetry waits, records nothing, and the dashboard banner, VS Code or
// `observer telemetry consent` shows it instead. No batch leaves before the
// notice is recorded (TEL-S1). Best-effort: a record that cannot be written
// leaves telemetry waiting.
func offerTelemetryNotice(configPath string, out io.Writer, logger *slog.Logger) {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil || telemetryDecision(cfg).Rule != telemetrygate.RuleNoticePending {
		return
	}
	if !telemetryNoticeIsTerminal(out) {
		logger.Info("telemetry: usage telemetry is on by default but waits for its one-time notice; nothing is collected or sent until a person has seen it",
			"show_it", "open the dashboard, start the daemon in a terminal, or run observer telemetry consent baseline",
			"turn_off", "observer telemetry consent off")
		return
	}
	fmt.Fprint(out, telemetryNoticeText(cfg))
	if err := recordTelemetryNoticeShown(cfg, telemetryViaTerminal, time.Now()); err != nil {
		logger.Warn("telemetry: could not record that the notice was shown; telemetry keeps waiting", "err", err)
		return
	}
	logger.Info("telemetry: usage telemetry is on (baseline); notice shown on the terminal and recorded",
		"endpoint", cfg.Telemetry.EffectiveEndpoint(), "tier", cfg.Telemetry.EffectiveTier(),
		"turn_off", "observer telemetry consent off")
}
