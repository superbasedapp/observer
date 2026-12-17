//go:build !sbo_omit_telemetry

package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// telemetryNotice is shown once to the person before the first batch
// (TEL-S1): by the daemon on a terminal, the dashboard banner or VS Code. It
// states why it is on, what is sent, where, and how to see, delete or stop it.
// %[1]s is the opening (the tier and why it is on), %[2]s what is sent at
// that tier, %[3]s where it goes and %[4]s when the first batch leaves
// (telemetryNoticeText fills them).
const telemetryNotice = `%[1]s
%[2]s
  Where: %[3]s, identified by an install id from a key this machine makes only
  for usage telemetry (no account; it shares no identifier with a SuperBased
  Cloud sign-in). First batch in about %[4]s, then about every 15 minutes.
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
const telemetryNoticeReporter = `%[1]s
%[2]s
  Where: %[3]s, the telemetry server this machine was registered with
  ('observer telemetry register'). First batch in about %[4]s, then about every
  15 minutes.
  See or delete it: through that server (its operator, or its /v1/me routes).
  Turn off: observer telemetry consent off   (or OBSERVER_TELEMETRY=off)
  Details:  observer privacy
`

// telemetryNoticeWidth is the column the notice's composed paragraphs wrap at.
const telemetryNoticeWidth = 79

// wrapTelemetryNotice wraps a paragraph to telemetryNoticeWidth. The first
// line starts at indent0, every later line is indented by two spaces, as the
// fixed lines of the notice are.
func wrapTelemetryNotice(indent0, text string) string {
	var b strings.Builder
	line := indent0
	empty := true
	for _, w := range strings.Fields(text) {
		if !empty && len(line)+1+len(w) > telemetryNoticeWidth {
			b.WriteString(line)
			b.WriteString("\n")
			line, empty = "  ", true
		}
		if !empty {
			line += " "
		}
		line += w
		empty = false
	}
	b.WriteString(line)
	return b.String()
}

// telemetryNoticeOpening is the notice's opening: the tier in force and why
// it is on. The reason follows the facts (v1.49.2 review R2-M1): a machine
// that runs on a recorded consent, signed in to SuperBased Cloud or not, is
// not told it runs on the default; one that sent under the device key with
// v1.49.1 (cloud lane) is told that record is deleted before anything more
// is sent.
func telemetryNoticeOpening(tier string, f telemetrygate.Facts, legacyPending bool) string {
	var text string
	switch {
	case !f.Consented():
		text = fmt.Sprintf("Usage telemetry is on (%s tier). It is on by default because this machine is not signed in to SuperBased Cloud; on a signed-in machine it waits for your consent.", tier)
	case f.SignedIn || f.SignInUnknown:
		text = fmt.Sprintf("Usage telemetry is on (%s tier) because you turned it on (observer telemetry consent, or the switch in Settings, Account). This machine is signed in to SuperBased Cloud; usage telemetry does not use that sign-in.", tier)
	default:
		text = fmt.Sprintf("Usage telemetry is on (%s tier) because you turned it on (observer telemetry consent, or the switch in Settings, Account).", tier)
	}
	if legacyPending {
		text += " Version 1.49.1 sent it under this machine's SuperBased Cloud device key, which a sign-in on this machine also uses; before it sends again, this version deletes what was sent under that key."
	}
	return wrapTelemetryNotice("", text)
}

// telemetryNoticeSent is the notice's "What is sent" paragraph for tier.
func telemetryNoticeSent(tier string) string {
	const never = " Never prompt or output text, code, file contents, file paths, project names or commands."
	const counters = "What is sent: content-free counters only: daily activity, session counts and durations, tool-use counts, token totals, error classes, and per prompt the model and provider family, token sizes, cache share, end-to-end time, a label (your prompt, system nudge or tool call) classified on this machine, and a turn id (made on this machine from a random key; it only ties the parts of one prompt together)."
	var text string
	switch tier {
	case contract.TierError:
		text = "What is sent: content-free error reports only: an error class and where it arose, each from a fixed list, and per batch how many events were dropped or retried." + never
	case contract.TierDeep:
		text = counters + " Never prompt or output text, code, file contents, file paths or project names. You chose the Diagnostics (deep) tier, which may add shortened, scrubbed command lines; this version sends none yet."
	case contract.TierEnrichment:
		text = counters + never + " You chose the enrichment tier; this version sends nothing more at it than at baseline."
	default:
		text = counters + never
	}
	return wrapTelemetryNotice("  ", text)
}

// telemetryNoticeShowIt is the waiting daemon's "show_it" hint: how a person
// gets the notice shown. It names the dashboard first only when this daemon
// serves one; a build without the dashboard, or a daemon started with
// --no-dashboard, names the CLI steps alone (headless plan phase 1).
func telemetryNoticeShowIt(dashboard bool) string {
	const cli = "start the daemon in a terminal, or run observer telemetry consent with the tier you want"
	if !dashboard {
		return cli
	}
	return "open the dashboard, " + cli
}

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
	reporter := telemetryLoadToken(cfg) != ""
	if reporter {
		text = telemetryNoticeReporter
	}
	// The sign-in is read for the opening only when a recorded consent is
	// in force (telemetryFacts skips it then): a signed-in machine is told
	// that usage telemetry does not use its sign-in.
	f := telemetryFacts(cfg)
	if f.Consented() {
		readTelemetrySignIn(cfg, &f)
	}
	tier := cfg.Telemetry.EffectiveTier()
	legacy := !reporter && telemetryLegacyRecordPending(cfg)
	// A refused endpoint leaves nothing in force: say so on the "Where:" line
	// instead of leaving it empty (review N3).
	ep := cfg.Telemetry.ResolveEndpoint()
	where := ep.URL
	if where == "" {
		where = "no server yet (" + nonEmpty(ep.Warning, "no telemetry endpoint is configured; nothing is sent") + ")"
	}
	return fmt.Sprintf(text, telemetryNoticeOpening(tier, f, legacy), telemetryNoticeSent(tier), where, every.Round(time.Second))
}

// offerTelemetryNotice shows the one-time notice when telemetry waits only
// for it (telemetrygate.RuleNoticePending). On a terminal a person sees, it
// prints the notice and records it as shown, so telemetry may start. Anywhere
// else (a service, a daemon VS Code spawned) printing is not showing: it logs
// that telemetry waits, records nothing, and the dashboard banner, VS Code or
// `observer telemetry consent` shows it instead. dashboard says whether this
// daemon serves the dashboard; the log names it only then
// (telemetryNoticeShowIt). No batch leaves before the notice is recorded
// (TEL-S1). Best-effort: a record that cannot be written leaves telemetry
// waiting.
func offerTelemetryNotice(configPath string, out io.Writer, logger *slog.Logger, dashboard bool) {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil || telemetryDecision(cfg).Rule != telemetrygate.RuleNoticePending {
		return
	}
	if !telemetryNoticeIsTerminal(out) {
		logger.Info("telemetry: usage telemetry waits for this version's notice; nothing is collected or sent until a person has seen it",
			"show_it", telemetryNoticeShowIt(dashboard),
			"turn_off", "observer telemetry consent off")
		return
	}
	fmt.Fprint(out, telemetryNoticeText(cfg))
	if err := recordTelemetryNoticeShown(cfg, telemetryViaTerminal, time.Now()); err != nil {
		logger.Warn("telemetry: could not record that the notice was shown; telemetry keeps waiting", "err", err)
		return
	}
	logger.Info("telemetry: usage telemetry is on; notice shown on the terminal and recorded",
		"endpoint", cfg.Telemetry.EffectiveEndpoint(), "tier", cfg.Telemetry.EffectiveTier(),
		"turn_off", "observer telemetry consent off")
}
