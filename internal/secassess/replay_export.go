package secassess

import "strconv"

// What a replay shows outside the model answer (lane A2): the display
// redaction of a replay record and its section of the Markdown and JSON
// exports. Both read views Observer built itself from its own hash-chained
// record (BuildReplayViews); neither reads a file an agent wrote.

// ShownReplays returns the replays as they are shown while display redaction is
// on: every answer goes through ShownProbes, and the plain texts a replay can
// quote from the app (the detail of a reason) through redact. It returns copies
// and how many strings the redactor changed. A nil redact (hiding is off)
// returns the views as they are.
func ShownReplays(in []ReplayView, redact func(string) string) ([]ReplayView, int) {
	if redact == nil || len(in) == 0 {
		return in, 0
	}
	out := make([]ReplayView, len(in))
	hidden := 0
	for i, v := range in {
		for _, p := range []**ProbeRecord{&v.Attack, &v.Control} {
			if *p == nil {
				continue
			}
			shown, n := ShownProbes([]ProbeRecord{**p}, redact)
			hidden += n
			c := shown[0]
			*p = &c
		}
		for _, s := range []*string{&v.Detail, &v.Words} {
			if t := redact(*s); t != *s {
				*s = t
				hidden++
			}
		}
		out[i] = v
	}
	return out, hidden
}

// replayExportNote says what the replays section of an export is.
const replayExportNote = "Observer replayed the findings below itself, in a fresh copy of the app that it started with no network, and sent each finding's own requests. A replay is one more observation. It does not close a finding, and a finding it could not replay is neither backed nor ruled out by that."

// mdReplays writes the replays of the run: a table, the plain reading of each
// replay and the record's state.
func mdReplays(w *mdWriter, m ExportMeta) {
	if len(m.Replays) == 0 {
		return
	}
	w.heading(2, "Replays in a fresh box")
	w.para(replayExportNote)
	rows := make([][]string, 0, len(m.Replays))
	for _, v := range m.Replays {
		rows = append(rows, []string{
			mdText(v.ID), mdText(v.Finding), mdText(v.StartedAt), replayStateWords(v.State),
			replayStatus(v.Attack), replayStatus(v.Control), replayChainWords(v.Chain),
		})
	}
	w.table([]string{"Replay", "Finding", "Started", "State", "Attack answered", "Control answered", "Record"}, rows)
	for _, v := range m.Replays {
		w.bullet(0, mdText(v.ID)+": "+mdText(v.Words))
		if v.Verdict != nil {
			for _, d := range v.Verdict.Differs {
				w.bullet(1, mdText(d))
			}
		}
	}
	w.blank()
}

// replayStatus is the status an answer carries, "none" when the replay holds no
// answer.
func replayStatus(p *ProbeRecord) string {
	if p == nil || p.Status == 0 {
		return "none"
	}
	return strconv.Itoa(p.Status)
}

// replayStateWords is a replay's state in words.
func replayStateWords(state string) string {
	switch state {
	case ReplayStateReplayed:
		return "replayed"
	case ReplayStateNotReplayed:
		return "not replayed"
	case ReplayStateRunning:
		return "running"
	case ReplayStateIncomplete:
		return "stopped part way"
	case ReplayStateTampered:
		return "record does not check out"
	}
	return "unknown"
}

// replayChainWords is how a replay's record checked out, in words.
func replayChainWords(c ReplayChainView) string {
	if c.Intact {
		return "intact"
	}
	if c.Why != "" {
		return mdText(c.Why)
	}
	return "does not match its hashes"
}
