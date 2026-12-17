// secAssessRecording is the pure part of "Live recording" (security gap closure
// plan, lane A3): the shape the model answer carries for the recording Observer
// took of a penetration test, red team or retest box from outside it, and the
// small functions the finding's evidence reads it with. The server writes every
// sentence (secassess.RecordingView, secrecord.MatchWords); this file only
// places them and never words a result of its own. A recording shows that a
// request went out on the app's port. It never replaces the replay, and a run
// that is not recorded is shown as not recorded, which is not a finding of
// anything. Pure: no fetch, no React, no DOM.

/** The states of a recording's label (secassess.RecordingView.state). */
export type RecordingState = "recorded" | "incomplete" | "damaged" | "not_recorded";

/** How one request of the agent's own log stands against the recording (secrecord match states). */
export type RecordingMatchState = "held" | "status_differs" | "request_only" | "none" | "not_readable" | "unknown";

/** One request of the agent's log against the recording (secassess.RecordingProbe). */
export type RecordingProbe = {
  id: string;
  state: RecordingMatchState;
  /** The server's sentence for the state. */
  words: string;
  /** The status the recording holds for the request, absent when none. */
  status?: number;
};

/** The recording's counts (secassess.RecordingCounters). */
export type RecordingCounters = {
  kernel_packets: number;
  kernel_drops: number;
  queue_drops: number;
  connections: number;
  requests: number;
  gaps: number;
  gap_bytes: number;
  midstream: number;
  evicted: number;
  fragments: number;
  malformed: number;
  other_port: number;
  dropped_lines: number;
};

/** A run's recording as the evidence shows it (secassess.RecordingView). */
export type RecordingView = {
  state: RecordingState;
  /** The label: "Recorded by Observer outside the box", "Recording incomplete", ... */
  text: string;
  /** The label as one line: "Not recorded: <reason>" for a run with no recording, `text` for any other. Show this one. */
  words?: string;
  detail?: string;
  /** The closed reason code of a recording that is not whole (the key of its fix in lib/secAssessFixes.ts); absent for a whole one. */
  code?: string;
  unreadable?: number;
  unreadable_text?: string;
  chain_intact: boolean;
  chain_why?: string;
  counters?: RecordingCounters;
  probes?: RecordingProbe[];
  /** The end of the recorder's own message log, hidden values already hidden. */
  holder_log?: string;
  /** A run of several addresses: each address the recorder followed, by the name the person gave it, and its port. Absent for one address. */
  addresses?: RecordedAddress[];
  /** What a recording shows and does not (secassess.RecordingNote). */
  note: string;
};

/** One address the recorder was asked to follow. */
export type RecordedAddress = { name: string; port: number };

/** recordedAddressWords names the addresses a recording followed, for the line above its note: "web (port 3000), api (port 3010)". "" when it followed one address. */
export function recordedAddressWords(a: readonly RecordedAddress[] | undefined): string {
  if (!a || a.length < 2) return "";
  return a.map((x) => `${x.name} (port ${x.port})`).join(", ");
}

/** recordingLabel is the one line that names how a run stands as to its recording. A run that is not recorded reads "Not recorded: <reason>" (the reason in the same line, never left to a second one a reader may not see); a server that sends no words reads as its label and detail, so an older answer still shows the reason. */
export function recordingLabel(v: Pick<RecordingView, "state" | "text" | "words" | "detail">): string {
  if (v.words) return v.words;
  if (v.state === "not_recorded" && v.detail) return `${v.text}: ${v.detail.replace(/\.$/, "")}`;
  return v.text;
}

/** The label of a recording that holds a request: nothing is ever green. A recording that lost something or does not check out warns, one that is not there is neutral. */
export function recordingTone(state: RecordingState): "neutral" | "warn" | "info" {
  switch (state) {
    case "recorded":
      return "info";
    case "incomplete":
    case "damaged":
      return "warn";
  }
  return "neutral";
}

/** recordingProbe finds how the request with this id in the agent's log stands, or undefined when the recording view names no such request. */
export function recordingProbe(view: RecordingView | undefined, id: string): RecordingProbe | undefined {
  return view?.probes?.find((p) => p.id === id);
}

/** recordingProbeLabel is a few words for a request's match state, for a pill. */
export function recordingProbeLabel(state: RecordingMatchState): string {
  switch (state) {
    case "held":
      return "Request and answer in the recording";
    case "status_differs":
      return "Answer differs in the recording";
    case "request_only":
      return "Request only in the recording";
    case "none":
      return "Not seen in the recording";
    case "not_readable":
      return "May be on an unreadable connection";
  }
  return "The recording cannot say";
}

/** recordingProbeTone is the tone of a request's pill: a match is information, a request the recording did not hold or an answer that differs draws attention, the rest is neutral. */
export function recordingProbeTone(state: RecordingMatchState): "neutral" | "warn" | "info" {
  switch (state) {
    case "held":
      return "info";
    case "status_differs":
    case "none":
      return "warn";
  }
  return "neutral";
}

/** recordingCountLines are the counts of a recording as short lines, in the order a reader checks them. Empty when the file holds no counters. */
export function recordingCountLines(c: RecordingCounters | undefined): string[] {
  if (!c) return [];
  const n = (v: number) => v.toLocaleString("en-US");
  const out = [
    `${n(c.requests)} ${c.requests === 1 ? "request" : "requests"} decoded in ${n(c.connections)} ${c.connections === 1 ? "connection" : "connections"}`,
    `${n(c.kernel_packets)} packets seen on the app's port, ${n(c.kernel_drops)} dropped by the kernel, ${n(c.queue_drops)} dropped by the recorder`,
  ];
  if (c.gaps > 0) out.push(`${n(c.gaps)} ${c.gaps === 1 ? "gap" : "gaps"} in a connection's bytes (${n(c.gap_bytes)} bytes)`);
  if (c.dropped_lines > 0) out.push(`${n(c.dropped_lines)} lines left out at the size limit`);
  return out;
}
