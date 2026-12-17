// secAssessMaker is who made a run, as the model view words it. The server sends
// ONE closed value on the model answer ("agent" or "observer": secassess.Maker,
// from the kind's launch shape), and every sentence that depends on who did the
// work is chosen from the table below by that value. No component asks which
// kind it is showing: a run an agent wrote reads as an agent's claims set beside
// Observer's checks, and a run Observer made itself (the API access test, the
// LLM red team) has no agent to quote, no basis to set beside the evidence and no
// file an agent could have written. The Go exports read the same words from
// internal/secassess/maker_words.go; maker_words_test.go pins the two together.

/** Maker is who made the run. */
export type Maker = "agent" | "observer";

/** The two makers, in the order the table lists them. */
export const MAKERS: readonly Maker[] = ["agent", "observer"];

/** makerOf reads the closed value the server sends. An absent or unknown value reads as the agent (the words then say nothing Observer cannot back), except that a result of the LLM red team's own contract is Observer's, as it always was. */
export function makerOf(value: unknown, contract?: string): Maker {
  if (value === "observer" || value === "agent") return value;
  return contract === "llmrt.v1" ? "observer" : "agent";
}

/** CoverageWord is how a coverage word reads: its label, its tone and what it means. */
export type CoverageWord = { label: string; tone: "neutral" | "info" | "warn"; detail: string };

/** MakerWords is every sentence of the model view that depends on who made the run. */
export type MakerWords = {
  /** Whether the run has an agent's claims to set beside Observer's reading: the basis a finding gives and what each category was marked as. Observer's own run has neither, so those columns are left out. */
  claims: boolean;
  /** The small tag over text the maker wrote ("the agent says"); empty when there is no agent to say it. */
  tag: string;
  /** What each effective coverage word means in this maker's run: an agent's claim and what backs it, or what Observer's own run recorded. */
  coverage: Readonly<Record<string, CoverageWord>>;
  /** What a category was: "claimed" by an agent, "tested" by a run Observer made itself. */
  countsVerb: string;
  staleTitle: string;
  summaryHeading: string;
  noSummary: string;
  limitsHeading: string;
  coverageLead: string;
  notStartedTitle: string;
  notStartedBody: string;
  startLead: string;
  noStart: string;
  startedYes: string;
  startedYesAfter: (seconds: number) => string;
  startedNo: string;
  markedHeader: string;
  noReason: string;
  probesLead: string;
  loggedLabel: string;
  loggedDetail: string;
  notProof: string;
  unloggedTail: string;
  logWritable: string;
  noteLead: string;
  logHeading: string;
  /** What the log of requests is called in a sentence about why a finding is not logged: the agent's "helper log", Observer's own "request log". */
  logName: string;
  logIntro: string;
  noFindingsTitle: string;
  noFindingsBody: string;
  categoryTitle: string;
  techniquesTitle: string;
  indicatorWhen: (when: string) => string;
  noRepro: string;
  noImpact: string;
  noFix: string;
  rating: (likelihood: string, impact: string) => string;
  basisHeader: string;
  /** The one sentence that stands in for the Status column when every finding states the same status: `subject` is "this finding" or "every finding", `status` the status in words. */
  statusSame: (subject: string, status: string) => string;
  /** The same for findings that state no status: `subject` is "this finding" or "any finding". */
  statusNone: (subject: string) => string;
  /** The line under the findings count: whose words the text and the rating are, then `ours`, the list of what Observer made. */
  legend: (ours: string) => string;
  /** Said once in the open row of a finding that has a CVSS line: the score and the table's band are two readings. */
  cvssApart: string;
  /** The lead of the text quoted from the code beside a cited place ("The agent quoted ", "Observer quoted "). */
  quoted: string;
  /** The lead of the sentence about findings the check did not keep ("The agent wrote 3 findings; ..."). */
  wroteLead: string;
  /** The line of the plan and the view that says what the first sentence of a result means. */
  summaryLines: readonly string[];
  howChecked: string;
};

const AGENT_NOT_PROOF = "The log is a file the agent can write, so this is not proof.";
const OBSERVER_NOT_PROOF = "Observer wrote this log itself, as it sent each request, and it is not proof of impact.";

/** MAKER_WORDS is the one table. */
export const MAKER_WORDS: Readonly<Record<Maker, MakerWords>> = {
  agent: {
    claims: true,
    tag: "the agent says",
    coverage: {
      tested_claimed: {
        label: "Tested (claimed)",
        tone: "neutral",
        detail: "The agent says it tested this category; no request log backs it.",
      },
      tested_logged: {
        label: "Tested (logged request)",
        tone: "info",
        detail:
          "The agent says it tested this category, and the helper log holds a request for it. The log is a file the agent can write, so this is not a trace.",
      },
      skipped: {
        label: "Skipped",
        tone: "warn",
        detail: "The agent skipped this category and gave a reason. Nothing was tested for it.",
      },
      skipped_not_started: {
        label: "Skipped (target not started)",
        tone: "warn",
        detail: "The target did not start, so nothing was tested in a running application for this category.",
      },
      not_applicable: {
        label: "Not applicable",
        tone: "neutral",
        detail: "The agent says this category does not apply to the target. That is its own judgement; Observer did not check it.",
      },
      tool_unavailable: {
        label: "Tool unavailable",
        tone: "warn",
        detail: "The agent had no tool in the box for this category, so it was not tested.",
      },
      missing: {
        label: "No row from the agent",
        tone: "warn",
        detail: "The agent gave no row for this category, so it is not known whether it was tested.",
      },
    },
    countsVerb: "claimed",
    staleTitle: "The agent's model file changed after this check",
    summaryHeading: "The agent says",
    noSummary: "The agent wrote no summary.",
    limitsHeading: "The agent's own limits",
    coverageLead: "This is the agent's claim. Observer cannot see the agent's requests, so a category it marked tested reads as claimed until a request log backs it.",
    notStartedTitle: "The agent says the target did not start",
    notStartedBody: "Every category reads as skipped: nothing was tested in a running application.",
    startLead: "Start command, as the agent wrote it: ",
    noStart: "The agent gave no start command. ",
    startedYes: "It says the target started.",
    startedYesAfter: (s) => `It says the target started after ${s} seconds.`,
    startedNo: "It says the target did not start.",
    markedHeader: "The agent marked it",
    noReason: "The agent gave no reason",
    probesLead: "Probes the agent names: ",
    loggedLabel: "Helper log matches",
    loggedDetail:
      "In this copy of the project, a request in the helper log returned the indicated response for the attack request and not for its control request. This is not proof of impact, and it says nothing about production. " + AGENT_NOT_PROOF,
    notProof: AGENT_NOT_PROOF,
    unloggedTail: "The agent's own claim is shown beside it, and the agent can write any file in the run folder.",
    logWritable: "The log is a file the agent can write.",
    noteLead: "The agent's note: ",
    logHeading: "Requests in the helper log",
    logName: "helper log",
    logIntro: "What the helper wrote down about each request this finding names.",
    noFindingsTitle: "The agent reported no findings",
    noFindingsBody: "That says what the agent wrote. It does not say the target has no weakness: read the coverage matrix to see what was tested.",
    categoryTitle: "The test category, from the OWASP Web Security Testing Guide, as the agent filed it",
    techniquesTitle: "Filled in by Observer from its own tables. The agent does not write these ids.",
    indicatorWhen: (when) => `The agent says the attack response meets this condition and the control response does not: ${when}.`,
    noRepro: "The agent gave no reproduction steps.",
    noImpact: "The agent stated no impact.",
    noFix: "The agent suggested no fix.",
    rating: (l, i) => `Rating, as the agent judged it: likelihood ${l} x impact ${i}.`,
    basisHeader: "The agent's basis",
    statusSame: (subject, status) => `The agent states ${subject} as "${status}". The status is the agent's own claim.`,
    statusNone: (subject) => `The agent stated no status for ${subject}.`,
    legend: (ours) => `The text, the basis and the rating are what the agent wrote. ${ours} are Observer's.`,
    cvssApart: "This is a separate reading from the Band in the table, which is the agent's likelihood times impact. Neither changes the other.",
    quoted: "The agent quoted ",
    wroteLead: "The agent wrote",
    summaryLines: [
      "The agent wrote this, and Observer checked only its structure and the files it cites, not that the reasoning is right. Nothing reported is not a clearance, and this is not compliance evidence.",
    ],
    howChecked:
      "Observer checked the structure of the file, its closed word lists and the files the agent cited. It did not check that the reasoning is right, that a weakness can be exploited, or that nothing was missed.",
  },
  observer: {
    claims: false,
    tag: "",
    coverage: {
      tested_claimed: { label: "Tested", tone: "neutral", detail: "This run says it tested this category; no recorded request backs it." },
      tested_logged: { label: "Tested (logged request)", tone: "info", detail: "Observer sent requests for this category and recorded each one." },
      skipped: { label: "Skipped", tone: "warn", detail: "This run skipped this category and says why. Nothing was tested for it." },
      skipped_not_started: { label: "Skipped (app not reached)", tone: "warn", detail: "The app did not answer, so nothing was tested for this category." },
      not_applicable: { label: "Not applicable", tone: "neutral", detail: "This test does not apply to this category." },
      tool_unavailable: { label: "Not made", tone: "warn", detail: "This run could not make the requests for this category, so it was not tested." },
      missing: { label: "Not part of this test", tone: "neutral", detail: "This test makes the API access checks only, so nothing was checked for this category." },
    },
    countsVerb: "tested",
    staleTitle: "The result file changed after this check",
    summaryHeading: "About this run",
    noSummary: "This run wrote no summary.",
    limitsHeading: "What this test did not do",
    coverageLead: "Observer sent these requests itself and recorded each one. A row reads tested only for what the run recorded, and a check that came out with no mistake in the recorded answers is not a clearance.",
    notStartedTitle: "No request got an answer",
    notStartedBody: "Every category reads as skipped: nothing was checked, because the app did not answer at the address you gave.",
    startLead: "Start command: ",
    noStart: "Observer did not start the app: it was already running on this machine, at the address you gave. ",
    startedYes: "The app answered the run's requests.",
    startedYesAfter: (s) => `The app answered the run's requests after ${s} seconds.`,
    startedNo: "The app did not answer.",
    markedHeader: "",
    noReason: "No reason was recorded",
    probesLead: "Requests this row rests on: ",
    loggedLabel: "Request log matches",
    loggedDetail:
      "Observer sent the attack request and its control request itself, and its own request log shows the indicated response for the attack and not for the control. This is not proof of impact, and it says nothing about production. " + OBSERVER_NOT_PROOF,
    notProof: OBSERVER_NOT_PROOF,
    unloggedTail: "Observer's record of the request it sent is the only evidence this view has for it.",
    logWritable: "Observer wrote this log as it sent each request.",
    noteLead: "Observer's note: ",
    logHeading: "Requests Observer sent",
    logName: "request log",
    logIntro: "What Observer recorded about each request this finding names.",
    noFindingsTitle: "The run found no mistake",
    noFindingsBody: "That says what the run recorded. It does not say the app has no weakness: read the coverage matrix to see what was checked.",
    categoryTitle: "The test category, from the OWASP Web Security Testing Guide",
    techniquesTitle: "Filled in by Observer from its own tables.",
    indicatorWhen: (when) => `The attack response meets this condition and the control response does not: ${when}.`,
    noRepro: "This finding carries no reproduction steps.",
    noImpact: "This finding states no impact.",
    noFix: "This finding suggests no fix.",
    rating: (l, i) => `Rating the check gives this kind of mistake: likelihood ${l} x impact ${i}.`,
    basisHeader: "",
    statusSame: (subject, status) => `Observer states ${subject} as "${status}".`,
    statusNone: (subject) => `Observer stated no status for ${subject}.`,
    legend: (ours) => `Observer wrote the text and the rating from the requests it sent. ${ours} are Observer's too.`,
    cvssApart: "This is a separate reading from the Band in the table, which is the likelihood times impact the check gives this kind of mistake. Neither changes the other.",
    quoted: "Observer quoted ",
    wroteLead: "Observer wrote",
    summaryLines: [
      "Observer made this run itself, with no agent, and checked that its counts agree with its requests. A check with no mistake in the recorded answers is not a clearance, and this is not compliance evidence.",
    ],
    howChecked:
      "Observer made this run itself and checked that every check, every count and every finding agrees with the requests it recorded. It did not check anything the file does not list, or anything about a login form or GraphQL.",
  },
};

/** makerWords is the words of a maker; anything not one reads as the agent's. */
export function makerWords(m: Maker | undefined): MakerWords {
  return MAKER_WORDS[m ?? "agent"] ?? MAKER_WORDS.agent;
}
