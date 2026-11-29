/**
 * setup's output: plain lines for people, or (`--json`) one JSON object per
 * phase on stdout for agents, with the people's lines on stderr.
 *
 * Secrecy (plan 3.5, ledger SDKQS-4): the key, its secret half, the device
 * code, the redeem secret and the key grant are registered here as soon as
 * setup holds them, and every byte setup writes passes through `redact()`.
 * The phases never put them in a message in the first place; the reporter
 * counts any it had to take out (`redactions`), and the contract test
 * asserts that count stays 0 as well as that no output carries them.
 *
 * A line for people that is longer than the terminal is folded on spaces
 * (`foldText`), after the guard, so a console never breaks it inside a word
 * (AA-14); a JSON line, or a line to a pipe or a file, is written whole.
 */

export interface Sink {
  write(s: string): void;
  /** The terminal's width in columns; absent or 0 when the sink is not a terminal (nothing is folded). */
  readonly columns?: number;
}

export const REDACTED = "[redacted]";

/** A line indented this much (the init line, the start command) is a command a person copies: never folded. */
export const COMMAND_INDENT = 4;
/** Folded lines after the first are indented this much more than the first. */
export const CONTINUATION = "  ";
/** Narrower than this, folding helps no one: lines are written whole. */
export const MIN_FOLD_WIDTH = 20;

/**
 * `text` folded to `width` columns at spaces only: a word, a path or an
 * address is never split (one longer than `width` keeps a line of its own)
 * and a hyphen is not a break. Each line of `text` is folded on its own; a
 * line indented COMMAND_INDENT spaces or more is left whole. `width` below
 * MIN_FOLD_WIDTH (0: not a terminal): unchanged. Pure.
 */
export function foldText(text: string, width: number): string {
  if (!(width >= MIN_FOLD_WIDTH)) return text;
  return text
    .split("\n")
    .map((line) => {
      const lead = /^ */.exec(line)![0];
      if (line.length <= width || lead.length >= COMMAND_INDENT) return line;
      const rest = lead + CONTINUATION;
      const out: string[] = [];
      let cur = "";
      // Words with the run of spaces before each; a run is dropped where the line breaks.
      for (const m of line.slice(lead.length).matchAll(/( *)([^ ]+)/g)) {
        const [, gap, word] = m;
        if (!cur) cur = (out.length ? rest : lead) + word;
        else if (cur.length + gap.length + word.length <= width) cur += gap + word;
        else {
          out.push(cur);
          cur = rest + word;
        }
      }
      if (cur) out.push(cur);
      return out.join("\n");
    })
    .join("\n");
}

/** The columns a line may fill on `sink`: its terminal's width less one (a line that fills the last column makes some consoles, the Windows one among them, add an empty line), or 0. */
export function foldWidth(sink: Sink): number {
  const c = sink.columns ?? 0;
  return c > 0 ? c - 1 : 0;
}

export class Reporter {
  /** How many times a secret had to be taken out of a line (0 when the phases behaved). */
  redactions = 0;
  private readonly secrets = new Set<string>();

  constructor(
    readonly json: boolean,
    private readonly stdout: Sink,
    private readonly stderr: Sink,
  ) {}

  /** Register a value that must never be written (its secret half too, for a `<id>.<secret>` key). */
  secret(v: string): void {
    if (!v || v.length < 8) return;
    this.secrets.add(v);
    const dot = v.indexOf(".");
    if (dot > 0 && v.length - dot - 1 >= 8) this.secrets.add(v.slice(dot + 1));
  }

  /** The text with every registered secret replaced. */
  redact(text: string): string {
    let out = text;
    for (const s of [...this.secrets].sort((a, b) => b.length - a.length)) {
      if (out.includes(s)) {
        this.redactions += 1;
        out = out.split(s).join(REDACTED);
      }
    }
    return out;
  }

  /** A line for people (stdout; stderr under --json), folded to the terminal after the guard. */
  say(line = ""): void {
    const sink = this.json ? this.stderr : this.stdout;
    sink.write(foldText(this.redact(line), foldWidth(sink)) + "\n");
  }

  /** A warning for people (stderr); `fold` false writes it as it is (a stack trace). */
  warn(line: string, fold = true): void {
    const text = this.redact(line);
    this.stderr.write((fold ? foldText(text, foldWidth(this.stderr)) : text) + "\n");
  }

  /** One phase's object (stdout under --json; nothing otherwise). */
  event(phase: string, fields: Record<string, unknown> = {}): void {
    if (!this.json) return;
    this.stdout.write(this.redact(JSON.stringify({ phase, ...fields })) + "\n");
  }
}
