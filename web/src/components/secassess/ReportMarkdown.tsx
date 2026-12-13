import { Fragment, type ReactNode } from "react";

// ReportMarkdown shows an assessment report (report.md) as formatted text:
// headings, paragraphs, lists, tables, code, emphasis and links. It is a small
// renderer written for exactly those blocks, because the report is what an
// agent wrote and so it is data, not markup:
//
//   - It builds React elements only. Nothing is ever turned into HTML from a
//     string, so a tag typed in the report (a script, an image, an iframe) is
//     shown as the characters it is made of.
//   - A link is a real link only for http, https and mailto, and opens in a
//     new tab without a referrer. Any other address (a script address, a data
//     address, a relative path) leaves the words of the link and no link.
//   - An image is never loaded: its description is shown instead, so opening a
//     report makes no request to anywhere.
//   - The text is rendered as it was received. The server hides recognised
//     secrets before the text leaves it (the dialog says how many places), so
//     what is rendered here is already the hidden-secrets text.
//   - A budget of work bounds the inline reading, so a report written to be
//     slow to read stays quick; past the budget the rest is plain text.

/** Align is the column alignment a table row's delimiter line asks for. */
export type Align = "left" | "center" | "right" | null;

/** Block is one block of a report, as read from its lines. */
export type Block =
  | { kind: "heading"; level: 1 | 2 | 3 | 4 | 5 | 6; text: string }
  | { kind: "para"; text: string }
  | { kind: "code"; text: string }
  | { kind: "list"; ordered: boolean; start: number; items: Block[][] }
  | { kind: "quote"; blocks: Block[] }
  | { kind: "table"; head: string[]; align: Align[]; rows: string[][] }
  | { kind: "rule" };

/** The deepest a list or a quote may nest before its text is shown as one paragraph. */
const MAX_DEPTH = 6;
/** The deepest inline marks (emphasis in a link in emphasis) before the rest is plain text. */
const MAX_INLINE_DEPTH = 6;
/** The steps of scanning one report may spend on inline marks. */
const INLINE_BUDGET = 2_000_000;
/** Above this many characters the report is shown as plain text, as it always was. */
export const MAX_FORMATTED_CHARS = 400_000;

const FENCE = /^ {0,3}(`{3,}|~{3,})([^`]*)$/;
const HEADING = /^ {0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$/;
const RULE = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
const QUOTE = /^ {0,3}> ?/;
const LIST = /^( *)([-*+]|\d{1,9}[.)])([ \t]+|$)(.*)$/;
const DELIM_CELL = /^:?-+:?$/;

/** isBlank is true for an empty or white-space-only line. */
function isBlank(line: string): boolean {
  return line.trim() === "";
}

/** indentOf is the count of leading spaces of a line (tabs were widened when the lines were split). */
function indentOf(line: string): number {
  let n = 0;
  while (n < line.length && line[n] === " ") n++;
  return n;
}

/** softLine is a paragraph line without its white space, keeping two trailing spaces, which mean a line break. */
function softLine(line: string): string {
  return line.trim() + (/ {2,}$/.test(line) ? "  " : "");
}

/** splitRow splits one table line into its cells: on a bar that is not escaped, with the outer bars dropped. */
export function splitRow(line: string): string[] {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
  const cells: string[] = [];
  let cur = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\" && s[i + 1] === "|") {
      cur += "|";
      i++;
    } else if (c === "|") {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += c;
    }
  }
  cells.push(cur.trim());
  return cells;
}

/** delimiterAligns reads a table's delimiter line (`| --- | :-: |`) into one alignment per column, or null when the line is not one. */
function delimiterAligns(line: string): Align[] | null {
  if (!line.includes("-") || !/^[ \t|:-]+$/.test(line)) return null;
  const cells = splitRow(line);
  const aligns: Align[] = [];
  for (const cell of cells) {
    if (!DELIM_CELL.test(cell)) return null;
    const l = cell.startsWith(":");
    const r = cell.endsWith(":");
    aligns.push(l && r ? "center" : r ? "right" : l ? "left" : null);
  }
  return aligns;
}

/** isTableStart is true when lines[i] is a header row and lines[i+1] a delimiter line with the same count of columns. */
function isTableStart(lines: string[], i: number): boolean {
  if (i + 1 >= lines.length || !lines[i].includes("|")) return false;
  const aligns = delimiterAligns(lines[i + 1]);
  return aligns !== null && aligns.length === splitRow(lines[i]).length;
}

/** belongsToItem is true when a line sits under a list item: indented to its text, or a list of the other kind (bullets under a numbered item) indented past its marker. */
function belongsToItem(line: string, markerIndent: number, offset: number, ordered: boolean): boolean {
  const indent = indentOf(line);
  if (indent >= offset) return true;
  const m = LIST.exec(line);
  return m !== null && indent > markerIndent && /\d/.test(m[2]) !== ordered && !RULE.test(line);
}

/** startsBlock is true when a line begins a block of its own, so a paragraph before it ends. */
function startsBlock(lines: string[], i: number): boolean {
  const line = lines[i];
  if (FENCE.test(line) || HEADING.test(line) || RULE.test(line) || QUOTE.test(line)) return true;
  const m = LIST.exec(line);
  // A bullet, or a numbered item that starts at 1, may interrupt a paragraph, and only when it has words.
  if (m && m[4].trim() !== "" && (!/\d/.test(m[2]) || /^1[.)]$/.test(m[2]))) return true;
  return isTableStart(lines, i);
}

/** parseBlocks reads lines into blocks. It never throws and never reads past `lines`. */
export function parseBlocks(lines: string[], depth = 0): Block[] {
  const blocks: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (isBlank(line)) {
      i++;
      continue;
    }
    // A fenced block of code runs to the closing fence, or to the end when there is none.
    const fence = FENCE.exec(line);
    if (fence) {
      const mark = fence[1];
      const open = indentOf(line);
      const body: string[] = [];
      i++;
      while (i < lines.length) {
        const t = lines[i].trim();
        if (indentOf(lines[i]) < 4 && t.length >= mark.length && t[0] === mark[0] && t.split("").every((ch) => ch === mark[0])) {
          i++;
          break;
        }
        body.push(lines[i].slice(Math.min(open, indentOf(lines[i]))));
        i++;
      }
      blocks.push({ kind: "code", text: body.join("\n") });
      continue;
    }
    const heading = HEADING.exec(line);
    if (heading) {
      const text = (heading[2] ?? "").replace(/[ \t]+#+$/, "").replace(/^#+$/, "");
      blocks.push({ kind: "heading", level: heading[1].length as 1 | 2 | 3 | 4 | 5 | 6, text });
      i++;
      continue;
    }
    if (RULE.test(line)) {
      blocks.push({ kind: "rule" });
      i++;
      continue;
    }
    if (QUOTE.test(line)) {
      const inner: string[] = [];
      while (i < lines.length && QUOTE.test(lines[i])) {
        inner.push(lines[i].replace(QUOTE, ""));
        i++;
      }
      blocks.push(depth >= MAX_DEPTH ? { kind: "para", text: inner.join("\n") } : { kind: "quote", blocks: parseBlocks(inner, depth + 1) });
      continue;
    }
    if (isTableStart(lines, i)) {
      const head = splitRow(line);
      const align = delimiterAligns(lines[i + 1]) ?? [];
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && !isBlank(lines[i]) && !FENCE.test(lines[i]) && !HEADING.test(lines[i]) && !QUOTE.test(lines[i])) {
        const cells = splitRow(lines[i]);
        while (cells.length < head.length) cells.push("");
        rows.push(cells.slice(0, head.length));
        i++;
      }
      blocks.push({ kind: "table", head, align, rows });
      continue;
    }
    const first = LIST.exec(line);
    if (first && !RULE.test(line)) {
      const ordered = /\d/.test(first[2]);
      const start = ordered ? Number.parseInt(first[2], 10) : 1;
      const items: Block[][] = [];
      while (i < lines.length) {
        const m = LIST.exec(lines[i]);
        if (!m || RULE.test(lines[i]) || /\d/.test(m[2]) !== ordered) break;
        // The item's text begins after the marker and up to four spaces; five or more spaces mean code, so one is the marker's own.
        const gap = m[3].length > 4 || m[4] === "" ? 1 : m[3].length;
        const offset = m[1].length + m[2].length + gap;
        const body: string[] = [m[4]];
        i++;
        while (i < lines.length) {
          const next = lines[i];
          if (isBlank(next)) {
            // A blank line stays in the item only when the next line that has words is indented under it.
            let j = i + 1;
            while (j < lines.length && isBlank(lines[j])) j++;
            if (j < lines.length && belongsToItem(lines[j], m[1].length, offset, ordered)) {
              for (; i < j; i++) body.push("");
              continue;
            }
            break;
          }
          if (belongsToItem(next, m[1].length, offset, ordered)) {
            body.push(next.slice(Math.min(indentOf(next), offset)));
            i++;
            continue;
          }
          // A line under the item with no indent carries on its words unless it begins something of its own.
          if (!isBlank(body[body.length - 1]) && !startsBlock(lines, i) && !LIST.test(next)) {
            body.push(next.trim());
            i++;
            continue;
          }
          break;
        }
        items.push(depth >= MAX_DEPTH ? [{ kind: "para", text: body.join("\n") }] : parseBlocks(body, depth + 1));
        // The next item must be a marker line that is not indented under this one.
        if (i < lines.length && isBlank(lines[i])) {
          let j = i;
          while (j < lines.length && isBlank(lines[j])) j++;
          if (j < lines.length && LIST.test(lines[j]) && indentOf(lines[j]) < offset) i = j;
        }
      }
      blocks.push({ kind: "list", ordered, start, items });
      continue;
    }
    // A paragraph runs until a blank line or a block of another kind.
    const para: string[] = [softLine(line)];
    i++;
    while (i < lines.length && !isBlank(lines[i]) && !startsBlock(lines, i)) {
      para.push(softLine(lines[i]));
      i++;
    }
    blocks.push({ kind: "para", text: para.join("\n").replace(/ +$/, "") });
  }
  return blocks;
}

/** parseReport reads the whole text of a report into blocks. */
export function parseReport(text: string): Block[] {
  const lines = text
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((l) => l.replace(/^[ \t]+/, (w) => w.replace(/\t/g, "    ")));
  return parseBlocks(lines);
}

// ---- inline marks ----------------------------------------------------------

type Ctx = { budget: number };

const ESCAPABLE = "\\`*_{}[]()#+-.!|~<>\"'&";
const AUTOLINK = /<((?:https?:\/\/|mailto:)[^\s<>]*)>/y;
const BARE_URL = /https?:\/\/[^\s<>]+/y;

/** safeHref returns an address a link may point to (http, https or mailto, with no white space or control characters in it), or null. */
export function safeHref(dest: string): string | null {
  const d = dest.trim();
  // eslint-disable-next-line no-control-regex
  if (d === "" || /[\u0000-\u0020\u007f-\u009f]/.test(d)) return null;
  return /^https?:\/\/[^/?#]/i.test(d) || /^mailto:[^\s]/i.test(d) ? d : null;
}

function countRun(s: string, i: number, ch: string): number {
  let n = 0;
  while (s[i + n] === ch) n++;
  return n;
}

/** findBacktickClose returns where a run of exactly `run` backticks next begins at or after `from`, or -1. */
function findBacktickClose(s: string, from: number, run: number, ctx: Ctx): number {
  let j = from;
  while (j < s.length) {
    if (ctx.budget-- <= 0) return -1;
    if (s[j] === "`") {
      const n = countRun(s, j, "`");
      if (n === run) return j;
      j += n;
    } else {
      j++;
    }
  }
  return -1;
}

const isWordChar = (c: string | undefined): boolean => c !== undefined && /[\p{L}\p{N}]/u.test(c);
const isSpace = (c: string | undefined): boolean => c === undefined || /\s/.test(c);

type LinkParts = { label: string; dest: string; end: number };

/** parseLink reads `[label](address "title")` that begins at src[i] === "[", or returns null. */
function parseLink(src: string, i: number, ctx: Ctx): LinkParts | null {
  let j = i + 1;
  let d = 1;
  while (j < src.length) {
    if (ctx.budget-- <= 0) return null;
    const ch = src[j];
    if (ch === "\\") {
      j += 2;
      continue;
    }
    if (ch === "`") {
      const run = countRun(src, j, "`");
      const close = findBacktickClose(src, j + run, run, ctx);
      j = close < 0 ? j + run : close + run;
      continue;
    }
    if (ch === "[") d++;
    else if (ch === "]" && --d === 0) break;
    j++;
  }
  if (d !== 0 || j >= src.length || src[j + 1] !== "(") return null;
  let k = j + 2;
  while (src[k] === " " || src[k] === "\n") k++;
  let dest = "";
  if (src[k] === "<") {
    const end = src.indexOf(">", k);
    if (end < 0 || src.slice(k, end).includes("\n")) return null;
    dest = src.slice(k + 1, end);
    k = end + 1;
  } else {
    const begin = k;
    let pd = 0;
    while (k < src.length) {
      if (ctx.budget-- <= 0) return null;
      const ch = src[k];
      if (ch === "\\") {
        k += 2;
        continue;
      }
      if (ch === " " || ch === "\n" || ch === "\t") break;
      if (ch === "(") pd++;
      else if (ch === ")") {
        if (pd === 0) break;
        pd--;
      }
      k++;
    }
    dest = src.slice(begin, k);
  }
  while (src[k] === " " || src[k] === "\n") k++;
  const q = src[k];
  if (q === '"' || q === "'" || q === "(") {
    const closeQ = q === "(" ? ")" : q;
    const end = src.indexOf(closeQ, k + 1);
    if (end < 0) return null;
    k = end + 1;
    while (src[k] === " " || src[k] === "\n") k++;
  }
  if (src[k] !== ")") return null;
  return { label: src.slice(i + 1, j), dest: dest.replace(/\\([!-/:-@[-`{-~])/g, "$1"), end: k + 1 };
}

type Emph = { inner: string; end: number };

/** findEmphasis looks for the closing mark of an `n`-long run of `c` that opens at src[i]; null when there is none. */
function findEmphasis(src: string, i: number, c: string, n: number, ctx: Ctx): Emph | null {
  const after = src[i + n];
  if (isSpace(after)) return null;
  if (c === "_" && isWordChar(src[i - 1])) return null;
  let j = i + n;
  while (j < src.length) {
    if (ctx.budget-- <= 0) return null;
    const ch = src[j];
    if (ch === "\\") {
      j += 2;
      continue;
    }
    if (ch === "`") {
      const run = countRun(src, j, "`");
      const close = findBacktickClose(src, j + run, run, ctx);
      j = close < 0 ? j + run : close + run;
      continue;
    }
    if (ch !== c) {
      j++;
      continue;
    }
    const run = countRun(src, j, c);
    let at = -1;
    if (n === 1) at = run === 1 ? j : run >= 3 ? j + run - 1 : -1;
    else if (run >= n) at = j + run - n;
    if (at > i + n && !isSpace(src[at - 1]) && !(c === "_" && isWordChar(src[at + n]))) return { inner: src.slice(i + n, at), end: at + n };
    j += run;
  }
  return null;
}

const LINK_CLASS = "break-words text-accent underline underline-offset-2 hover:text-accent-strong";
const CODE_CLASS = "rounded-1 border border-line-2 bg-bg-2 px-1 py-px font-mono text-[11.5px] text-fg-1";

/** renderInline turns the text of one paragraph, heading or cell into elements. */
function renderInline(src: string, ctx: Ctx, depth: number, inLink: boolean): ReactNode[] {
  if (depth > MAX_INLINE_DEPTH || ctx.budget <= 0) return [src];
  const out: ReactNode[] = [];
  let buf = "";
  let key = 0;
  const flush = () => {
    if (buf !== "") {
      out.push(buf);
      buf = "";
    }
  };
  const anchor = (href: string, kids: ReactNode[]) => (
    <a key={key++} href={href} target="_blank" rel="noopener noreferrer nofollow" referrerPolicy="no-referrer" title={href} className={LINK_CLASS}>
      {kids}
    </a>
  );
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === "\\" && src[i + 1] === "\n") {
      flush();
      out.push(<br key={key++} />);
      i += 2;
      continue;
    }
    if (c === "\\" && i + 1 < src.length && ESCAPABLE.includes(src[i + 1])) {
      buf += src[i + 1];
      i += 2;
      continue;
    }
    if (c === "\n") {
      if (/ {2,}$/.test(buf)) {
        buf = buf.replace(/ +$/, "");
        flush();
        out.push(<br key={key++} />);
      } else {
        buf = buf.replace(/ +$/, "") + " ";
      }
      i++;
      continue;
    }
    if (c === "`") {
      const run = countRun(src, i, "`");
      const close = findBacktickClose(src, i + run, run, ctx);
      if (close < 0) {
        buf += "`".repeat(run);
        i += run;
        continue;
      }
      let code = src.slice(i + run, close).replace(/\n/g, " ");
      if (code.length > 2 && code.startsWith(" ") && code.endsWith(" ") && code.trim() !== "") code = code.slice(1, -1);
      flush();
      out.push(
        <code key={key++} className={CODE_CLASS}>
          {code}
        </code>,
      );
      i = close + run;
      continue;
    }
    if (c === "!" && src[i + 1] === "[") {
      // An image is never loaded: its description is shown in its place.
      const img = parseLink(src, i + 1, ctx);
      if (img) {
        buf += img.label;
        i = img.end;
        continue;
      }
    }
    if (c === "[" && !inLink) {
      const link = parseLink(src, i, ctx);
      if (link) {
        flush();
        const kids = renderInline(link.label, ctx, depth + 1, true);
        const href = safeHref(link.dest);
        out.push(href ? anchor(href, kids) : <Fragment key={key++}>{kids}</Fragment>);
        i = link.end;
        continue;
      }
    }
    if (c === "<" && !inLink) {
      AUTOLINK.lastIndex = i;
      const m = AUTOLINK.exec(src);
      const href = m ? safeHref(m[1]) : null;
      if (m && href) {
        flush();
        out.push(anchor(href, [m[1]]));
        i += m[0].length;
        continue;
      }
    }
    if (c === "h" && !inLink && !isWordChar(src[i - 1])) {
      BARE_URL.lastIndex = i;
      const m = BARE_URL.exec(src);
      if (m) {
        // Trailing punctuation belongs to the sentence, and a closing bracket only when it has no opening one in the address.
        let url = m[0];
        for (;;) {
          const last = url.charAt(url.length - 1);
          const open = last === ")" ? "(" : last === "]" ? "[" : "";
          if (/[.,;:!?'"*_~]/.test(last) || (open !== "" && url.split(last).length > url.split(open).length)) url = url.slice(0, -1);
          else break;
        }
        const href = safeHref(url);
        if (href) {
          flush();
          out.push(anchor(href, [url]));
          i += url.length;
          continue;
        }
      }
    }
    if (c === "*" || c === "_" || c === "~") {
      const run = countRun(src, i, c);
      if (run <= 3) {
        const sizes = c === "~" ? (run >= 2 ? [2] : []) : run === 3 ? [3, 2, 1] : run === 2 ? [2, 1] : [1];
        let done = false;
        for (const n of sizes) {
          const e = findEmphasis(src, i, c, n, ctx);
          if (!e) continue;
          flush();
          const kids = renderInline(e.inner, ctx, depth + 1, inLink);
          if (c === "~") out.push(<del key={key++}>{kids}</del>);
          else if (n === 3)
            out.push(
              <em key={key++}>
                <strong>{kids}</strong>
              </em>,
            );
          else if (n === 2) out.push(<strong key={key++}>{kids}</strong>);
          else out.push(<em key={key++}>{kids}</em>);
          i = e.end;
          done = true;
          break;
        }
        if (done) continue;
      }
      buf += c.repeat(run);
      i += run;
      continue;
    }
    buf += c;
    i++;
  }
  flush();
  return out;
}

// ---- elements --------------------------------------------------------------

const HEADING_CLASS: Record<number, string> = {
  1: "m-0 border-b border-line-2 pb-1 text-[16px] font-semibold leading-snug text-fg-1",
  2: "m-0 pt-2 text-[14.5px] font-semibold leading-snug text-fg-1",
  3: "m-0 pt-1 text-[13.5px] font-semibold leading-snug text-fg-1",
  4: "m-0 text-[12.5px] font-semibold leading-snug text-fg-1",
  5: "m-0 text-[12.5px] font-semibold leading-snug text-fg-2",
  6: "m-0 text-[12px] font-semibold leading-snug text-fg-3",
};

const ALIGN_CLASS: Record<string, string> = { left: "text-left", center: "text-center", right: "text-right" };

function renderBlocks(blocks: Block[], ctx: Ctx): ReactNode[] {
  return blocks.map((b, idx) => {
    switch (b.kind) {
      case "heading": {
        const Tag = `h${b.level}` as "h1" | "h2" | "h3" | "h4" | "h5" | "h6";
        return (
          <Tag key={idx} className={HEADING_CLASS[b.level]}>
            {renderInline(b.text, ctx, 0, false)}
          </Tag>
        );
      }
      case "para":
        return (
          <p key={idx} className="m-0 text-[12.5px] leading-relaxed text-fg-1">
            {renderInline(b.text, ctx, 0, false)}
          </p>
        );
      case "code":
        return (
          <pre key={idx} className="m-0 overflow-x-auto rounded-2 border border-line-2 bg-bg-2 p-3 font-mono text-[11.5px] leading-relaxed text-fg-1">
            <code>{b.text}</code>
          </pre>
        );
      case "rule":
        return <hr key={idx} className="m-0 border-0 border-t border-line-2" />;
      case "quote":
        return (
          <blockquote key={idx} className="m-0 space-y-2 border-l-2 border-line-3 pl-3 text-fg-2">
            {renderBlocks(b.blocks, ctx)}
          </blockquote>
        );
      case "list": {
        // An item of one paragraph is its words; an item with more (a nested list, code) keeps its blocks.
        const items = b.items.map((item, k) => (
          <li key={k} className="space-y-1 pl-0.5 marker:text-fg-3">
            {item.length === 1 && item[0].kind === "para" ? renderInline(item[0].text, ctx, 0, false) : renderBlocks(item, ctx)}
          </li>
        ));
        return b.ordered ? (
          <ol key={idx} start={b.start} className="m-0 list-decimal space-y-1 pl-5 text-[12.5px] leading-relaxed text-fg-1">
            {items}
          </ol>
        ) : (
          <ul key={idx} className="m-0 list-disc space-y-1 pl-5 text-[12.5px] leading-relaxed text-fg-1">
            {items}
          </ul>
        );
      }
      case "table":
        return (
          <div key={idx} className="overflow-x-auto" data-testid="assess-report-table">
            <table className="w-full border-collapse text-[12px] leading-snug">
              <thead>
                <tr>
                  {b.head.map((cell, c) => (
                    <th key={c} className={`border border-line-2 bg-bg-2 px-2.5 py-1.5 align-top font-semibold text-fg-1 ${ALIGN_CLASS[b.align[c] ?? "left"]}`}>
                      {renderInline(cell, ctx, 0, false)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {b.rows.map((row, r) => (
                  <tr key={r}>
                    {row.map((cell, c) => (
                      <td key={c} className={`border border-line-2 px-2.5 py-1.5 align-top text-fg-1 ${ALIGN_CLASS[b.align[c] ?? "left"]}`}>
                        {renderInline(cell, ctx, 0, false)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
    }
  });
}

/** ReportMarkdown is the report as formatted text inside a box that scrolls. A report past MAX_FORMATTED_CHARS is shown as plain text instead. */
export function ReportMarkdown({ text, testId = "assess-report-text" }: { text: string; testId?: string }) {
  if (text.length > MAX_FORMATTED_CHARS) {
    return (
      <pre
        className="m-0 max-h-[60vh] overflow-auto whitespace-pre-wrap break-words rounded-2 border border-line-2 bg-bg-2 p-3 font-mono text-[11.5px] leading-relaxed text-fg-1"
        data-testid={testId}
      >
        {text}
      </pre>
    );
  }
  const ctx: Ctx = { budget: INLINE_BUDGET };
  return (
    <div className="max-h-[60vh] space-y-3 overflow-auto break-words rounded-2 border border-line-2 bg-bg-1 p-4" data-testid={testId} data-format="markdown">
      {renderBlocks(parseReport(text), ctx)}
    </div>
  );
}
