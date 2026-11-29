/**
 * Pre-send token counting (AI gateway wave 2, lane W2-RUN, gap row J5; the
 * shared cases are `token_count` in `sdk/contract/ai-gateway-cases.json`).
 *
 * The AI gateway prices a reservation before the first byte of a call from an
 * estimate of its input tokens (`internal/aigateway/estimate.go`). These are
 * the same estimators, so an app can count before it sends and refuse a call
 * a run's token limit would refuse ({@link RunLimits.checkRequest}):
 *
 * - `bytes4`: the UTF-8 byte length over four, rounded down, at least 1 (the
 *   default, and what any unknown estimator name means);
 * - `script`: every code point weighed by its script class (tokentable.ts,
 *   generated from the contract), summed in double precision in text order,
 *   rounded up, at least 1. Dense scripts (CJK, Thai, Indic) and emoji count
 *   more than a quarter token per byte.
 *
 * The estimate is the gateway's worst case, not a provider's tokenizer count.
 */

import { TOKEN_CLASSES, TOKEN_RANGES } from "./tokentable.js";

export const ESTIMATOR_BYTES4 = "bytes4";
export const ESTIMATOR_SCRIPT = "script";

/** The estimator names (an unknown name counts as `bytes4`). */
export type TokenEstimator = "bytes4" | "script";

const OTHER = TOKEN_CLASSES.length - 1;
const RANGE_COUNT = TOKEN_RANGES.length / 3;

/** The tokens one code point counts for under `script`. */
function weight(cp: number): number {
  let lo = 0;
  let hi = RANGE_COUNT - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const first = TOKEN_RANGES[mid * 3];
    if (cp < first) hi = mid - 1;
    else if (cp > TOKEN_RANGES[mid * 3 + 1]) lo = mid + 1;
    else return TOKEN_CLASSES[TOKEN_RANGES[mid * 3 + 2]].perRune;
  }
  return TOKEN_CLASSES[OTHER].perRune;
}

function finish(sum: number): number {
  const n = Math.ceil(sum);
  return n < 1 ? 1 : n;
}

function bytes4(byteLength: number): number {
  const n = Math.floor(byteLength / 4);
  return n < 1 ? 1 : n;
}

/** The UTF-8 byte length of a string (a lone surrogate is sent as U+FFFD, three bytes). */
function utf8Length(text: string): number {
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length && (text.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

/**
 * The estimated input tokens of `text` under `estimator` (`bytes4` by
 * default; any name other than `script` is `bytes4`). Under `script` a lone
 * surrogate (a string that is not well-formed UTF-16) counts 1, as the
 * gateway counts an invalid UTF-8 byte.
 */
export function countTokens(text: string, estimator: TokenEstimator | string = ESTIMATOR_BYTES4): number {
  const s = typeof text === "string" ? text : String(text ?? "");
  if (estimator !== ESTIMATOR_SCRIPT) return bytes4(utf8Length(s));
  let sum = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdfff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (c <= 0xdbff && (next & 0xfc00) === 0xdc00) {
        sum += weight(((c - 0xd800) << 10) + (next - 0xdc00) + 0x10000);
        i++;
      } else {
        sum += 1; // a lone surrogate
      }
      continue;
    }
    sum += weight(c);
  }
  return finish(sum);
}

/**
 * One code point decoded from UTF-8 the way Go's `utf8.DecodeRune` decodes it:
 * `[codePoint, size]`, or `[-1, 1]` for an invalid byte (overlong forms,
 * surrogates, values past U+10FFFF and truncated sequences included).
 */
function decodeRune(b: Uint8Array, i: number): [number, number] {
  const b0 = b[i];
  if (b0 < 0x80) return [b0, 1];
  let size: number;
  let lo = 0x80;
  let hi = 0xbf;
  if (b0 >= 0xc2 && b0 <= 0xdf) size = 2;
  else if (b0 >= 0xe0 && b0 <= 0xef) {
    size = 3;
    if (b0 === 0xe0) lo = 0xa0;
    else if (b0 === 0xed) hi = 0x9f;
  } else if (b0 >= 0xf0 && b0 <= 0xf4) {
    size = 4;
    if (b0 === 0xf0) lo = 0x90;
    else if (b0 === 0xf4) hi = 0x8f;
  } else return [-1, 1];
  if (i + size > b.length) return [-1, 1];
  const b1 = b[i + 1];
  if (b1 < lo || b1 > hi) return [-1, 1];
  for (let k = 2; k < size; k++) {
    const x = b[i + k];
    if (x < 0x80 || x > 0xbf) return [-1, 1];
  }
  if (size === 2) return [((b0 & 0x1f) << 6) | (b1 & 0x3f), 2];
  if (size === 3) return [((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b[i + 2] & 0x3f), 3];
  return [((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b[i + 2] & 0x3f) << 6) | (b[i + 3] & 0x3f), 4];
}

/**
 * The estimated input tokens of a request body, counted from its bytes
 * exactly as the gateway counts them: `bytes4` is the byte length over four
 * (at least 1); under `script` an invalid UTF-8 byte counts 1. A string body
 * is counted as its UTF-8 encoding.
 */
export function countBodyTokens(body: Uint8Array | ArrayBuffer | string, estimator: TokenEstimator | string = ESTIMATOR_BYTES4): number {
  if (typeof body === "string") return countTokens(body, estimator);
  const b = body instanceof Uint8Array ? body : new Uint8Array(body);
  if (estimator !== ESTIMATOR_SCRIPT) return bytes4(b.length);
  let sum = 0;
  for (let i = 0; i < b.length; ) {
    const [cp, size] = decodeRune(b, i);
    i += size;
    sum += cp < 0 ? 1 : weight(cp);
  }
  return finish(sum);
}
