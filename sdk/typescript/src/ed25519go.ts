// Ed25519 verification with exactly Go's crypto/ed25519.Verify outcomes
// (finding L2; the ed25519-* cases of sdk/contract/policy-verify-cases.json).
//
// The SDK used node:crypto, which follows the OpenSSL that Node links. That
// gave Go's answers on Node 20 and 22, but Node 24's build refuses keys Go
// accepts (non-canonical y, x = 0 written with the sign bit set, small order)
// and a small-order R that Go accepts when the equation holds. The policy
// verdict must not depend on the Node build, so every verification runs
// through this pure verifier, on every Node version the package supports.
//
// The rules, Go's: the key decodes as Go's edwards25519 Point.SetBytes does
// (y from the low 255 bits reduced mod p, x = 0 stays 0 whatever the sign bit;
// small order is not checked, the pin is what trusts a key); S must be below
// the group order L; and R is compared byte for byte with the canonical
// encoding of [S]B - [k]A, so a non-canonical R, or a small-order R that is
// not that point, never verifies. Verification only, on public data: constant
// time is not needed. Java's Ed25519Go and Python's pure verifier follow the
// same rules.
import { createHash } from "node:crypto";

type Point = [bigint, bigint, bigint, bigint]; // extended coordinates X, Y, Z, T

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

function mod(a: bigint): bigint {
  const r = a % P;
  return r < 0n ? r + P : r;
}

function pow(b: bigint, e: bigint): bigint {
  let r = 1n;
  b = mod(b);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return r;
}

const inv = (a: bigint): bigint => pow(a, P - 2n);
const D = mod(-121665n * inv(121666n));
const SQRT_M1 = pow(2n, (P - 1n) >> 2n);
const IDENTITY: Point = [0n, 1n, 1n, 0n];

/** Little-endian bytes to an unsigned integer. */
function le(b: Uint8Array): bigint {
  let x = 0n;
  for (let i = b.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(b[i]);
  return x;
}

/** An integer below 2^256 to 32 little-endian bytes. */
function le32(x: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function add(a: Point, b: Point): Point {
  const aa = mod((a[1] - a[0]) * (b[1] - b[0]));
  const bb = mod((a[1] + a[0]) * (b[1] + b[0]));
  const cc = mod(2n * a[3] * b[3] * D);
  const dd = mod(2n * a[2] * b[2]);
  const e = bb - aa;
  const f = dd - cc;
  const g = dd + cc;
  const h = bb + aa;
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function mul(s: bigint, p: Point): Point {
  let q = IDENTITY;
  for (let i = s.toString(2).length - 1; i >= 0; i--) {
    q = add(q, q);
    if ((s >> BigInt(i)) & 1n) q = add(q, p);
  }
  return q;
}

/** Go's Point.SetBytes: y from the low 255 bits reduced mod p, x the
 *  non-negative root negated when the sign bit is set (x = 0 stays 0); null
 *  when no x exists. */
function decode(s: Uint8Array): Point | null {
  if (s.length !== 32) return null;
  const sign = (s[31] & 0x80) !== 0;
  const c = Uint8Array.from(s);
  c[31] &= 0x7f;
  const y = mod(le(c));
  const yy = (y * y) % P;
  const x2 = mod((yy - 1n) * inv(mod(D * yy + 1n)));
  let x = pow(x2, (P + 3n) >> 3n);
  if (mod(x * x - x2) !== 0n) x = (x * SQRT_M1) % P;
  if (mod(x * x - x2) !== 0n) return null;
  if (x & 1n) x = P - x;
  if (sign) x = mod(P - x);
  return [x, y, 1n, (x * y) % P];
}

/** The canonical encoding of p. */
function encode(p: Point): Uint8Array {
  const zi = inv(p[2]);
  const x = (p[0] * zi) % P;
  const out = le32((p[1] * zi) % P);
  if (x & 1n) out[31] |= 0x80;
  return out;
}

const B = decode(le32(mod(4n * inv(5n)))) as Point;

/** Go's crypto/ed25519.Verify(pub, msg, sig). */
export function ed25519VerifyGo(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  if (pub.length !== 32 || sig.length !== 64 || (sig[63] & 0xe0) !== 0) return false;
  const a = decode(pub);
  if (!a) return false;
  const s = le(sig.subarray(32, 64));
  if (s >= L) return false;
  const k = le(createHash("sha512").update(sig.subarray(0, 32)).update(pub).update(msg).digest()) % L;
  const negA: Point = [mod(-a[0]), a[1], a[2], mod(-a[3])];
  const r = encode(add(mul(s, B), mul(k, negA)));
  for (let i = 0; i < 32; i++) if (r[i] !== sig[i]) return false;
  return true;
}
