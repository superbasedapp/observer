package app.superbased.sdk;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Ed25519 verification with exactly Go's {@code crypto/ed25519.Verify}
 * outcomes (finding L2; the {@code ed25519-*} cases of
 * sdk/contract/policy-verify-cases.json).
 *
 * <p>The JDK's Ed25519 agrees with Go except on a public key whose encoding
 * Go decodes and the JDK refuses: a non-canonical y (y at or above p) and x =
 * 0 with the sign bit set. {@link Seam#ed25519Verify} uses this class for
 * those keys and the JDK otherwise. The rules: the key decodes as Go's
 * edwards25519 {@code Point.SetBytes} does (y reduced mod p; small order is
 * not checked, the pin trusts the key), S must be below the group order L,
 * and R is compared byte for byte with the canonical encoding of
 * {@code [S]B - [k]A}, so a non-canonical R or a small-order R that is not
 * that point never verifies. Verification only, on public data: no constant
 * time is needed.
 */
final class Ed25519Go {
  private Ed25519Go() {}

  private static final BigInteger P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));
  private static final BigInteger L =
      BigInteger.TWO.pow(252).add(new BigInteger("27742317777372353535851937790883648493"));
  private static final BigInteger D =
      BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P);
  private static final BigInteger SQRT_M1 = BigInteger.TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);
  private static final BigInteger[] IDENTITY = {BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO};
  private static final BigInteger[] B =
      decode(le32(BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P)));

  /** Little-endian bytes to an unsigned integer. */
  private static BigInteger le(byte[] b, int from, int to) {
    byte[] r = new byte[to - from];
    for (int i = from; i < to; i++) {
      r[to - 1 - i] = b[i];
    }
    return new BigInteger(1, r);
  }

  /** An integer below 2^256 to 32 little-endian bytes. */
  private static byte[] le32(BigInteger x) {
    byte[] be = x.toByteArray();
    byte[] out = new byte[32];
    for (int i = 0; i < be.length && i < 32; i++) {
      out[i] = be[be.length - 1 - i];
    }
    return out;
  }

  private static BigInteger[] add(BigInteger[] a, BigInteger[] b) {
    BigInteger aa = a[1].subtract(a[0]).multiply(b[1].subtract(b[0])).mod(P);
    BigInteger bb = a[1].add(a[0]).multiply(b[1].add(b[0])).mod(P);
    BigInteger cc = BigInteger.TWO.multiply(a[3]).multiply(b[3]).multiply(D).mod(P);
    BigInteger dd = BigInteger.TWO.multiply(a[2]).multiply(b[2]).mod(P);
    BigInteger e = bb.subtract(aa);
    BigInteger f = dd.subtract(cc);
    BigInteger g = dd.add(cc);
    BigInteger h = bb.add(aa);
    return new BigInteger[] {e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P)};
  }

  private static BigInteger[] mul(BigInteger s, BigInteger[] p) {
    BigInteger[] q = IDENTITY;
    for (int i = s.bitLength() - 1; i >= 0; i--) {
      q = add(q, q);
      if (s.testBit(i)) {
        q = add(q, p);
      }
    }
    return q;
  }

  /**
   * Go's {@code Point.SetBytes}: y from the low 255 bits reduced mod p, x the
   * non-negative root negated when the sign bit is set (x = 0 stays 0); null
   * when no x exists.
   */
  static BigInteger[] decode(byte[] s) {
    if (s.length != 32) {
      return null;
    }
    boolean sign = (s[31] & 0x80) != 0;
    byte[] c = s.clone();
    c[31] &= 0x7f;
    BigInteger y = le(c, 0, 32).mod(P);
    BigInteger yy = y.multiply(y).mod(P);
    BigInteger u = yy.subtract(BigInteger.ONE).mod(P);
    BigInteger v = D.multiply(yy).add(BigInteger.ONE).mod(P);
    BigInteger x2 = u.multiply(v.modInverse(P)).mod(P);
    BigInteger x = x2.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P);
    if (!x.multiply(x).subtract(x2).mod(P).equals(BigInteger.ZERO)) {
      x = x.multiply(SQRT_M1).mod(P);
    }
    if (!x.multiply(x).subtract(x2).mod(P).equals(BigInteger.ZERO)) {
      return null;
    }
    if (x.testBit(0)) {
      x = P.subtract(x);
    }
    if (sign) {
      x = P.subtract(x).mod(P);
    }
    return new BigInteger[] {x, y, BigInteger.ONE, x.multiply(y).mod(P)};
  }

  /** The canonical encoding of p. */
  private static byte[] encode(BigInteger[] p) {
    BigInteger zi = p[2].modInverse(P);
    BigInteger x = p[0].multiply(zi).mod(P);
    BigInteger y = p[1].multiply(zi).mod(P);
    byte[] out = le32(y);
    if (x.testBit(0)) {
      out[31] |= (byte) 0x80;
    }
    return out;
  }

  /**
   * Whether pub is an encoding the JDK decodes the way Go does: y below p,
   * and not x = 0 written with the sign bit set (y = 1 or y = p - 1).
   */
  static boolean jdkDecodesLikeGo(byte[] pub) {
    if (pub.length != 32) {
      return false;
    }
    byte[] c = pub.clone();
    c[31] &= 0x7f;
    BigInteger y = le(c, 0, 32);
    if (y.compareTo(P) >= 0) {
      return false;
    }
    boolean sign = (pub[31] & 0x80) != 0;
    return !(sign && (y.equals(BigInteger.ONE) || y.equals(P.subtract(BigInteger.ONE))));
  }

  /** Go's {@code crypto/ed25519.Verify}. */
  static boolean verify(byte[] pub, byte[] msg, byte[] sig) {
    if (pub.length != 32 || sig.length != 64 || (sig[63] & 0xe0) != 0 || B == null) {
      return false;
    }
    BigInteger[] a = decode(pub);
    if (a == null) {
      return false;
    }
    BigInteger s = le(sig, 32, 64);
    if (s.compareTo(L) >= 0) {
      return false;
    }
    MessageDigest h;
    try {
      h = MessageDigest.getInstance("SHA-512");
    } catch (NoSuchAlgorithmException e) {
      return false;
    }
    h.update(sig, 0, 32);
    h.update(pub);
    h.update(msg);
    BigInteger k = le(h.digest(), 0, 64).mod(L);
    BigInteger[] negA = {P.subtract(a[0]).mod(P), a[1], a[2], P.subtract(a[3]).mod(P)};
    byte[] r = encode(add(mul(s, B), mul(k, negA)));
    for (int i = 0; i < 32; i++) {
      if (r[i] != sig[i]) {
        return false;
      }
    }
    return true;
  }
}
