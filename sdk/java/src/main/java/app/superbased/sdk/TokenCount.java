package app.superbased.sdk;

import java.nio.charset.StandardCharsets;

/**
 * Pre-send token counting (AI gateway wave 2, lane W2-RUN, gap row J5;
 * shared cases {@code token_count} in
 * {@code sdk/contract/ai-gateway-cases.json}).
 *
 * <p>The AI gateway prices a reservation before the first byte of a call
 * from an estimate of its input tokens ({@code internal/aigateway/estimate.go}).
 * These are the same estimators, so an app can count before it sends and stop
 * a call a run's token limit would refuse ({@link RunLimits#checkRequest}):
 *
 * <ul>
 *   <li>{@code bytes4}: the UTF-8 byte length over four, rounded down, at least 1 (the
 *       default, and what any unknown estimator name means);
 *   <li>{@code script}: every code point weighed by its script class ({@code TokenTable},
 *       generated from the contract), summed in double precision in text order, rounded
 *       up, at least 1.
 * </ul>
 *
 * <p>The estimate is the gateway's worst case, not a provider's tokenizer
 * count.
 */
public final class TokenCount {
  public static final String BYTES4 = "bytes4";
  public static final String SCRIPT = "script";

  private static final int OTHER = TokenTable.PER_RUNE.length - 1;

  private TokenCount() {}

  /** The estimated input tokens of {@code text} under {@code bytes4}. */
  public static long count(String text) {
    return count(text, BYTES4);
  }

  /**
   * The estimated input tokens of {@code text} under {@code estimator} (any
   * name other than {@code script} is {@code bytes4}). Under {@code script} a
   * lone surrogate (a string that is not well-formed UTF-16) counts 1, as the
   * gateway counts an invalid UTF-8 byte.
   */
  public static long count(String text, String estimator) {
    String s = text == null ? "" : text;
    if (!SCRIPT.equals(estimator)) {
      return bytes4(utf8Length(s));
    }
    double sum = 0;
    for (int i = 0; i < s.length(); ) {
      char c = s.charAt(i);
      if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
        sum += weight(Character.toCodePoint(c, s.charAt(i + 1)));
        i += 2;
        continue;
      }
      sum += Character.isSurrogate(c) ? 1 : weight(c); // a lone surrogate counts 1
      i++;
    }
    return finish(sum);
  }

  /** The estimated input tokens of a request body under {@code bytes4}. */
  public static long countBody(byte[] body) {
    return countBody(body, BYTES4);
  }

  /**
   * The estimated input tokens of a request body, counted from its bytes
   * exactly as the gateway counts them: {@code bytes4} is the byte length
   * over four (at least 1); under {@code script} an invalid UTF-8 byte
   * (overlong forms, encoded surrogates and truncated sequences included)
   * counts 1.
   */
  public static long countBody(byte[] body, String estimator) {
    byte[] b = body == null ? new byte[0] : body;
    if (!SCRIPT.equals(estimator)) {
      return bytes4(b.length);
    }
    double sum = 0;
    for (int i = 0; i < b.length; ) {
      long r = decodeRune(b, i);
      int cp = (int) (r >> 8);
      i += (int) (r & 0xff);
      sum += cp < 0 ? 1 : weight(cp);
    }
    return finish(sum);
  }

  /** {@link #countBody(byte[], String)} over a string body's UTF-8 encoding. */
  public static long countBody(String body, String estimator) {
    return countBody(body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8), estimator);
  }

  private static long bytes4(long byteLength) {
    long n = byteLength / 4;
    return n < 1 ? 1 : n;
  }

  private static long finish(double sum) {
    double n = Math.ceil(sum);
    return n < 1 ? 1 : (long) n;
  }

  /** The UTF-8 byte length of a string; a lone surrogate counts three bytes (U+FFFD), as the other SDKs count it. */
  private static long utf8Length(String s) {
    long n = 0;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c < 0x80) {
        n += 1;
      } else if (c < 0x800) {
        n += 2;
      } else if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
        n += 4;
        i++;
      } else {
        n += 3;
      }
    }
    return n;
  }

  /** The tokens one code point counts for under {@code script}. */
  static double weight(int cp) {
    int[] r = TokenTable.RANGES;
    int lo = 0;
    int hi = r.length / 3 - 1;
    while (lo <= hi) {
      int mid = (lo + hi) >>> 1;
      if (cp < r[mid * 3]) {
        hi = mid - 1;
      } else if (cp > r[mid * 3 + 1]) {
        lo = mid + 1;
      } else {
        return TokenTable.PER_RUNE[r[mid * 3 + 2]];
      }
    }
    return TokenTable.PER_RUNE[OTHER];
  }

  /**
   * One code point decoded from UTF-8 the way Go's {@code utf8.DecodeRune}
   * decodes it, packed as {@code codePoint << 8 | size}; an invalid byte is
   * code point -1 with size 1.
   */
  private static long decodeRune(byte[] b, int i) {
    int b0 = b[i] & 0xff;
    if (b0 < 0x80) {
      return ((long) b0 << 8) | 1;
    }
    long invalid = (-1L << 8) | 1;
    int size;
    int lo = 0x80;
    int hi = 0xbf;
    if (b0 >= 0xc2 && b0 <= 0xdf) {
      size = 2;
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      size = 3;
      if (b0 == 0xe0) {
        lo = 0xa0;
      } else if (b0 == 0xed) {
        hi = 0x9f;
      }
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      size = 4;
      if (b0 == 0xf0) {
        lo = 0x90;
      } else if (b0 == 0xf4) {
        hi = 0x8f;
      }
    } else {
      return invalid;
    }
    if (i + size > b.length) {
      return invalid;
    }
    int b1 = b[i + 1] & 0xff;
    if (b1 < lo || b1 > hi) {
      return invalid;
    }
    for (int k = 2; k < size; k++) {
      int x = b[i + k] & 0xff;
      if (x < 0x80 || x > 0xbf) {
        return invalid;
      }
    }
    int cp;
    if (size == 2) {
      cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
    } else if (size == 3) {
      cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b[i + 2] & 0x3f);
    } else {
      cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b[i + 2] & 0x3f) << 6) | (b[i + 3] & 0x3f);
    }
    return ((long) cp << 8) | size;
  }
}
