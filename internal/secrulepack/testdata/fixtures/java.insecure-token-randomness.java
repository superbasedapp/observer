import java.security.SecureRandom;
import java.util.Random;
import org.apache.commons.lang3.RandomStringUtils;

class Tokens {
    private final Random random = new Random();
    private final SecureRandom secure = new SecureRandom();
    private static final Random STRONG = new SecureRandom();

    String newResetToken() {
        // ruleid: java.insecure-token-randomness
        return Long.toHexString(random.nextLong());
    }

    void issue() {
        // ruleid: java.insecure-token-randomness
        int otpCode = new Random().nextInt(1000000);
        // ok: java.insecure-token-randomness
        int jitter = random.nextInt(100);
        // ok: java.insecure-token-randomness
        long sessionToken = secure.nextLong();
    }

    String newApiToken() {
        // ruleid: java.insecure-token-randomness
        return RandomStringUtils.randomAlphanumeric(32);
    }

    String newInviteToken() {
        // ok: java.insecure-token-randomness
        return RandomStringUtils.secure().nextAlphanumeric(32);
    }

    String newSessionToken() {
        byte[] bytes = new byte[32];
        // ok: java.insecure-token-randomness
        STRONG.nextBytes(bytes);
        return Long.toHexString(bytes.length);
    }

    String newCsrfToken() throws Exception {
        Random rng = SecureRandom.getInstanceStrong();
        // ok: java.insecure-token-randomness
        return Long.toHexString(rng.nextLong());
    }
}
