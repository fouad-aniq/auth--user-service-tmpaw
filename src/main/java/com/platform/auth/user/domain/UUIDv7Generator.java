package com.platform.auth.user.domain;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.UUID;

/**
 * Minimal UUIDv7 generator producing time-ordered identifiers for index locality.
 *
 * <p>Layout: 48-bit Unix timestamp (ms) | 4-bit version (0x7) | 12-bit rand_a |
 * 2-bit variant (0b10) | 62-bit rand_b. Uses a {@link SecureRandom} seed.
 */
final class UUIDv7Generator {

    private static final SecureRandom RANDOM = new SecureRandom();

    private UUIDv7Generator() {
    }

    static UUID generate() {
        return generate(Instant.now().toEpochMilli());
    }

    static UUID generate(long timestampMs) {
        long mostSigBits = timestampMs << 16;
        long randA = RANDOM.nextInt(0x1000) & 0xFFFL;
        mostSigBits |= 0x7000L | randA;

        long leastSigBits = RANDOM.nextLong();
        leastSigBits = (leastSigBits & 0x3FFFFFFFFFFFFFFFL) | 0x8000000000000000L;

        return new UUID(mostSigBits, leastSigBits);
    }
}
