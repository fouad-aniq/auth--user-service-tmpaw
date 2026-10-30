package com.platform.auth.common.util;

import java.security.SecureRandom;
import java.util.UUID;

/**
 * Generates time-ordered UUIDv7 identifiers as defined by RFC 9562.
 *
 * <p>Layout: 48-bit unix epoch millis, 4-bit version (7), 12-bit rand_a,
 * 2-bit variant (10), 62-bit rand_b. The time prefix gives index locality
 * for B-tree primary keys while the random suffix keeps identifiers
 * unguessable.</p>
 */
public final class UuidV7 {

    private static final SecureRandom RANDOM = new SecureRandom();

    private UuidV7() {
    }

    public static UUID generate() {
        long unixTsMs = System.currentTimeMillis();
        byte[] rand = new byte[10];
        RANDOM.nextBytes(rand);

        byte[] bytes = new byte[16];
        bytes[0] = (byte) (unixTsMs >>> 40);
        bytes[1] = (byte) (unixTsMs >>> 32);
        bytes[2] = (byte) (unixTsMs >>> 24);
        bytes[3] = (byte) (unixTsMs >>> 16);
        bytes[4] = (byte) (unixTsMs >>> 8);
        bytes[5] = (byte) unixTsMs;
        bytes[6] = (byte) (0x70 | (rand[0] & 0x0F));
        bytes[7] = rand[1];
        bytes[8] = (byte) (0x80 | (rand[2] & 0x3F));
        bytes[9] = rand[3];
        bytes[10] = rand[4];
        bytes[11] = rand[5];
        bytes[12] = rand[6];
        bytes[13] = rand[7];
        bytes[14] = rand[8];
        bytes[15] = rand[9];

        long msb = 0L;
        long lsb = 0L;
        for (int i = 0; i < 8; i++) {
            msb = (msb << 8) | (bytes[i] & 0xFFL);
        }
        for (int i = 8; i < 16; i++) {
            lsb = (lsb << 8) | (bytes[i] & 0xFFL);
        }
        return new UUID(msb, lsb);
    }
}
