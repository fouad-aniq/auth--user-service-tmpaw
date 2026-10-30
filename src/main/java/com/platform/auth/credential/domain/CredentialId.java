package com.platform.auth.credential.domain;

import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Surrogate identity of a Credential. Uses UUIDv7 (time-ordered) for index
 * locality.
 */
public record CredentialId(UUID value) {

  public CredentialId {
    Objects.requireNonNull(value, "CredentialId value must not be null");
  }

  /**
   * Generates a new time-ordered UUIDv7 identity.
   */
  public static CredentialId generate() {
    return new CredentialId(UuidV7.generate());
  }

  public static CredentialId fromString(String raw) {
    if (raw == null || raw.isBlank()) {
      throw new IllegalArgumentException("CredentialId must not be blank");
    }
    return new CredentialId(UUID.fromString(raw.trim()));
  }

  /**
   * Minimal UUIDv7 generator: 48-bit Unix epoch millis, version 7, random tail.
   */
  private static final class UuidV7 {

    private UuidV7() {
    }

    static UUID generate() {
      long timestamp = System.currentTimeMillis();
      long random = ThreadLocalRandom.current().nextLong();

      long msb = (timestamp & 0xFFFFFFFFFFFFL) << 16;
      msb |= 0x7000L;
      msb |= (random >>> 48) & 0x0FFFL;

      long lsb = random & 0x3FFFFFFFFFFFFFFFL;
      lsb |= 0x8000000000000000L;

      return new UUID(msb, lsb);
    }
  }
}
