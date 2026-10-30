package com.platform.auth.credential.domain;

/**
 * Encoded password hash value object. Produced only by the hashing port and
 * never constructed from raw input. The encoded value includes the algorithm
 * prefix (e.g. {argon2id}...) so the algorithm can be derived from it.
 */
public record PasswordHash(String value) {

  private static final String ARGON2ID_PREFIX = "{argon2id}";
  private static final String BCRYPT_PREFIX = "{bcrypt}";

  public PasswordHash {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("Credential hash must not be blank");
    }
  }

  /**
   * Factory used by the PasswordHasher adapter. Never accepts a raw password.
   */
  public static PasswordHash fromHash(String encoded) {
    return new PasswordHash(encoded);
  }

  /**
   * Derives the algorithm from the encoded prefix.
   */
  public HashAlgorithm algorithm() {
    if (value.startsWith(ARGON2ID_PREFIX)) {
      return HashAlgorithm.ARGON2ID;
    }
    if (value.startsWith(BCRYPT_PREFIX)) {
      return HashAlgorithm.BCRYPT;
    }
    // Unknown prefix: treat as legacy to force a rehash on next login.
    return HashAlgorithm.BCRYPT;
  }

  @Override
  public String toString() {
    return "[REDACTED]";
  }
}
