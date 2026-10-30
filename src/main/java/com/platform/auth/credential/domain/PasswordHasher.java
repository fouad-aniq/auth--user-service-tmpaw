package com.platform.auth.credential.domain;

/**
 * Domain port for password hashing and verification. Implemented in the
 * infrastructure layer by an Argon2id adapter backed by a pluggable
 * PasswordEncoder (Argon2id current, BCRYPT legacy verification).
 */
public interface PasswordHasher {

  /**
   * Produces an Argon2id encoded hash. The raw password is cleared after
   * hashing by the implementation.
   */
  PasswordHash hash(RawPassword rawPassword);

  /**
   * Constant-time verification. Accepts current Argon2id and legacy BCRYPT
   * hashes so future login can rehash transparently.
   */
  boolean verify(RawPassword rawPassword, PasswordHash passwordHash);
}
