package com.platform.auth.credential.domain;

/**
 * Thrown when a submitted password violates the password policy. Carries only
 * a non-enumerating, password-free reason so nothing sensitive can leak into
 * logs or API responses.
 */
public class WeakPasswordException extends RuntimeException {

  public static final String CODE = "WEAK_PASSWORD";

  public WeakPasswordException(String safeReason) {
    super(safeReason);
  }
}
