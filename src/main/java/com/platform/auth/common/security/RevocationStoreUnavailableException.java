package com.platform.auth.common.security;

/**
 * Signals that the Redis revocation store is unreachable. Revocation-sensitive
 * callers (the validation filter, refresh, and logout paths) must fail closed —
 * reject the request rather than silently accept a potentially revoked token.
 *
 * <p>The degradation metric is recorded by the adapter before this exception is
 * thrown, so the failure is observable without exposing any token material.</p>
 */
public class RevocationStoreUnavailableException extends RuntimeException {

    public static final String CODE = "REVOCATION_STORE_UNAVAILABLE";

    public RevocationStoreUnavailableException(Throwable cause) {
        super("Revocation store is unavailable", cause);
    }
}
