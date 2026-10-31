package com.platform.auth.common.security;

import java.time.Instant;

/**
 * Explicit fallback {@link RevocationChecker} that always returns {@code false}.
 * The default wiring now uses the Redis-backed checker; this bean is retained
 * only as an explicit fallback and is not the primary implementation.
 */
public class NoOpRevocationChecker implements RevocationChecker {

    @Override
    public boolean isRevoked(String jti) {
        return false;
    }

    @Override
    public boolean isSessionRevoked(String userId, Instant tokenIssuedAt) {
        return false;
    }
}
