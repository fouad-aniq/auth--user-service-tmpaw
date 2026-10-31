package com.platform.auth.common.security;

import java.time.Instant;

/**
 * Clean extension point invoked by the JWT verification path. The default
 * wiring uses the Redis-backed checker; the no-op implementation is retained
 * only as an explicit fallback bean.
 *
 * <p>Implementations throw {@link RevocationStoreUnavailableException} when the
 * store is unreachable so callers fail closed.</p>
 */
public interface RevocationChecker {

    /**
     * {@code jwt:blacklist:{jti}} lookup.
     *
     * @param jti the verified token id
     * @return {@code true} when the token has been revoked
     */
    boolean isRevoked(String jti);

    /**
     * User-level {@code session:revoked:{userId}} marker compared against the
     * token's iat; true when the marker exists and the token was issued before
     * the revocation moment.
     *
     * @param userId        the token subject
     * @param tokenIssuedAt the token's iat claim
     * @return {@code true} when the token predates the user-level revocation
     */
    boolean isSessionRevoked(String userId, Instant tokenIssuedAt);
}
