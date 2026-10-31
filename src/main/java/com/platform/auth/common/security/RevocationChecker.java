package com.platform.auth.common.security;

/**
 * Clean extension point invoked by the JWT verification path. The no-op
 * implementation in this ticket always returns {@code false}; the
 * token-lifecycle ticket plugs in the Redis blacklist check without touching
 * the filter.
 */
public interface RevocationChecker {

    /**
     * @param jti the verified token id
     * @return {@code true} when the token has been revoked
     */
    boolean isRevoked(String jti);
}
