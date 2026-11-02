package com.platform.auth.common.security;

import java.time.Instant;
import java.util.Set;

/**
 * The authenticated caller placed into the Spring Security context for the
 * duration of a request. Built from verified JWT claims plus database-resolved
 * roles and permissions; controllers and use cases read the caller from the
 * context and never re-parse the token.
 *
 * <p>{@code roles} are the current roles resolved from the database, not token
 * claims. {@code permissions} is the effective permission union mapped into
 * Spring Security authorities. {@code jti} is the access-token id blacklisted by
 * logout for its remaining lifetime; {@code tokenExpiresAt} is the access-token
 * exp that drives the blacklist TTL (exp - now).</p>
 *
 * <p>{@link #toString()} never includes token or key material.</p>
 */
public record AuthenticatedPrincipal(
        String userId,
        Set<String> roles,
        Set<String> permissions,
        String tier,
        String jti,
        Instant tokenExpiresAt) {

    public static AuthenticatedPrincipal of(String userId, Set<String> roles, Set<String> permissions,
                                            String tier, String jti, Instant tokenExpiresAt) {
        return new AuthenticatedPrincipal(userId, roles, permissions, tier, jti, tokenExpiresAt);
    }

    @Override
    public String toString() {
        return "AuthenticatedPrincipal{userId='" + userId + "', roles=" + roles
                + ", permissions=" + permissions + ", tier='" + tier + "', jti='" + jti
                + "', tokenExpiresAt=" + tokenExpiresAt + "}";
    }
}
