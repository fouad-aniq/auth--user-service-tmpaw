package com.platform.auth.common.security;

import java.util.Set;

/**
 * The authenticated caller placed into the Spring Security context for the
 * duration of a request. Built from verified JWT claims; controllers and use
 * cases read the caller from the context and never re-parse the token.
 *
 * <p>{@link #toString()} never includes token or key material.</p>
 */
public record AuthenticatedPrincipal(String userId, Set<String> roles, String tier) {

    public static AuthenticatedPrincipal of(String userId, Set<String> roles, String tier) {
        return new AuthenticatedPrincipal(userId, roles, tier);
    }

    @Override
    public String toString() {
        return "AuthenticatedPrincipal{userId='" + userId + "', roles=" + roles + ", tier='" + tier + "'}";
    }
}
