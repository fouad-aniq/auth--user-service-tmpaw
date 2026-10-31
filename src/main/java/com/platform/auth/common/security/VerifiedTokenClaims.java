package com.platform.auth.common.security;

import java.time.Instant;
import java.util.Set;

/**
 * The verified claim set produced by {@link JwtVerifier} after a token has
 * passed signature, kid, and exp checks. Consumed by the JWT filter and the
 * internal validate use case. Never carries the raw token.
 *
 * <p>{@code iat} is compared against the user-level session revocation marker
 * so access tokens issued before a logout-all are rejected.</p>
 */
public record VerifiedTokenClaims(
        String sub,
        Set<String> roles,
        String tier,
        Instant iat,
        Instant exp,
        String jti,
        String kid) {

    public static VerifiedTokenClaims of(String sub, Set<String> roles, String tier,
                                         Instant iat, Instant exp, String jti, String kid) {
        return new VerifiedTokenClaims(sub, roles, tier, iat, exp, jti, kid);
    }
}
