package com.platform.auth.common.security;

import java.time.Instant;
import java.util.Set;

/**
 * The verified claim set produced by {@link JwtVerifier} after a token has
 * passed signature, kid, and exp checks. Consumed by the JWT filter and the
 * internal validate use case. Never carries the raw token.
 */
public record VerifiedTokenClaims(
        String sub,
        Set<String> roles,
        String tier,
        Instant exp,
        String jti,
        String kid) {

    public static VerifiedTokenClaims of(String sub, Set<String> roles, String tier,
                                         Instant exp, String jti, String kid) {
        return new VerifiedTokenClaims(sub, roles, tier, exp, jti, kid);
    }
}
