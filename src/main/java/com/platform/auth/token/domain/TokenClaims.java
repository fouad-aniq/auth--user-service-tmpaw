package com.platform.auth.token.domain;

import com.nimbusds.jwt.JWTClaimsSet;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Objects;

/**
 * Immutable value object representing the versioned public claim contract of
 * the access token: {@code sub}, {@code roles}, {@code tier}, {@code iat},
 * {@code exp}, and {@code jti}. The invariant {@code exp > iat} is enforced at
 * construction.
 */
public final class TokenClaims {

    private final String sub;
    private final List<String> roles;
    private final String tier;
    private final Instant iat;
    private final Instant exp;
    private final TokenId jti;

    private TokenClaims(String sub, List<String> roles, String tier,
                        Instant iat, Instant exp, TokenId jti) {
        this.sub = Objects.requireNonNull(sub, "sub must not be null");
        this.roles = List.copyOf(Objects.requireNonNull(roles, "roles must not be null"));
        this.tier = Objects.requireNonNull(tier, "tier must not be null");
        this.iat = Objects.requireNonNull(iat, "iat must not be null");
        this.exp = Objects.requireNonNull(exp, "exp must not be null");
        this.jti = Objects.requireNonNull(jti, "jti must not be null");
        if (!exp.isAfter(iat)) {
            throw new IllegalArgumentException("exp must be after iat");
        }
    }

    /**
     * Assembles the claim set, validating that {@code exp > iat}.
     */
    public static TokenClaims of(String sub, List<String> roles, String tier,
                                 Instant iat, Instant exp, TokenId jti) {
        return new TokenClaims(sub, roles, tier, iat, exp, jti);
    }

    /**
     * Builds the Nimbus claim set consumed by the signer and every downstream
     * service. Instants are written as epoch-second dates.
     */
    public JWTClaimsSet toJwtClaimsSet() {
        return new JWTClaimsSet.Builder()
                .subject(sub)
                .claim("roles", roles)
                .claim("tier", tier)
                .issueTime(Date.from(iat))
                .expirationTime(Date.from(exp))
                .jwtID(jti.value().toString())
                .build();
    }

    public boolean isExpiredAt(Instant at) {
        return !at.isBefore(exp);
    }

    public String sub() {
        return sub;
    }

    public List<String> roles() {
        return roles;
    }

    public String tier() {
        return tier;
    }

    public Instant iat() {
        return iat;
    }

    public Instant exp() {
        return exp;
    }

    public TokenId jti() {
        return jti;
    }
}
