package com.platform.auth.internal.application;

import java.time.Instant;
import java.util.Collections;
import java.util.Objects;
import java.util.Set;

/**
 * Compact principal DTO produced by the internal validate use case. Carries
 * only the verified identity data — no email, display name, or credential
 * data is ever exposed.
 */
public final class TokenValidationResult {

    private final String userId;
    private final Set<String> roles;
    private final String tier;
    private final Instant expiresAt;

    private TokenValidationResult(String userId, Set<String> roles, String tier, Instant expiresAt) {
        this.userId = userId;
        this.roles = Collections.unmodifiableSet(Set.copyOf(roles));
        this.tier = tier;
        this.expiresAt = expiresAt;
    }

    public static TokenValidationResult of(String userId, Set<String> roles, String tier, Instant expiresAt) {
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(roles, "roles must not be null");
        Objects.requireNonNull(tier, "tier must not be null");
        Objects.requireNonNull(expiresAt, "expiresAt must not be null");
        return new TokenValidationResult(userId, roles, tier, expiresAt);
    }

    public String userId() {
        return userId;
    }

    public Set<String> roles() {
        return roles;
    }

    public String tier() {
        return tier;
    }

    public Instant expiresAt() {
        return expiresAt;
    }
}
