package com.platform.auth.user.application;

import com.platform.auth.role.domain.RoleName;
import com.platform.auth.user.domain.User;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Safe projection of the {@link User} aggregate for the admin surface.
 *
 * <p>Carries identity, status, tier, roles, and lifecycle timestamps only. It
 * never exposes credentials, hashes, tokens, or lockout fields.</p>
 */
public final class UserAccountSummary {

    private final String userId;
    private final String email;
    private final String displayName;
    private final String status;
    private final String tier;
    private final Set<String> roles;
    private final Instant createdAt;
    private final Instant lastLoginAt;

    private UserAccountSummary(String userId, String email, String displayName, String status,
                               String tier, Set<String> roles, Instant createdAt, Instant lastLoginAt) {
        this.userId = userId;
        this.email = email;
        this.displayName = displayName;
        this.status = status;
        this.tier = tier;
        this.roles = roles;
        this.createdAt = createdAt;
        this.lastLoginAt = lastLoginAt;
    }

    public static UserAccountSummary of(String userId, String email, String displayName, String status,
                                        String tier, Set<String> roles, Instant createdAt, Instant lastLoginAt) {
        return new UserAccountSummary(userId, email, displayName, status, tier, roles, createdAt, lastLoginAt);
    }

    /**
     * Safe projection of the aggregate; no credential, hash, token, or lockout data.
     */
    public static UserAccountSummary from(User user) {
        Objects.requireNonNull(user, "user must not be null");
        Set<String> roleNames = user.roles().stream()
                .map(RoleName::name)
                .collect(Collectors.toUnmodifiableSet());
        return new UserAccountSummary(
                user.id().value().toString(),
                user.email().value(),
                user.displayName(),
                user.status().name(),
                user.tier().name(),
                roleNames,
                user.createdAt(),
                user.lastLoginAt());
    }

    public String userId() {
        return userId;
    }

    public String email() {
        return email;
    }

    public String displayName() {
        return displayName;
    }

    public String status() {
        return status;
    }

    public String tier() {
        return tier;
    }

    public Set<String> roles() {
        return roles;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant lastLoginAt() {
        return lastLoginAt;
    }
}
