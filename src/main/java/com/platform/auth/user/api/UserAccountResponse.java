package com.platform.auth.user.api;

import com.platform.auth.user.application.UserAccountSummary;

import java.time.Instant;
import java.util.Set;

/**
 * HTTP contract for the safe account representation returned by the admin
 * endpoints (list, inspect, status change).
 *
 * <p>Reuses the {@code /me} DTO shape (identity, status, tier, roles, lifecycle
 * timestamps). Contains no credentials, hashes, tokens, or lockout fields.</p>
 */
public record UserAccountResponse(
        String userId,
        String email,
        String displayName,
        String status,
        String tier,
        Set<String> roles,
        Instant createdAt,
        Instant lastLoginAt) {

    public static UserAccountResponse from(UserAccountSummary summary) {
        return new UserAccountResponse(
                summary.userId(),
                summary.email(),
                summary.displayName(),
                summary.status(),
                summary.tier(),
                summary.roles(),
                summary.createdAt(),
                summary.lastLoginAt());
    }
}
