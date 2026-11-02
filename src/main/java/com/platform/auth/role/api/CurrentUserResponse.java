package com.platform.auth.role.api;

import com.platform.auth.role.application.CurrentUserResult;

import java.util.Set;

/**
 * HTTP contract for {@code GET /api/v1/auth/me}.
 *
 * <p>Returns the caller's identity (id, email, display name), status, tier,
 * roles, and resolved effective permissions loaded from CURRENT account state,
 * never the token snapshot. Contains no credentials, tokens, hashes, or
 * internal fields (lockout counters, failed attempts).</p>
 */
public record CurrentUserResponse(
        String userId,
        String email,
        String displayName,
        String status,
        String tier,
        Set<String> roles,
        Set<String> permissions) {

    public static CurrentUserResponse from(CurrentUserResult result) {
        return new CurrentUserResponse(
                result.userId(),
                result.email(),
                result.displayName(),
                result.status(),
                result.tier(),
                result.roles(),
                result.permissions());
    }
}
