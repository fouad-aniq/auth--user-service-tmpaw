package com.platform.auth.role.application;

import java.util.Objects;
import java.util.Set;

/**
 * Application-layer result of the {@code GetCurrentUser} use case: the caller's
 * current identity, status, tier, roles, and resolved effective permissions.
 *
 * <p>Contains no credentials, tokens, hashes, or internal fields (lockout
 * counters, failed attempts).</p>
 */
public record CurrentUserResult(
        String userId,
        String email,
        String displayName,
        String status,
        String tier,
        Set<String> roles,
        Set<String> permissions) {

    public CurrentUserResult {
        Objects.requireNonNull(userId, "userId must not be null");
        roles = roles == null ? Set.of() : Set.copyOf(roles);
        permissions = permissions == null ? Set.of() : Set.copyOf(permissions);
    }

    public static CurrentUserResult of(String userId, String email, String displayName,
                                       String status, String tier,
                                       Set<String> roles, Set<String> permissions) {
        return new CurrentUserResult(userId, email, displayName, status, tier, roles, permissions);
    }
}
