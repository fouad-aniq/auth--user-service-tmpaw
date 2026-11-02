package com.platform.auth.common.security;

import java.util.Objects;
import java.util.Set;

/**
 * The caller's current roles and effective permission union, resolved from the
 * database on demand. Read-only value object consumed by the JWT filter (to
 * map Spring Security authorities) and by the identity endpoints.
 *
 * <p>{@code roles} are the roles loaded from the database, not token claims.
 * {@code permissions} is the union of all held roles' permissions.</p>
 */
public record ResolvedPermissions(
        String userId,
        Set<String> roles,
        Set<String> permissions) {

    public ResolvedPermissions {
        Objects.requireNonNull(userId, "userId must not be null");
        roles = roles == null ? Set.of() : Set.copyOf(roles);
        permissions = permissions == null ? Set.of() : Set.copyOf(permissions);
    }

    public static ResolvedPermissions of(String userId, Set<String> roles, Set<String> permissions) {
        return new ResolvedPermissions(userId, roles, permissions);
    }
}
