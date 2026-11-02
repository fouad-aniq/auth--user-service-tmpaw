package com.platform.auth.role.application;

import java.util.Objects;
import java.util.Set;

/**
 * Application-layer result of the {@code GetEffectivePermissions} use case:
 * the caller's current roles and the union of role permissions.
 *
 * <p>Guaranteed to carry the same permission set as the {@code /me} use case
 * since both share the same resolution path.</p>
 */
public record EffectivePermissionsResult(
        String userId,
        Set<String> roles,
        Set<String> permissions) {

    public EffectivePermissionsResult {
        Objects.requireNonNull(userId, "userId must not be null");
        roles = roles == null ? Set.of() : Set.copyOf(roles);
        permissions = permissions == null ? Set.of() : Set.copyOf(permissions);
    }

    public static EffectivePermissionsResult of(String userId, Set<String> roles, Set<String> permissions) {
        return new EffectivePermissionsResult(userId, roles, permissions);
    }
}
