package com.platform.auth.role.application;

import java.util.Objects;

/**
 * Command carrying the inputs of a role-revoke operation.
 *
 * @param targetUserId      the user whose roles are mutated
 * @param roleName          the requested {@code RoleName} wire value
 * @param actingPrincipalId the {@code sub} of the authenticated admin caller, recorded for audit
 */
public record RevokeRoleCommand(
        String targetUserId,
        String roleName,
        String actingPrincipalId) {

    public RevokeRoleCommand {
        Objects.requireNonNull(targetUserId, "targetUserId must not be null");
        Objects.requireNonNull(roleName, "roleName must not be null");
        Objects.requireNonNull(actingPrincipalId, "actingPrincipalId must not be null");
    }

    public static RevokeRoleCommand of(String targetUserId, String roleName, String actingPrincipalId) {
        return new RevokeRoleCommand(targetUserId, roleName, actingPrincipalId);
    }
}
