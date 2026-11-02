package com.platform.auth.role.application;

import java.util.Objects;

/**
 * Command carrying the inputs of a role-grant operation.
 *
 * @param targetUserId      the user whose roles are mutated
 * @param roleName          the requested {@code RoleName} wire value
 * @param actingPrincipalId the {@code sub} of the authenticated admin caller, recorded for audit
 */
public record AssignRoleCommand(
        String targetUserId,
        String roleName,
        String actingPrincipalId) {

    public AssignRoleCommand {
        Objects.requireNonNull(targetUserId, "targetUserId must not be null");
        Objects.requireNonNull(roleName, "roleName must not be null");
        Objects.requireNonNull(actingPrincipalId, "actingPrincipalId must not be null");
    }

    public static AssignRoleCommand of(String targetUserId, String roleName, String actingPrincipalId) {
        return new AssignRoleCommand(targetUserId, roleName, actingPrincipalId);
    }
}
