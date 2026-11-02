package com.platform.auth.user.application;

import com.platform.auth.user.domain.AccountStatus;

import java.util.Objects;

/**
 * Command for the admin status-change use case.
 *
 * <p>Carries the target user, the target status, and the acting principal id
 * (recorded for audit).</p>
 */
public final class ChangeUserStatusCommand {

    private final String targetUserId;
    private final AccountStatus targetStatus;
    private final String actingPrincipalId;

    private ChangeUserStatusCommand(String targetUserId, AccountStatus targetStatus, String actingPrincipalId) {
        this.targetUserId = targetUserId;
        this.targetStatus = targetStatus;
        this.actingPrincipalId = actingPrincipalId;
    }

    public static ChangeUserStatusCommand of(String targetUserId, AccountStatus targetStatus, String actingPrincipalId) {
        Objects.requireNonNull(targetUserId, "targetUserId must not be null");
        Objects.requireNonNull(targetStatus, "targetStatus must not be null");
        Objects.requireNonNull(actingPrincipalId, "actingPrincipalId must not be null");
        return new ChangeUserStatusCommand(targetUserId, targetStatus, actingPrincipalId);
    }

    public String targetUserId() {
        return targetUserId;
    }

    public AccountStatus targetStatus() {
        return targetStatus;
    }

    public String actingPrincipalId() {
        return actingPrincipalId;
    }
}
