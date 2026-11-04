package com.platform.auth.user.application;

import com.platform.auth.user.domain.UserTier;

import java.util.Objects;

/**
 * Input to the {@link AssignUserTier} use case.
 *
 * <p>{@code targetUserId} is the account to change; {@code targetTier} is the
 * requested commercial tier; {@code actingPrincipalId} is recorded on the
 * account aggregate for audit.</p>
 */
public final class AssignUserTierCommand {

    private final String targetUserId;
    private final UserTier targetTier;
    private final String actingPrincipalId;

    private AssignUserTierCommand(String targetUserId, UserTier targetTier, String actingPrincipalId) {
        this.targetUserId = Objects.requireNonNull(targetUserId, "targetUserId must not be null");
        this.targetTier = Objects.requireNonNull(targetTier, "targetTier must not be null");
        this.actingPrincipalId = Objects.requireNonNull(actingPrincipalId, "actingPrincipalId must not be null");
    }

    public static AssignUserTierCommand of(String targetUserId, UserTier targetTier, String actingPrincipalId) {
        return new AssignUserTierCommand(targetUserId, targetTier, actingPrincipalId);
    }

    public String targetUserId() {
        return targetUserId;
    }

    public UserTier targetTier() {
        return targetTier;
    }

    public String actingPrincipalId() {
        return actingPrincipalId;
    }
}
