package com.platform.auth.user.application;

import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.observability.UserAdminAuditLogger;
import com.platform.auth.user.domain.TierUnchangedException;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserId;
import com.platform.auth.user.domain.UserRepository;
import com.platform.auth.user.domain.UserTier;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

/**
 * Admin tier-assignment use case.
 *
 * <p>Loads the target {@link User} aggregate, applies the change through
 * {@link User#changeTier} which enforces the no-op rule (TIER_UNCHANGED) and
 * records actor + timestamp for audit, and persists under optimistic locking
 * (conflict → {@link ConcurrentUserModificationException} 409, caller may
 * retry). The tier claim of newly issued access tokens reflects the change
 * immediately with no change to the token contract.</p>
 */
@Service
public class AssignUserTier {

    private final UserRepository userRepository;
    private final UserAdminAuditLogger userAdminAuditLogger;
    private final Clock clock;
    private final AuthMetrics authMetrics;

    public AssignUserTier(UserRepository userRepository,
                          UserAdminAuditLogger userAdminAuditLogger,
                          Clock clock,
                          AuthMetrics authMetrics) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.userAdminAuditLogger = Objects.requireNonNull(userAdminAuditLogger, "userAdminAuditLogger must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    @Transactional
    public UserAccountSummary execute(AssignUserTierCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        Instant now = clock.instant();
        UserId userId = UserId.fromString(command.targetUserId());

        User user = userRepository.findById(userId)
                .orElseThrow(UserNotFoundException::new);

        UserTier fromTier = user.tier();
        UserTier targetTier = command.targetTier();

        try {
            user.changeTier(targetTier, command.actingPrincipalId(), now);
        } catch (TierUnchangedException ex) {
            authMetrics.recordTierChangeRejected();
            userAdminAuditLogger.logTierChangeRejected(
                    command.actingPrincipalId(),
                    command.targetUserId(),
                    targetTier.name(),
                    TierUnchangedException.CODE);
            throw ex;
        }

        User saved;
        try {
            saved = userRepository.save(user);
        } catch (org.springframework.dao.OptimisticLockingFailureException ex) {
            authMetrics.recordTierChangeRejected();
            userAdminAuditLogger.logTierChangeRejected(
                    command.actingPrincipalId(),
                    command.targetUserId(),
                    targetTier.name(),
                    ConcurrentUserModificationException.CODE);
            throw new ConcurrentUserModificationException(ex);
        }

        authMetrics.recordTierAssigned();
        userAdminAuditLogger.logTierChanged(
                command.actingPrincipalId(),
                command.targetUserId(),
                fromTier.name(),
                targetTier.name(),
                "success");

        return UserAccountSummary.from(saved);
    }
}
