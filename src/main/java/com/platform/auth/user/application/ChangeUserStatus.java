package com.platform.auth.user.application;

import com.platform.auth.authentication.application.LogoutAllCommand;
import com.platform.auth.authentication.application.RevokeAllSessions;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.observability.UserAdminAuditLogger;
import com.platform.auth.user.domain.AccountStatus;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserId;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

/**
 * Admin status-change use case.
 *
 * <p>Loads the target aggregate, applies the transition through
 * {@link User#changeStatus} (canTransitionTo enforced inside the aggregate;
 * illegal jumps throw {@link InvalidStatusTransitionException}), persists under
 * optimistic locking (conflict → {@link ConcurrentUserModificationException}),
 * records actor + timestamp for audit, and on transition into a blocking state
 * (SUSPENDED, PENDING_DELETION, DELETED) revokes all refresh tokens and
 * blacklists outstanding access tokens via {@link RevokeAllSessions}. Returns
 * the updated safe account representation. Role changes are impossible through
 * this endpoint.</p>
 */
@Service
public class ChangeUserStatus {

    private final UserRepository userRepository;
    private final RevokeAllSessions revokeAllSessions;
    private final UserAdminAuditLogger userAdminAuditLogger;
    private final Clock clock;
    private final AuthMetrics authMetrics;

    public ChangeUserStatus(UserRepository userRepository,
                            RevokeAllSessions revokeAllSessions,
                            UserAdminAuditLogger userAdminAuditLogger,
                            Clock clock,
                            AuthMetrics authMetrics) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.revokeAllSessions = Objects.requireNonNull(revokeAllSessions, "revokeAllSessions must not be null");
        this.userAdminAuditLogger = Objects.requireNonNull(userAdminAuditLogger, "userAdminAuditLogger must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    @Transactional
    public UserAccountSummary execute(ChangeUserStatusCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        Instant now = clock.instant();
        UserId userId = UserId.fromString(command.targetUserId());

        User user = userRepository.findById(userId)
                .orElseThrow(UserNotFoundException::new);

        AccountStatus fromStatus = user.status();
        AccountStatus targetStatus = command.targetStatus();

        try {
            user.changeStatus(targetStatus, command.actingPrincipalId(), now);
        } catch (IllegalStateException ex) {
            authMetrics.recordStatusTransitionRejected();
            userAdminAuditLogger.logStatusChangeRejected(
                    command.actingPrincipalId(),
                    command.targetUserId(),
                    targetStatus.name(),
                    InvalidStatusTransitionException.CODE);
            throw new InvalidStatusTransitionException();
        }

        User saved;
        try {
            saved = userRepository.save(user);
        } catch (OptimisticLockingFailureException ex) {
            authMetrics.recordStatusTransitionRejected();
            userAdminAuditLogger.logStatusChangeRejected(
                    command.actingPrincipalId(),
                    command.targetUserId(),
                    targetStatus.name(),
                    ConcurrentUserModificationException.CODE);
            throw new ConcurrentUserModificationException(ex);
        }

        // On transition into a blocking state, revoke all sessions.
        if (targetStatus.isBlocking()) {
            revokeAllSessions.revokeAll(LogoutAllCommand.of(saved.id().toString()));
        }

        authMetrics.recordAdminStatusChange();
        userAdminAuditLogger.logStatusChanged(
                command.actingPrincipalId(),
                command.targetUserId(),
                fromStatus.name(),
                targetStatus.name(),
                "success");

        return UserAccountSummary.from(saved);
    }
}
