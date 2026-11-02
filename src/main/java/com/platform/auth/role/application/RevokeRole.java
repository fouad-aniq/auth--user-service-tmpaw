package com.platform.auth.role.application;

import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.observability.RoleAuditLogger;
import com.platform.auth.role.domain.RoleName;
import com.platform.auth.role.domain.RoleRepository;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserId;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Objects;

/**
 * Use case revoking a role from a target user.
 *
 * <p>Rejects self-assignment with {@link SelfAssignmentForbiddenException};
 * rejects USER revocation with {@link UserRoleNonRevocableException} (business
 * invariant — every user holds at least one role — not an authorization
 * failure); rejects unknown role names with {@link UnknownRoleException};
 * rejects unknown target users with {@link TargetUserNotFoundException};
 * translates optimistic-lock conflicts into
 * {@link ConcurrentRoleModificationException}. Records the audit entry and
 * increments the role-revoke counter.</p>
 */
@Service
public class RevokeRole {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final RoleAuditLogger roleAuditLogger;
    private final AuthMetrics authMetrics;

    public RevokeRole(UserRepository userRepository,
                      RoleRepository roleRepository,
                      RoleAuditLogger roleAuditLogger,
                      AuthMetrics authMetrics) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.roleRepository = Objects.requireNonNull(roleRepository, "roleRepository must not be null");
        this.roleAuditLogger = Objects.requireNonNull(roleAuditLogger, "roleAuditLogger must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    /**
     * Revokes a role from the target user.
     *
     * @param command the revoke command
     */
    @Transactional
    public void revoke(RevokeRoleCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        if (command.targetUserId().equals(command.actingPrincipalId())) {
            roleAuditLogger.logRoleChangeRejected(command.actingPrincipalId(),
                    command.targetUserId(), command.roleName(), SelfAssignmentForbiddenException.CODE);
            throw new SelfAssignmentForbiddenException();
        }

        RoleName roleName = parseRoleName(command.roleName());
        roleRepository.findByRoleName(roleName)
                .orElseThrow(UnknownRoleException::new);

        if (roleName == RoleName.USER) {
            roleAuditLogger.logRoleChangeRejected(command.actingPrincipalId(),
                    command.targetUserId(), command.roleName(), UserRoleNonRevocableException.CODE);
            throw new UserRoleNonRevocableException();
        }

        UserId targetId = UserId.fromString(command.targetUserId());
        User user = userRepository.findById(targetId)
                .orElseThrow(TargetUserNotFoundException::new);

        user.revokeRole(roleName);
        try {
            userRepository.save(user);
        } catch (OptimisticLockingFailureException ex) {
            roleAuditLogger.logRoleChangeRejected(command.actingPrincipalId(),
                    command.targetUserId(), command.roleName(), ConcurrentRoleModificationException.CODE);
            throw new ConcurrentRoleModificationException(ex);
        }

        roleAuditLogger.logRoleRevoked(command.actingPrincipalId(), command.targetUserId(),
                roleName.name(), "SUCCESS");
        authMetrics.recordRoleRevoked();
    }

    private RoleName parseRoleName(String raw) {
        try {
            return RoleName.fromString(raw);
        } catch (IllegalArgumentException ex) {
            throw new UnknownRoleException();
        }
    }
}
