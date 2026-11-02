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
 * Use case granting a role to a target user.
 *
 * <p>Rejects self-assignment with {@link SelfAssignmentForbiddenException}
 * without revealing whether the caller already holds the role; rejects unknown
 * role names with {@link UnknownRoleException} (the catalogue is fixed and not
 * runtime-editable); rejects unknown target users with
 * {@link TargetUserNotFoundException}; translates optimistic-lock conflicts
 * into {@link ConcurrentRoleModificationException}. Records the audit entry and
 * increments the role-grant counter.</p>
 */
@Service
public class AssignRole {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final RoleAuditLogger roleAuditLogger;
    private final AuthMetrics authMetrics;

    public AssignRole(UserRepository userRepository,
                      RoleRepository roleRepository,
                      RoleAuditLogger roleAuditLogger,
                      AuthMetrics authMetrics) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.roleRepository = Objects.requireNonNull(roleRepository, "roleRepository must not be null");
        this.roleAuditLogger = Objects.requireNonNull(roleAuditLogger, "roleAuditLogger must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    /**
     * Grants a role to the target user.
     *
     * @param command the grant command
     */
    @Transactional
    public void assign(AssignRoleCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        if (command.targetUserId().equals(command.actingPrincipalId())) {
            roleAuditLogger.logRoleChangeRejected(command.actingPrincipalId(),
                    command.targetUserId(), command.roleName(), SelfAssignmentForbiddenException.CODE);
            throw new SelfAssignmentForbiddenException();
        }

        RoleName roleName = parseRoleName(command.roleName());
        roleRepository.findByRoleName(roleName)
                .orElseThrow(UnknownRoleException::new);

        UserId targetId = UserId.fromString(command.targetUserId());
        User user = userRepository.findById(targetId)
                .orElseThrow(TargetUserNotFoundException::new);

        user.grantRole(roleName);
        try {
            userRepository.save(user);
        } catch (OptimisticLockingFailureException ex) {
            roleAuditLogger.logRoleChangeRejected(command.actingPrincipalId(),
                    command.targetUserId(), command.roleName(), ConcurrentRoleModificationException.CODE);
            throw new ConcurrentRoleModificationException(ex);
        }

        roleAuditLogger.logRoleGranted(command.actingPrincipalId(), command.targetUserId(),
                roleName.name(), "SUCCESS");
        authMetrics.recordRoleGranted();
    }

    private RoleName parseRoleName(String raw) {
        try {
            return RoleName.fromString(raw);
        } catch (IllegalArgumentException ex) {
            throw new UnknownRoleException();
        }
    }
}
