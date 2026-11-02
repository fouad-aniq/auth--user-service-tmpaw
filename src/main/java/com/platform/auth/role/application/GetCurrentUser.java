package com.platform.auth.role.application;

import com.platform.auth.common.security.PermissionResolver;
import com.platform.auth.common.security.ResolvedPermissions;
import com.platform.auth.observability.AuthMetrics;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserId;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Use case returning the caller's current identity, status, tier, roles, and
 * resolved effective permissions.
 *
 * <p>Loads the CURRENT account state fresh from {@code auth_schema.users}
 * through the user module's domain port, never trusting the token snapshot,
 * then resolves the effective permission union on demand via
 * {@link PermissionResolver}. Suspended/deleted accounts cannot act on stale
 * token claims.</p>
 */
@Service
public class GetCurrentUser {

    private final UserRepository userRepository;
    private final PermissionResolver permissionResolver;
    private final AuthMetrics authMetrics;

    public GetCurrentUser(UserRepository userRepository,
                          PermissionResolver permissionResolver,
                          AuthMetrics authMetrics) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.permissionResolver = Objects.requireNonNull(permissionResolver, "permissionResolver must not be null");
        this.authMetrics = Objects.requireNonNull(authMetrics, "authMetrics must not be null");
    }

    /**
     * Loads the caller's current account state and resolves effective permissions.
     *
     * @param callerUserId the authenticated caller's user id
     * @return the current identity plus resolved roles and permissions
     * @throws TargetUserNotFoundException when the caller's account no longer exists
     */
    @Transactional(readOnly = true)
    public CurrentUserResult execute(String callerUserId) {
        Objects.requireNonNull(callerUserId, "callerUserId must not be null");
        UserId userId = UserId.fromString(callerUserId);
        User user = userRepository.findById(userId)
                .orElseThrow(TargetUserNotFoundException::new);

        ResolvedPermissions resolved = permissionResolver.resolveFor(callerUserId);
        Set<String> roles = resolved.roles();
        Set<String> permissions = resolved.permissions();

        authMetrics.recordAuthorizationAllowed();

        return CurrentUserResult.of(
                user.id().value().toString(),
                user.email().value(),
                user.displayName(),
                user.status().name(),
                user.tier().name(),
                roles,
                permissions);
    }
}
