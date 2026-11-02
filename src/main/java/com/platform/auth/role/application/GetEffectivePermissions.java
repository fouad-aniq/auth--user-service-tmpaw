package com.platform.auth.role.application;

import com.platform.auth.common.security.PermissionResolver;
import com.platform.auth.common.security.ResolvedPermissions;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Objects;

/**
 * Use case returning the caller's current roles and the union of role
 * permissions, resolved from the database through the shared resolution path.
 *
 * <p>Guaranteed to return the same permission set as the {@code /me} use case
 * since both share the same {@link PermissionResolver}.</p>
 */
@Service
public class GetEffectivePermissions {

    private final PermissionResolver permissionResolver;

    public GetEffectivePermissions(PermissionResolver permissionResolver) {
        this.permissionResolver = Objects.requireNonNull(permissionResolver, "permissionResolver must not be null");
    }

    /**
     * Resolves the caller's current roles and effective permission union.
     *
     * @param callerUserId the authenticated caller's user id
     * @return the lightweight roles/permissions result
     */
    @Transactional(readOnly = true)
    public EffectivePermissionsResult execute(String callerUserId) {
        Objects.requireNonNull(callerUserId, "callerUserId must not be null");
        ResolvedPermissions resolved = permissionResolver.resolveFor(callerUserId);
        return EffectivePermissionsResult.of(
                resolved.userId(), resolved.roles(), resolved.permissions());
    }
}
