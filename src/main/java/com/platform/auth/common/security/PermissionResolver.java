package com.platform.auth.common.security;

/**
 * Resolves the caller's current roles and effective permissions from the
 * database.
 *
 * <p>Account state is the truth; the token is only a snapshot. Declared in
 * {@code common/security} and implemented by the role feature module so the
 * JWT filter and the identity endpoints share one resolution path without
 * {@code common} depending on a feature module.</p>
 */
public interface PermissionResolver {

    /**
     * Resolves the caller's current roles and the union of all held roles'
     * permissions, computed on demand with no caching layer.
     *
     * @param userId the caller's user id
     * @return the resolved roles and effective permissions
     */
    ResolvedPermissions resolveFor(String userId);
}
