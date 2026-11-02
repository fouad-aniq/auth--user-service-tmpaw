package com.platform.auth.role.api;

import com.platform.auth.role.application.EffectivePermissionsResult;

import java.util.Set;

/**
 * HTTP contract for {@code GET /api/v1/auth/permissions}.
 *
 * <p>Lightweight companion returning only roles and permissions; the
 * permission set is identical to the one returned by
 * {@code /api/v1/auth/me} since both share the same resolution path.</p>
 */
public record EffectivePermissionsResponse(
        String userId,
        Set<String> roles,
        Set<String> permissions) {

    public static EffectivePermissionsResponse from(EffectivePermissionsResult result) {
        return new EffectivePermissionsResponse(
                result.userId(),
                result.roles(),
                result.permissions());
    }
}
