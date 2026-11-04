package com.platform.auth.authentication.api;

import com.platform.auth.authentication.application.RefreshSessionResult;

/**
 * 200 OK rotated token-pair contract returned by POST /api/v1/auth/refresh. The
 * new access token carries the user's CURRENT roles and tier; the new refresh
 * token is returned exactly once and the presented token is consumed.
 */
public record RefreshResponse(
        String accessToken,
        String tokenType,
        long expiresIn,
        String refreshToken,
        long refreshExpiresIn,
        AuthenticatedUserResponse user) {

    private static final long ACCESS_TOKEN_EXPIRES_IN_SECONDS = 900L;
    private static final long REFRESH_TOKEN_EXPIRES_IN_SECONDS = 604800L;

    public static RefreshResponse from(RefreshSessionResult result) {
        return new RefreshResponse(
                result.accessToken(),
                "Bearer",
                ACCESS_TOKEN_EXPIRES_IN_SECONDS,
                result.refreshToken(),
                REFRESH_TOKEN_EXPIRES_IN_SECONDS,
                AuthenticatedUserResponse.of(result.userId(), result.roles(), result.tier()));
    }
}
