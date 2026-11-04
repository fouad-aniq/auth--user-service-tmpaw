package com.platform.auth.authentication.api;

import com.platform.auth.authentication.application.AuthenticationResult;

/**
 * 200 OK token-pair contract returned by POST /api/v1/auth/login. The expiry
 * metadata is fixed by the platform token contract: {@code expiresIn} is
 * exactly 900 seconds (15 minutes) and {@code refreshExpiresIn} is exactly
 * 604800 seconds (7 days).
 */
public record LoginResponse(
        String accessToken,
        String tokenType,
        long expiresIn,
        String refreshToken,
        long refreshExpiresIn,
        AuthenticatedUserResponse user) {

    private static final long ACCESS_TOKEN_EXPIRES_IN_SECONDS = 900L;
    private static final long REFRESH_TOKEN_EXPIRES_IN_SECONDS = 604800L;

    public static LoginResponse from(AuthenticationResult result) {
        return new LoginResponse(
                result.accessToken(),
                "Bearer",
                ACCESS_TOKEN_EXPIRES_IN_SECONDS,
                result.refreshToken(),
                REFRESH_TOKEN_EXPIRES_IN_SECONDS,
                AuthenticatedUserResponse.from(result));
    }
}
