package com.platform.auth.authentication.api;

import jakarta.validation.constraints.NotBlank;

/**
 * Request body for POST /api/v1/auth/logout. The refresh token (or its session
 * family) is revoked; it is never logged.
 */
public class LogoutRequest {

    @NotBlank
    private String refreshToken;

    public LogoutRequest() {
    }

    public LogoutRequest(String refreshToken) {
        this.refreshToken = refreshToken;
    }

    public String getRefreshToken() {
        return refreshToken;
    }

    public void setRefreshToken(String refreshToken) {
        this.refreshToken = refreshToken;
    }
}
