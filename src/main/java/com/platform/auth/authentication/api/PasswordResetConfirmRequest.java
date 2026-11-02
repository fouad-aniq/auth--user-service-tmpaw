package com.platform.auth.authentication.api;

import jakarta.validation.constraints.NotBlank;

/**
 * Inbound payload for {@code POST /api/v1/auth/password-reset/confirm}.
 *
 * <p>The token is an opaque single-use reset token; the new password must meet
 * the password policy. Neither field is ever logged or echoed back.</p>
 */
public class PasswordResetConfirmRequest {

    @NotBlank
    private String token;

    @NotBlank
    private String newPassword;

    public PasswordResetConfirmRequest() {
    }

    public PasswordResetConfirmRequest(String token, String newPassword) {
        this.token = token;
        this.newPassword = newPassword;
    }

    public String getToken() {
        return token;
    }

    public void setToken(String token) {
        this.token = token;
    }

    public String getNewPassword() {
        return newPassword;
    }

    public void setNewPassword(String newPassword) {
        this.newPassword = newPassword;
    }
}
