package com.platform.auth.authentication.api;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Inbound payload for {@code POST /api/v1/auth/password-reset/request}.
 *
 * <p>The email must be a valid RFC 5322 shape and at most 254 characters. No
 * unexpected fields are accepted.</p>
 */
public class PasswordResetRequest {

    @NotBlank
    @Email
    @Size(max = 254)
    private String email;

    public PasswordResetRequest() {
    }

    public PasswordResetRequest(String email) {
        this.email = email;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }
}
