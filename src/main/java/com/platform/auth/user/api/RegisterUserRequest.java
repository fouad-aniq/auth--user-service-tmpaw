package com.platform.auth.user.api;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Inbound registration payload.
 *
 * <p>Bean Validation enforces the shape of the request at the API boundary;
 * the password policy (letter/digit/equality rules) is enforced by the
 * credential domain service inside the use case.</p>
 */
public record RegisterUserRequest(
        @NotBlank
        @Email
        @Size(max = 254)
        String email,

        @NotBlank
        @Size(min = 1, max = 100)
        String displayName,

        @NotBlank
        @Size(min = 12, max = 100)
        String password) {
}
