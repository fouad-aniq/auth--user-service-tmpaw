package com.platform.auth.authentication.api;

/**
 * Response body for {@code POST /api/v1/auth/password-reset/request}.
 *
 * <p>The message is identical whether or not the email is registered, so the
 * endpoint never leaks account existence.</p>
 */
public class PasswordResetResponse {

    private static final String MESSAGE = "If the email is registered, a reset link has been sent.";

    private final String message;

    private PasswordResetResponse(String message) {
        this.message = message;
    }

    /**
     * Builds the identical 202 response returned for registered and
     * unregistered emails alike (non-enumeration).
     */
    public static PasswordResetResponse accepted() {
        return new PasswordResetResponse(MESSAGE);
    }

    public String getMessage() {
        return message;
    }
}
