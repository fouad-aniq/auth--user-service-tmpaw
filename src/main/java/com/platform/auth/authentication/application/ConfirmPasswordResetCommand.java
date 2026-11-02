package com.platform.auth.authentication.application;

import java.util.Arrays;
import java.util.Objects;

/**
 * Application-layer command carrying the password-reset confirmation input.
 * The presented reset token is never logged and the new password is held as a
 * transient {@code char[]} and cleared after use; neither is ever serialized.
 */
public final class ConfirmPasswordResetCommand {

    private final String token;
    private final char[] newPassword;

    private ConfirmPasswordResetCommand(String token, char[] newPassword) {
        this.token = Objects.requireNonNull(token, "token must not be null");
        this.newPassword = newPassword == null ? new char[0] : Arrays.copyOf(newPassword, newPassword.length);
    }

    public static ConfirmPasswordResetCommand of(String token, char[] newPassword) {
        return new ConfirmPasswordResetCommand(token, newPassword);
    }

    public String token() {
        return token;
    }

    public char[] newPassword() {
        return Arrays.copyOf(newPassword, newPassword.length);
    }

    /**
     * Zeroes the backing password array. Called after the reset completes.
     */
    public void clearPassword() {
        Arrays.fill(newPassword, '\u0000');
    }

    @Override
    public String toString() {
        return "ConfirmPasswordResetCommand{token=[PROTECTED], newPassword=[PROTECTED]}";
    }
}
