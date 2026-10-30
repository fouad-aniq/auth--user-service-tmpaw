package com.platform.auth.authentication.application;

import java.util.Arrays;
import java.util.Objects;

/**
 * Application-layer command carrying the login input. The password is held as
 * a transient {@code char[]} and cleared after use; it is never logged or
 * serialized.
 */
public final class AuthenticateUserCommand {

    private final String email;
    private final char[] password;

    private AuthenticateUserCommand(String email, char[] password) {
        this.email = Objects.requireNonNull(email, "email must not be null");
        this.password = password == null ? new char[0] : Arrays.copyOf(password, password.length);
    }

    public static AuthenticateUserCommand of(String email, char[] password) {
        return new AuthenticateUserCommand(email, password);
    }

    public String email() {
        return email;
    }

    public char[] password() {
        return Arrays.copyOf(password, password.length);
    }

    /**
     * Zeroes the backing password array. Called after authentication completes.
     */
    public void clearPassword() {
        java.util.Arrays.fill(password, '\u0000');
    }

    @Override
    public String toString() {
        return "AuthenticateUserCommand{email='" + email + "', password=[PROTECTED]}";
    }
}
