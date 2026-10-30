package com.platform.auth.user.application;

import java.util.Arrays;
import java.util.Objects;

/**
 * Application-layer command carrying the registration input.
 *
 * <p>The raw password is carried as a {@code char[]} so it can be zeroed after
 * hashing. The record's canonical constructor defensively copies the array and
 * {@link #clearPassword()} zeroes the backing array once the use case is done
 * with it.</p>
 */
public record RegisterUserCommand(String email, String displayName, char[] password) {

    public RegisterUserCommand {
        Objects.requireNonNull(email, "email must not be null");
        Objects.requireNonNull(displayName, "displayName must not be null");
        Objects.requireNonNull(password, "password must not be null");
        password = Arrays.copyOf(password, password.length);
    }

    /**
     * Zeroes the backing password array. Called by the use case after hashing.
     */
    public void clearPassword() {
        Arrays.fill(password, '\u0000');
    }

    @Override
    public String toString() {
        return "RegisterUserCommand[email=" + email
                + ", displayName=" + displayName
                + ", password=[REDACTED]]";
    }
}
