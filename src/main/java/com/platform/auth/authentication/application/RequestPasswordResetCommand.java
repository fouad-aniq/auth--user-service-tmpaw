package com.platform.auth.authentication.application;

import java.util.Objects;

/**
 * Command carrying the raw submitted email for the password-reset request use
 * case. The email is normalized inside the use case.
 */
public final class RequestPasswordResetCommand {

    private final String email;

    private RequestPasswordResetCommand(String email) {
        this.email = Objects.requireNonNull(email, "email must not be null");
    }

    public static RequestPasswordResetCommand of(String email) {
        return new RequestPasswordResetCommand(email);
    }

    public String email() {
        return email;
    }
}
