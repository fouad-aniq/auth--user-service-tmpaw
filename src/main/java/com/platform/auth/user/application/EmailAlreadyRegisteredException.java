package com.platform.auth.user.application;

/**
 * Thrown when a registration attempt collides with the unique index on the
 * normalized email column. The message is deliberately generic so the API
 * layer can render a non-enumerating conflict response that never confirms
 * whether an account exists.
 */
public class EmailAlreadyRegisteredException extends RuntimeException {

    public static final String CODE = "EMAIL_ALREADY_REGISTERED";

    public EmailAlreadyRegisteredException() {
        super("An account with the provided email already exists");
    }
}
