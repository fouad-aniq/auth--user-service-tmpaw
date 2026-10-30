package com.platform.auth.authentication.application;

/**
 * Thrown for every authentication failure that must not disclose account
 * existence: unknown email, wrong password, and suspended/pending accounts all
 * raise this exception with an identical message so the rendered problem is
 * byte-identical across failure modes.
 */
public class InvalidCredentialsException extends RuntimeException {

    public static final String CODE = "INVALID_CREDENTIALS";

    public InvalidCredentialsException() {
        super("Authentication failed. Check your credentials and try again.");
    }
}
