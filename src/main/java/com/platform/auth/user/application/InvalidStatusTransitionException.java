package com.platform.auth.user.application;

/**
 * Thrown when an account-status change requests an illegal transition. Mapped
 * by the global exception handler to a 409 {@code INVALID_STATUS_TRANSITION}
 * problem. Terminal states stay terminal.
 */
public class InvalidStatusTransitionException extends RuntimeException {

    public static final String CODE = "INVALID_STATUS_TRANSITION";

    public InvalidStatusTransitionException() {
        super("The requested account status transition is not permitted.");
    }
}
