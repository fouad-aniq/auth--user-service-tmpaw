package com.platform.auth.user.application;

/**
 * Thrown when an optimistic-lock conflict is detected on the user aggregate.
 * Mapped by the global exception handler to a 409 {@code CONCURRENT_MODIFICATION}
 * problem; the caller may retry.
 */
public class ConcurrentUserModificationException extends RuntimeException {

    public static final String CODE = "CONCURRENT_MODIFICATION";

    public ConcurrentUserModificationException() {
        super("The user was modified concurrently. Please retry the operation.");
    }

    public ConcurrentUserModificationException(Throwable cause) {
        super("The user was modified concurrently. Please retry the operation.", cause);
    }
}
