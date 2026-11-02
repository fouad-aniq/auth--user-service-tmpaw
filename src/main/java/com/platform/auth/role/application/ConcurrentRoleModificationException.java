package com.platform.auth.role.application;

/**
 * Thrown when optimistic locking ({@code @Version} on the user aggregate)
 * detects a concurrent role mutation conflict.
 *
 * <p>Surfaced as a 409 {@code CONCURRENT_MODIFICATION} problem.</p>
 */
public class ConcurrentRoleModificationException extends RuntimeException {

    public static final String CODE = "CONCURRENT_MODIFICATION";

    public ConcurrentRoleModificationException() {
        super("The user was modified concurrently. Please retry the operation.");
    }

    public ConcurrentRoleModificationException(Throwable cause) {
        super("The user was modified concurrently. Please retry the operation.", cause);
    }
}
