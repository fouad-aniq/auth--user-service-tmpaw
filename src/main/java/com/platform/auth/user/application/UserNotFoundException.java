package com.platform.auth.user.application;

/**
 * Thrown when an admin list/inspect/status target does not exist. Mapped by the
 * global exception handler to a 404 {@code USER_NOT_FOUND} problem.
 */
public class UserNotFoundException extends RuntimeException {

    public static final String CODE = "USER_NOT_FOUND";

    public UserNotFoundException() {
        super("The target user does not exist.");
    }
}
