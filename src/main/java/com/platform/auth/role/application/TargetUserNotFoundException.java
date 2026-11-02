package com.platform.auth.role.application;

/**
 * Thrown when the target user of a grant or revoke request does not exist.
 *
 * <p>Surfaced as a 404 {@code USER_NOT_FOUND} problem.</p>
 */
public class TargetUserNotFoundException extends RuntimeException {

    public static final String CODE = "USER_NOT_FOUND";

    public TargetUserNotFoundException() {
        super("The target user does not exist.");
    }
}
