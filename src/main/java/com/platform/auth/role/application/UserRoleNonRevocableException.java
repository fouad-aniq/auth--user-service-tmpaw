package com.platform.auth.role.application;

/**
 * Thrown when a caller attempts to revoke the {@code USER} role.
 *
 * <p>Every user holds at least one role and the {@code USER} role can never be
 * revoked from anyone. Surfaced as a 400 {@code USER_ROLE_NON_REVOCABLE}
 * business-invariant violation, not an authorization failure.</p>
 */
public class UserRoleNonRevocableException extends RuntimeException {

    public static final String CODE = "USER_ROLE_NON_REVOCABLE";

    public UserRoleNonRevocableException() {
        super("The USER role can never be revoked.");
    }
}
