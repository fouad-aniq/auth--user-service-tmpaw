package com.platform.auth.role.application;

/**
 * Thrown when a grant or revoke request names a role that is not in the seeded
 * catalogue.
 *
 * <p>The catalogue is fixed ({@code USER}, {@code ADMIN}) and not
 * runtime-editable; unknown role names are rejected with a 400
 * {@code UNKNOWN_ROLE} problem and never silently ignored.</p>
 */
public class UnknownRoleException extends RuntimeException {

    public static final String CODE = "UNKNOWN_ROLE";

    public UnknownRoleException() {
        super("The requested role is not recognized.");
    }
}
