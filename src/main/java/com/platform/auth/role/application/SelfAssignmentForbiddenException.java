package com.platform.auth.role.application;

/**
 * Thrown when a caller attempts to grant or revoke a role for themselves.
 *
 * <p>Surfaced as a 403 {@code SELF_ASSIGNMENT_FORBIDDEN} problem. The problem
 * detail never reveals whether the caller already holds the role.</p>
 */
public class SelfAssignmentForbiddenException extends RuntimeException {

    public static final String CODE = "SELF_ASSIGNMENT_FORBIDDEN";

    public SelfAssignmentForbiddenException() {
        super("A caller cannot grant or revoke a role for themselves.");
    }
}
