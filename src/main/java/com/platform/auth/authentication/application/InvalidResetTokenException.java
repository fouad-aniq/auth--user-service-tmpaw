package com.platform.auth.authentication.application;

/**
 * Generic, non-enumerating failure for every reset-confirm path: unknown,
 * expired, already-consumed, and ineligible-account tokens all throw this
 * exception so the failure modes are indistinguishable.
 *
 * <p>Mapped by the global exception handler to a byte-identical 400
 * {@code INVALID_RESET_TOKEN} problem.</p>
 */
public class InvalidResetTokenException extends RuntimeException {

    public static final String CODE = "INVALID_RESET_TOKEN";

    public InvalidResetTokenException() {
        super("The reset token is not valid.");
    }
}
