package com.platform.auth.user.application;

/**
 * Thrown when the submitted tier value is not one of FREE / PRO / ENTERPRISE.
 *
 * <p>Mapped by the global exception handler to a 400 {@code INVALID_TIER}
 * problem.</p>
 */
public class InvalidTierException extends RuntimeException {

    public static final String CODE = "INVALID_TIER";

    public InvalidTierException() {
        super("The submitted tier is not one of FREE, PRO, or ENTERPRISE.");
    }
}
