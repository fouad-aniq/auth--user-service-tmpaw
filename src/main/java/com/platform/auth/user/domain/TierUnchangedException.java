package com.platform.auth.user.domain;

/**
 * Thrown by {@link User#changeTier} when the requested tier equals the
 * current tier. No write is performed; the API maps this to a 409
 * TIER_UNCHANGED problem.
 */
public class TierUnchangedException extends RuntimeException {

    public static final String CODE = "TIER_UNCHANGED";

    public TierUnchangedException() {
        super("The requested tier is already the current tier.");
    }
}
