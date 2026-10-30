package com.platform.auth.authentication.application;

import java.time.Instant;
import java.util.Objects;

/**
 * Thrown only after a correct password was supplied for a locked account. The
 * {@code lockedUntil} timestamp is exposed in the 423 problem detail because
 * the caller has already proven knowledge of the credential.
 */
public class AccountLockedException extends RuntimeException {

    public static final String CODE = "ACCOUNT_LOCKED";

    private final Instant lockedUntil;

    public AccountLockedException(Instant lockedUntil) {
        super("The account is temporarily locked.");
        this.lockedUntil = Objects.requireNonNull(lockedUntil, "lockedUntil must not be null");
    }

    public Instant lockedUntil() {
        return lockedUntil;
    }
}
