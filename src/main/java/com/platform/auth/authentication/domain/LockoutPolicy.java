package com.platform.auth.authentication.domain;

import com.platform.auth.user.domain.AccountStatus;
import com.platform.auth.user.domain.User;

import java.time.Duration;
import java.time.Instant;

/**
 * Domain policy governing account lockout. Five consecutive failed attempts
 * lock the account for fifteen minutes; the lock self-heals once the window
 * passes, and a successful login resets the counter. Lock transitions are
 * applied through the User aggregate root so the account state machine
 * cannot be bypassed.
 */
public class LockoutPolicy {

    public static final int MAX_ATTEMPTS = 5;
    public static final Duration LOCK_DURATION = Duration.ofMinutes(15);

    /**
     * @param failedAttempts the current consecutive failure count
     * @return true when the failure threshold has been reached
     */
    public boolean shouldLock(int failedAttempts) {
        return failedAttempts >= MAX_ATTEMPTS;
    }

    /**
     * @param at the instant the lock is applied
     * @return the instant at which the lockout window expires
     */
    public Instant lockedUntil(Instant at) {
        return at.plus(LOCK_DURATION);
    }

    /**
     * @param lockedUntil the lock expiry
     * @param at          the instant to test
     * @return true when the lockout window has elapsed
     */
    public boolean isLockExpired(Instant lockedUntil, Instant at) {
        return lockedUntil != null && !at.isBefore(lockedUntil);
    }

    /**
     * Applies a failed authentication: increments the consecutive-failure
     * counter and, when the threshold is reached, locks the account through
     * the aggregate root. Only an ACTIVE account is locked — suspended,
     * pending-verification, or deleted accounts cannot authenticate, so
     * applying the lock would both violate the account state machine and
     * disclose account state through a differentiated error response.
     *
     * @param user the account
     * @param at   the failure instant
     */
    public void onFailure(User user, Instant at) {
        user.recordFailedLogin(at);
        if (user.status() == AccountStatus.ACTIVE && shouldLock(user.failedLoginAttempts())) {
            user.lock(lockedUntil(at));
        }
    }

    /**
     * Applies a successful authentication: resets the counter and self-heals an
     * expired lock back to ACTIVE.
     *
     * @param user the account
     * @param at   the success instant
     */
    public void onSuccess(User user, Instant at) {
        user.recordSuccessfulLogin(at);
    }
}
