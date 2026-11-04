package com.platform.auth.user.domain;

import com.platform.auth.role.domain.RoleName;

import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Aggregate root for the identity bounded context.
 *
 * <p>All mutations to a user's status, tier, roles, or lockout state pass
 * through this aggregate so that invariants cannot be bypassed. The aggregate
 * is versioned for optimistic concurrency; the {@code version} field is
 * managed by persistence and is not mutated by domain behaviour.</p>
 */
public class User {

    private final UserId id;
    private final Email email;
    private String displayName;
    private AccountStatus status;
    private UserTier tier;
    private Set<RoleName> roles;
    private int failedLoginAttempts;
    private Instant lockedUntil;
    private final Instant createdAt;
    private Instant lastLoginAt;
    private String changedBy;
    private Instant changedAt;
    private long version;

    private User(UserId id,
                 Email email,
                 String displayName,
                 AccountStatus status,
                 UserTier tier,
                 Set<RoleName> roles,
                 int failedLoginAttempts,
                 Instant lockedUntil,
                 Instant createdAt,
                 Instant lastLoginAt,
                 String changedBy,
                 Instant changedAt,
                 long version) {
        this.id = Objects.requireNonNull(id, "id must not be null");
        this.email = Objects.requireNonNull(email, "email must not be null");
        this.displayName = Objects.requireNonNull(displayName, "displayName must not be null");
        this.status = Objects.requireNonNull(status, "status must not be null");
        this.tier = Objects.requireNonNull(tier, "tier must not be null");
        this.roles = roles == null || roles.isEmpty()
                ? EnumSet.of(RoleName.USER)
                : EnumSet.copyOf(roles);
        this.failedLoginAttempts = failedLoginAttempts;
        this.lockedUntil = lockedUntil;
        this.createdAt = Objects.requireNonNull(createdAt, "createdAt must not be null");
        this.lastLoginAt = lastLoginAt;
        this.changedBy = changedBy;
        this.changedAt = changedAt;
        this.version = version;
    }

    /**
     * Factory used at registration: creates a new account in
     * {@link AccountStatus#PENDING_VERIFICATION} with the {@link RoleName#USER}
     * role and the {@link UserTier#FREE} tier.
     */
    public static User register(Email email, String displayName, Instant registeredAt) {
        Objects.requireNonNull(email, "email must not be null");
        Objects.requireNonNull(registeredAt, "registeredAt must not be null");
        String normalizedDisplayName = normalizeDisplayName(displayName);
        return new User(
                UserId.generate(),
                email,
                normalizedDisplayName,
                AccountStatus.PENDING_VERIFICATION,
                UserTier.FREE,
                EnumSet.of(RoleName.USER),
                0,
                null,
                registeredAt,
                null,
                null,
                null,
                0L);
    }

    /**
     * Reconstitution factory used by the persistence adapter when loading an
     * existing aggregate. No invariants are re-validated beyond null checks;
     * the persisted state is assumed to be consistent.
     */
    public static User reconstitute(UserId id,
                                    Email email,
                                    String displayName,
                                    AccountStatus status,
                                    UserTier tier,
                                    Set<RoleName> roles,
                                    int failedLoginAttempts,
                                    Instant lockedUntil,
                                    Instant createdAt,
                                    Instant lastLoginAt,
                                    String changedBy,
                                    Instant changedAt,
                                    long version) {
        return new User(id, email, displayName, status, tier, roles,
                failedLoginAttempts, lockedUntil, createdAt, lastLoginAt,
                changedBy, changedAt, version);
    }

    public void verifyEmail() {
        transitionTo(AccountStatus.ACTIVE);
    }

    /**
     * Records a successful authentication: resets the failed-attempt counter,
     * stamps {@code lastLoginAt}, and self-heals a {@link AccountStatus#LOCKED}
     * account back to {@link AccountStatus#ACTIVE} once the lockout window has
     * elapsed.
     */
    public void recordSuccessfulLogin(Instant at) {
        Objects.requireNonNull(at, "at must not be null");
        if (status == AccountStatus.LOCKED && lockedUntil != null && !at.isBefore(lockedUntil)) {
            transitionTo(AccountStatus.ACTIVE);
        }
        this.failedLoginAttempts = 0;
        this.lockedUntil = null;
        this.lastLoginAt = at;
    }

    /**
     * Records a failed authentication by incrementing the consecutive-failure
     * counter. The authentication module's {@code LockoutPolicy} decides when
     * the threshold triggers {@link #lock(Instant)}; a locked account ignores
     * further failures because the lockout window is already active.
     */
    public void recordFailedLogin(Instant at) {
        Objects.requireNonNull(at, "at must not be null");
        if (status == AccountStatus.LOCKED) {
            return;
        }
        this.failedLoginAttempts = this.failedLoginAttempts + 1;
    }

    /**
     * Locks the account until the given instant: sets {@code status = LOCKED}
     * and {@code lockedUntil = until} (failure time + 15 minutes). Enforces the
     * permitted ACTIVE → LOCKED transition inside the aggregate root so the
     * lockout invariant cannot be bypassed; the lock self-heals through
     * {@link #unlock()} or a successful login once the window has elapsed.
     *
     * @param until the instant at which the lockout window expires
     */
    public void lock(Instant until) {
        Objects.requireNonNull(until, "until must not be null");
        this.lockedUntil = until;
        transitionTo(AccountStatus.LOCKED);
    }

    public void unlock() {
        transitionTo(AccountStatus.ACTIVE);
        this.failedLoginAttempts = 0;
        this.lockedUntil = null;
    }

    /**
     * Resets the failed-attempt counter to zero, clears {@code lockedUntil},
     * and returns a {@link AccountStatus#LOCKED} account to
     * {@link AccountStatus#ACTIVE}. Invoked after a successful password reset
     * so the user can log in with the new password immediately.
     */
    public void clearLockoutState() {
        this.failedLoginAttempts = 0;
        this.lockedUntil = null;
        if (status == AccountStatus.LOCKED) {
            transitionTo(AccountStatus.ACTIVE);
        }
    }

    /**
     * Applies a status transition only when {@link AccountStatus#canTransitionTo}
     * holds; illegal jumps throw {@link IllegalStateException} which the
     * application layer maps to the stable INVALID_STATUS_TRANSITION code.
     * Records {@code changedBy} and {@code changedAt} for the audit trail.
     * Terminal states stay terminal.
     */
    public void changeStatus(AccountStatus next, String changedBy, Instant at) {
        Objects.requireNonNull(next, "next status must not be null");
        Objects.requireNonNull(at, "at must not be null");
        if (!status.canTransitionTo(next)) {
            throw new IllegalStateException(
                    "Invalid account status transition: " + status + " -> " + next);
        }
        this.status = next;
        this.changedBy = changedBy;
        this.changedAt = at;
    }

    /**
     * Changes the commercial tier. Enforces the no-op rule inside the aggregate
     * (same tier → {@link TierUnchangedException}, no write) and records
     * {@code changedBy} + {@code changedAt} for audit. The new tier flows into
     * the tier claim of newly issued access tokens with no change to the token
     * contract.
     */
    public void changeTier(UserTier newTier, String changedBy, Instant at) {
        Objects.requireNonNull(newTier, "newTier must not be null");
        Objects.requireNonNull(at, "at must not be null");
        if (this.tier == newTier) {
            throw new TierUnchangedException();
        }
        this.tier = newTier;
        this.changedBy = changedBy;
        this.changedAt = at;
    }

    public void grantRole(RoleName role) {
        Objects.requireNonNull(role, "role must not be null");
        this.roles.add(role);
    }

    /**
     * Revokes a role. The {@link RoleName#USER} role is non-revocable.
     */
    public void revokeRole(RoleName role) {
        Objects.requireNonNull(role, "role must not be null");
        if (role == RoleName.USER) {
            throw new IllegalStateException("The USER role is non-revocable");
        }
        this.roles.remove(role);
    }

    public void suspend() {
        transitionTo(AccountStatus.SUSPENDED);
    }

    public void reactivate() {
        transitionTo(AccountStatus.ACTIVE);
    }

    public void requestDeletion() {
        transitionTo(AccountStatus.PENDING_DELETION);
    }

    public boolean isLocked(Instant at) {
        Objects.requireNonNull(at, "at must not be null");
        return status == AccountStatus.LOCKED && lockedUntil != null && at.isBefore(lockedUntil);
    }

    /**
     * @return {@code true} only when the account is {@link AccountStatus#ACTIVE}
     *         and not currently locked.
     */
    public boolean canAuthenticate(Instant at) {
        Objects.requireNonNull(at, "at must not be null");
        return status.canAuthenticate() && !isLocked(at);
    }

    private void transitionTo(AccountStatus next) {
        Objects.requireNonNull(next, "next status must not be null");
        if (!status.canTransitionTo(next)) {
            throw new IllegalStateException(
                    "Invalid account status transition: " + status + " -> " + next);
        }
        this.status = next;
    }

    private static String normalizeDisplayName(String displayName) {
        if (displayName == null) {
            throw new IllegalArgumentException("displayName must not be null");
        }
        String trimmed = displayName.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("displayName must not be blank");
        }
        if (trimmed.length() > 100) {
            throw new IllegalArgumentException("displayName must not exceed 100 characters");
        }
        return trimmed;
    }

    public UserId id() {
        return id;
    }

    public Email email() {
        return email;
    }

    public String displayName() {
        return displayName;
    }

    public AccountStatus status() {
        return status;
    }

    public UserTier tier() {
        return tier;
    }

    public Set<RoleName> roles() {
        return Collections.unmodifiableSet(roles);
    }

    public int failedLoginAttempts() {
        return failedLoginAttempts;
    }

    public Instant lockedUntil() {
        return lockedUntil;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant lastLoginAt() {
        return lastLoginAt;
    }

    public String changedBy() {
        return changedBy;
    }

    public Instant changedAt() {
        return changedAt;
    }

    public long version() {
        return version;
    }
}
