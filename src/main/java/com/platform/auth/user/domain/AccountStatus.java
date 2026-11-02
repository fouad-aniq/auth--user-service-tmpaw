package com.platform.auth.user.domain;

import java.util.EnumSet;
import java.util.Set;

/**
 * Lifecycle state of a user account.
 *
 * <p>Transitions are explicit and restricted. {@link #DELETED} is terminal.
 * The permitted transitions are:</p>
 * <ul>
 *   <li>PENDING_VERIFICATION -&gt; ACTIVE</li>
 *   <li>ACTIVE -&gt; LOCKED</li>
 *   <li>LOCKED -&gt; ACTIVE</li>
 *   <li>ACTIVE -&gt; SUSPENDED</li>
 *   <li>SUSPENDED -&gt; ACTIVE</li>
 *   <li>ACTIVE -&gt; PENDING_DELETION</li>
 *   <li>PENDING_DELETION -&gt; DELETED</li>
 * </ul>
 */
public enum AccountStatus {

    PENDING_VERIFICATION,
    ACTIVE,
    LOCKED,
    SUSPENDED,
    PENDING_DELETION,
    DELETED;

    /**
     * @return {@code true} only for {@link #ACTIVE}; a locked account is not
     *         considered able to authenticate even though it is not suspended.
     */
    public boolean canAuthenticate() {
        return this == ACTIVE;
    }

    /**
     * @return {@code true} when a transition from this state to {@code next} is permitted.
     */
    public boolean canTransitionTo(AccountStatus next) {
        if (next == null) {
            return false;
        }
        return allowedTransitions().contains(next);
    }

    /**
     * @return {@code true} for {@link #SUSPENDED}, {@link #PENDING_DELETION}, and
     *         {@link #DELETED}; transitions into a blocking state revoke all
     *         sessions.
     */
    public boolean isBlocking() {
        return this == SUSPENDED || this == PENDING_DELETION || this == DELETED;
    }

    /**
     * @return {@code true} only for {@link #DELETED}; terminal states stay terminal.
     */
    public boolean isTerminal() {
        return this == DELETED;
    }

    private Set<AccountStatus> allowedTransitions() {
        return switch (this) {
            case PENDING_VERIFICATION -> EnumSet.of(ACTIVE);
            case ACTIVE -> EnumSet.of(LOCKED, SUSPENDED, PENDING_DELETION);
            case LOCKED -> EnumSet.of(ACTIVE);
            case SUSPENDED -> EnumSet.of(ACTIVE);
            case PENDING_DELETION -> EnumSet.of(DELETED);
            case DELETED -> EnumSet.noneOf(AccountStatus.class);
        };
    }
}
