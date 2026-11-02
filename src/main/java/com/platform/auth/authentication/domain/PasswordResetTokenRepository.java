package com.platform.auth.authentication.domain;

import com.platform.auth.user.domain.UserId;

import java.time.Instant;
import java.util.Optional;

/**
 * Domain repository port for {@link PasswordResetToken} persistence.
 *
 * <p>Implementations participate in the caller's application-layer transaction
 * so that token consumption, credential replacement, and session revocation
 * persist atomically.</p>
 */
public interface PasswordResetTokenRepository {

    /**
     * Persists the token, participating in the caller's transaction.
     */
    PasswordResetToken save(PasswordResetToken token);

    /**
     * Finds a token by the SHA-256 hash of the presented plaintext.
     */
    Optional<PasswordResetToken> findByTokenHash(String tokenHash);

    /**
     * Enforces at most one live token per user by consuming any prior
     * unconsumed token for the user.
     *
     * @return the number of rows updated
     */
    int invalidateUnconsumedForUser(UserId userId, Instant at);

    /**
     * Single conditional UPDATE so exactly one concurrent confirmation
     * succeeds.
     *
     * @return the number of rows updated (1 on success, 0 when already consumed)
     */
    int consume(ResetTokenId id, Instant at);
}
