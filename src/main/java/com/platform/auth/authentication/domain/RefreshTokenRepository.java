package com.platform.auth.authentication.domain;

import com.platform.auth.user.domain.UserId;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Domain repository port for {@link RefreshToken} persistence.
 * Implemented by the infrastructure layer; framework-free by design.
 *
 * <p>{@link #save(RefreshToken)} is optimistic-lock aware: a concurrent-
 * modification failure signals a racing rotation and is handled as replay by
 * the caller.</p>
 */
public interface RefreshTokenRepository {

    /**
     * Persists the refresh token (hash only), participating in the caller's
     * transaction. Optimistic-lock failures propagate so the use case can treat
     * the losing rotation as replay.
     */
    RefreshToken save(RefreshToken refreshToken);

    /**
     * Atomically consumes the token under optimistic lock: succeeds only when
     * the row still carries {@code expectedVersion} and is neither revoked nor
     * already used. Returns the number of rows updated — {@code 0} means a
     * concurrent rotation (or a racing logout) won the race and the caller must
     * treat the request as replay. Deliberately returns a count instead of
     * throwing so no exception crosses an inner transactional boundary and the
     * caller's family-revocation writes still commit.
     */
    int markUsed(RefreshTokenId id, long expectedVersion, Instant usedAt, RefreshTokenId successorId);

    Optional<RefreshToken> findById(RefreshTokenId id);

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    List<RefreshToken> findByUserId(UserId userId);

    /**
     * Loads the full rotation chain for whole-family revocation.
     */
    List<RefreshToken> findByFamilyId(TokenFamilyId familyId);

    /**
     * Atomic single-UPDATE revocation of the entire session family.
     *
     * @return the number of rows updated
     */
    int revokeByFamilyId(TokenFamilyId familyId, Instant at);

    /**
     * Atomic single-UPDATE bulk revocation of every refresh token for the
     * account (logout-all).
     *
     * @return the number of rows updated
     */
    int revokeByUserId(UserId userId, Instant at);
}
