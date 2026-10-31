package com.platform.auth.token.domain;

import com.platform.auth.authentication.domain.TokenFamilyId;

import java.time.Duration;
import java.time.Instant;

/**
 * Domain port for the Redis-backed revocation store. Backs three concerns:
 *
 * <ul>
 *   <li>Access-token blacklist — one entry per revoked {@code jti}, TTL equal
 *       to the token's remaining lifetime so entries expire automatically.</li>
 *   <li>User-level session revocation marker — one entry per user recording the
 *       moment all sessions were invalidated, bounded TTL.</li>
 *   <li>Refresh-token state — used/revoked status so a rotated token can never
 *       be replayed.</li>
 * </ul>
 *
 * <p>All writes are idempotent: a retried logout or duplicate request is
 * harmless. Implementations throw {@code RevocationStoreUnavailableException}
 * when the store is unreachable so revocation-sensitive callers fail closed.</p>
 */
public interface RevocationStore {

    /**
     * Revokes an access token by jti. TTL equals the token's remaining lifetime
     * so entries expire automatically with no manual cleanup.
     */
    void blacklist(TokenId jti, Duration remainingLifetime);

    /**
     * @return true when the jti is present in the blacklist
     */
    boolean isBlacklisted(String jti);

    /**
     * Tracks each access token issued within a session family (TTL bounded by
     * the access-token lifetime) so whole-family revocation can blacklist
     * outstanding access tokens.
     */
    void recordIssuedAccessToken(TokenId jti, TokenFamilyId familyId, Duration ttl);

    /**
     * Atomic whole-session-family revocation: blacklists the family's
     * outstanding access-token jtis and marks its refresh-token state revoked.
     */
    void revokeSessionFamily(TokenFamilyId familyId);

    /**
     * Idempotent write of the user-level {@code session:revoked:{userId}} marker
     * with a bounded TTL so every access token issued before that moment is
     * treated as revoked.
     */
    void markUserSessionsRevoked(String userId, Duration markerTtl);

    /**
     * @return true when the user-level marker exists and the token's iat
     *         precedes it
     */
    boolean isSessionRevoked(String userId, Instant tokenIssuedAt);

    /**
     * Idempotent write of {@code refresh:state:{tokenHash}} = used so a rotated
     * token can never be replayed.
     */
    void markRefreshTokenUsed(String tokenHash, Duration ttl);

    /**
     * Idempotent write of {@code refresh:state:{tokenHash}} = revoked.
     */
    void markRefreshTokenRevoked(String tokenHash, Duration ttl);

    /**
     * @return true when the refresh-token state is used or revoked (replay
     *         detection)
     */
    boolean isRefreshTokenBlocked(String tokenHash);
}
