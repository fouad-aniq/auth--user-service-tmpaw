package com.platform.auth.authentication.domain;

import com.platform.auth.user.domain.UserId;

import java.time.Instant;
import java.util.Objects;

/**
 * Long-lived session credential. Grouped into a token family so that reuse of
 * a rotated token can revoke the entire family (replay detection).
 *
 * <p>Only the hash of the opaque token value is persisted; the plaintext is
 * returned exactly once to the client at issuance and never stored.</p>
 */
public final class RefreshToken {

    private final RefreshTokenId id;
    private final UserId userId;
    private final String tokenHash;
    private final TokenFamilyId familyId;
    private final Instant issuedAt;
    private final Instant expiresAt;
    private boolean revoked;

    private RefreshToken(RefreshTokenId id, UserId userId, String tokenHash,
                         TokenFamilyId familyId, Instant issuedAt, Instant expiresAt, boolean revoked) {
        if (tokenHash == null || tokenHash.isBlank()) {
            throw new IllegalArgumentException("tokenHash must not be blank");
        }
        if (!expiresAt.isAfter(issuedAt)) {
            throw new IllegalArgumentException("expiresAt must be after issuedAt");
        }
        this.id = Objects.requireNonNull(id, "id must not be null");
        this.userId = Objects.requireNonNull(userId, "userId must not be null");
        this.tokenHash = tokenHash;
        this.familyId = Objects.requireNonNull(familyId, "familyId must not be null");
        this.issuedAt = Objects.requireNonNull(issuedAt, "issuedAt must not be null");
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt must not be null");
        this.revoked = revoked;
    }

    /**
     * Factory used at issuance: creates an active token with hash-only storage.
     *
     * @param userId    the owner user
     * @param tokenHash the one-way digest of the opaque plaintext token
     * @param familyId  the rotation-chain family
     * @param issuedAt  the issuance timestamp
     * @param expiresAt the expiry timestamp (issuedAt + 7 days)
     * @return a new active RefreshToken
     */
    public static RefreshToken issue(UserId userId, String tokenHash, TokenFamilyId familyId,
                                     Instant issuedAt, Instant expiresAt) {
        return new RefreshToken(RefreshTokenId.generate(), userId, tokenHash, familyId,
                issuedAt, expiresAt, false);
    }

    /**
     * Reconstitutes a RefreshToken from persistence. Used by the mapper only.
     */
    public static RefreshToken reconstitute(RefreshTokenId id, UserId userId, String tokenHash,
                                            TokenFamilyId familyId, Instant issuedAt,
                                            Instant expiresAt, boolean revoked) {
        return new RefreshToken(id, userId, tokenHash, familyId, issuedAt, expiresAt, revoked);
    }

    /**
     * Marks the token as rotated: the single-use token has been exchanged for a
     * successor in the same family and can never be presented again. Full
     * rotation (successor issuance and family-wide replay revocation) is
     * orchestrated by the token-lifecycle use case.
     */
    public void rotate() {
        this.revoked = true;
    }

    /**
     * Revokes the token. Irreversible once true.
     */
    public void revoke() {
        this.revoked = true;
    }

    /**
     * @param at the instant to test
     * @return true when the token is neither revoked nor expired at the given instant
     */
    public boolean isActiveAt(Instant at) {
        return !revoked && at.isBefore(expiresAt);
    }

    public boolean belongsToFamily(TokenFamilyId familyId) {
        return this.familyId.equals(familyId);
    }

    public RefreshTokenId id() {
        return id;
    }

    public UserId userId() {
        return userId;
    }

    public String tokenHash() {
        return tokenHash;
    }

    public TokenFamilyId familyId() {
        return familyId;
    }

    public Instant issuedAt() {
        return issuedAt;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    public boolean revoked() {
        return revoked;
    }
}
