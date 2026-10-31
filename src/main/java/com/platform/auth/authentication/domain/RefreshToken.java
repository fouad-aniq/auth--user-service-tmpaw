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
 *
 * <p>Rotation bookkeeping: {@code usedAt} marks the single-use consumption
 * moment, {@code rotatedToId} points at the successor token in the chain, and
 * {@code version} is the optimistic-locking version so exactly one concurrent
 * rotation succeeds — the loser is treated as replay.</p>
 */
public final class RefreshToken {

    private final RefreshTokenId id;
    private final UserId userId;
    private final String tokenHash;
    private final TokenFamilyId familyId;
    private final Instant issuedAt;
    private final Instant expiresAt;
    private boolean revoked;
    private Instant usedAt;
    private RefreshTokenId rotatedToId;
    private long version;

    private RefreshToken(RefreshTokenId id, UserId userId, String tokenHash,
                         TokenFamilyId familyId, Instant issuedAt, Instant expiresAt,
                         boolean revoked, Instant usedAt, RefreshTokenId rotatedToId, long version) {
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
        this.usedAt = usedAt;
        this.rotatedToId = rotatedToId;
        this.version = version;
    }

    /**
     * Factory used at issuance: creates an active token with hash-only storage.
     */
    public static RefreshToken issue(UserId userId, String tokenHash, TokenFamilyId familyId,
                                     Instant issuedAt, Instant expiresAt) {
        return new RefreshToken(RefreshTokenId.generate(), userId, tokenHash, familyId,
                issuedAt, expiresAt, false, null, null, 0L);
    }

    /**
     * Reconstitutes a RefreshToken from persistence. Used by the mapper only.
     */
    public static RefreshToken reconstitute(RefreshTokenId id, UserId userId, String tokenHash,
                                            TokenFamilyId familyId, Instant issuedAt,
                                            Instant expiresAt, boolean revoked,
                                            Instant usedAt, RefreshTokenId rotatedToId, long version) {
        return new RefreshToken(id, userId, tokenHash, familyId, issuedAt, expiresAt,
                revoked, usedAt, rotatedToId, version);
    }

    /**
     * Consumes the token (single-use semantics): the old token stops working the
     * moment it is exchanged. Irreversible.
     *
     * @param at        the consumption instant
     * @param successor the successor token id in the rotation chain
     */
    public void markUsed(Instant at, RefreshTokenId successor) {
        if (this.usedAt != null) {
            throw new IllegalStateException("Refresh token has already been used");
        }
        this.usedAt = Objects.requireNonNull(at, "at must not be null");
        this.rotatedToId = Objects.requireNonNull(successor, "successor must not be null");
    }

    /**
     * Revokes the token. Irreversible once true.
     */
    public void revoke() {
        this.revoked = true;
    }

    public boolean isUsed() {
        return usedAt != null;
    }

    /**
     * @param at the instant to test
     * @return true when the token is neither revoked, used, nor expired at the given instant
     */
    public boolean isActiveAt(Instant at) {
        return !revoked && usedAt == null && at.isBefore(expiresAt);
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

    public Instant usedAt() {
        return usedAt;
    }

    public RefreshTokenId rotatedToId() {
        return rotatedToId;
    }

    public long version() {
        return version;
    }
}
