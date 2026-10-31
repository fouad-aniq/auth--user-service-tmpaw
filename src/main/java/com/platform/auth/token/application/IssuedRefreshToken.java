package com.platform.auth.token.application;

import com.platform.auth.authentication.domain.RefreshTokenId;
import com.platform.auth.authentication.domain.TokenFamilyId;

import java.time.Instant;
import java.util.Objects;

/**
 * Result of issuing a refresh token: the opaque plaintext (returned exactly
 * once to the client), the persisted hash, the session family, the surrogate
 * row identity (which becomes the predecessor's rotatedToId), and the expiry.
 * The plaintext is never persisted or logged.
 */
public final class IssuedRefreshToken {

    private final RefreshTokenId id;
    private final String plaintext;
    private final String tokenHash;
    private final TokenFamilyId familyId;
    private final Instant expiresAt;

    public IssuedRefreshToken(RefreshTokenId id, String plaintext, String tokenHash,
                              TokenFamilyId familyId, Instant expiresAt) {
        this.id = Objects.requireNonNull(id, "id must not be null");
        this.plaintext = Objects.requireNonNull(plaintext, "plaintext must not be null");
        this.tokenHash = Objects.requireNonNull(tokenHash, "tokenHash must not be null");
        this.familyId = Objects.requireNonNull(familyId, "familyId must not be null");
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    }

    public static IssuedRefreshToken of(RefreshTokenId id, String plaintext, String tokenHash,
                                        TokenFamilyId familyId, Instant expiresAt) {
        return new IssuedRefreshToken(id, plaintext, tokenHash, familyId, expiresAt);
    }

    public RefreshTokenId id() {
        return id;
    }

    public String plaintext() {
        return plaintext;
    }

    public String tokenHash() {
        return tokenHash;
    }

    public TokenFamilyId familyId() {
        return familyId;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    @Override
    public String toString() {
        return "IssuedRefreshToken{[REDACTED], familyId=" + familyId + ", expiresAt=" + expiresAt + "}";
    }
}
