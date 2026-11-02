package com.platform.auth.authentication.domain;

import com.platform.auth.user.domain.UserId;

import java.time.Instant;
import java.util.Objects;

/**
 * Single-use, short-lived proof of email ownership used to authorize a
 * password change.
 *
 * <p>Only the SHA-256 hash of the emailed token is persisted; the plaintext
 * exists solely inside the (stubbed) reset link and is never stored or logged.
 * A token is usable only while it is unconsumed and unexpired; consumption is
 * irreversible.</p>
 */
public final class PasswordResetToken {

    private final ResetTokenId id;
    private final UserId userId;
    private final String tokenHash;
    private final Instant expiresAt;
    private boolean consumed;

    private PasswordResetToken(ResetTokenId id,
                               UserId userId,
                               String tokenHash,
                               Instant expiresAt,
                               boolean consumed) {
        this.id = Objects.requireNonNull(id, "id must not be null");
        this.userId = Objects.requireNonNull(userId, "userId must not be null");
        this.tokenHash = Objects.requireNonNull(tokenHash, "tokenHash must not be null");
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt must not be null");
        this.consumed = consumed;
    }

    /**
     * Issues a new single-use reset token.
     *
     * @param userId    the owning user
     * @param tokenHash the SHA-256 hash of the emailed token
     * @param issuedAt  the issue timestamp
     * @param expiresAt the expiry instant; must be strictly after {@code issuedAt}
     * @return a new unconsumed token
     */
    public static PasswordResetToken issue(UserId userId, String tokenHash,
                                           Instant issuedAt, Instant expiresAt) {
        Objects.requireNonNull(issuedAt, "issuedAt must not be null");
        Objects.requireNonNull(expiresAt, "expiresAt must not be null");
        if (!expiresAt.isAfter(issuedAt)) {
            throw new IllegalArgumentException("expiresAt must be after issuedAt");
        }
        return new PasswordResetToken(ResetTokenId.generate(), userId, tokenHash, expiresAt, false);
    }

    /**
     * Reconstitutes a token from persistence. Used by the mapper only.
     */
    public static PasswordResetToken reconstitute(ResetTokenId id,
                                                  UserId userId,
                                                  String tokenHash,
                                                  Instant expiresAt,
                                                  boolean consumed) {
        return new PasswordResetToken(id, userId, tokenHash, expiresAt, consumed);
    }

    /**
     * Marks the token used. Single-use, irreversible.
     */
    public void consume() {
        this.consumed = true;
    }

    /**
     * @return {@code true} only when the token is not consumed and not expired
     *         at the given instant.
     */
    public boolean isUsableAt(Instant at) {
        Objects.requireNonNull(at, "at must not be null");
        return !consumed && at.isBefore(expiresAt);
    }

    public ResetTokenId id() {
        return id;
    }

    public UserId userId() {
        return userId;
    }

    public String tokenHash() {
        return tokenHash;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    public boolean consumed() {
        return consumed;
    }
}
