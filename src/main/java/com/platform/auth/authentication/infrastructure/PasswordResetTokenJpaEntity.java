package com.platform.auth.authentication.infrastructure;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/**
 * JPA mapping of the {@code auth_schema.password_reset_tokens} table.
 *
 * <p>Only the SHA-256 digest of the emailed token is persisted; the plaintext
 * never reaches the database. The {@code consumed} flag is the single-use
 * marker; the partial index on {@code user_id WHERE consumed = false} supports
 * the at-most-one-live-token-per-user invalidation lookup.</p>
 */
@Entity
@Table(name = "password_reset_tokens", schema = "auth_schema")
public class PasswordResetTokenJpaEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "user_id", nullable = false)
    private UUID userId;

    @Column(name = "token_hash", nullable = false, unique = true)
    private String tokenHash;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "consumed", nullable = false)
    private boolean consumed;

    protected PasswordResetTokenJpaEntity() {
    }

    public PasswordResetTokenJpaEntity(UUID id,
                                       UUID userId,
                                       String tokenHash,
                                       Instant expiresAt,
                                       boolean consumed) {
        this.id = id;
        this.userId = userId;
        this.tokenHash = tokenHash;
        this.expiresAt = expiresAt;
        this.consumed = consumed;
    }

    public UUID getId() {
        return id;
    }

    public UUID getUserId() {
        return userId;
    }

    public String getTokenHash() {
        return tokenHash;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public boolean isConsumed() {
        return consumed;
    }
}
