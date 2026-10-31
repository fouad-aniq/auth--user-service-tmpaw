package com.platform.auth.authentication.infrastructure;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

import java.time.Instant;
import java.util.UUID;

/**
 * JPA mapping of the {@code auth_schema.refresh_tokens} table. Only the hash of
 * the refresh token is stored; the plaintext is never persisted.
 *
 * <p>Rotation bookkeeping columns ({@code used_at}, {@code rotated_to_id}) and
 * the optimistic-locking {@code version} were added by V4 so exactly one
 * concurrent rotation succeeds.</p>
 */
@Entity
@Table(name = "refresh_tokens", schema = "auth_schema")
public class RefreshTokenJpaEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "user_id", nullable = false)
    private UUID userId;

    @Column(name = "token_hash", nullable = false, unique = true)
    private String tokenHash;

    @Column(name = "family_id", nullable = false)
    private UUID familyId;

    @Column(name = "issued_at", nullable = false)
    private Instant issuedAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "revoked", nullable = false)
    private boolean revoked;

    @Column(name = "used_at")
    private Instant usedAt;

    @Column(name = "rotated_to_id")
    private UUID rotatedToId;

    @Version
    @Column(name = "version", nullable = false)
    private long version;

    protected RefreshTokenJpaEntity() {
    }

    public RefreshTokenJpaEntity(UUID id, UUID userId, String tokenHash, UUID familyId,
                                 Instant issuedAt, Instant expiresAt, boolean revoked,
                                 Instant usedAt, UUID rotatedToId, long version) {
        this.id = id;
        this.userId = userId;
        this.tokenHash = tokenHash;
        this.familyId = familyId;
        this.issuedAt = issuedAt;
        this.expiresAt = expiresAt;
        this.revoked = revoked;
        this.usedAt = usedAt;
        this.rotatedToId = rotatedToId;
        this.version = version;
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

    public UUID getFamilyId() {
        return familyId;
    }

    public Instant getIssuedAt() {
        return issuedAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public boolean isRevoked() {
        return revoked;
    }

    public Instant getUsedAt() {
        return usedAt;
    }

    public UUID getRotatedToId() {
        return rotatedToId;
    }

    public long getVersion() {
        return version;
    }
}
