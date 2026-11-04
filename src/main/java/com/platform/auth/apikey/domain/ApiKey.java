package com.platform.auth.apikey.domain;

import com.platform.auth.user.domain.UserId;

import java.time.Instant;
import java.util.Objects;

/**
 * Machine-client credential aggregate.
 *
 * <p>The plaintext secret is shown exactly once at creation; only a hash is
 * persisted. REVOKED and EXPIRED are terminal and irreversible.</p>
 */
public class ApiKey {

    private static final int MAX_LABEL_LENGTH = 100;

    private final ApiKeyId id;
    private final UserId userId;
    private final String label;
    private final ApiKeyPrefix prefix;
    private final ApiKeyHash keyHash;
    private ApiKeyStatus status;
    private final Instant createdAt;
    private final Instant expiresAt;
    private Instant lastUsedAt;

    private ApiKey(ApiKeyId id,
                   UserId userId,
                   String label,
                   ApiKeyPrefix prefix,
                   ApiKeyHash keyHash,
                   ApiKeyStatus status,
                   Instant createdAt,
                   Instant expiresAt,
                   Instant lastUsedAt) {
        this.id = Objects.requireNonNull(id, "ApiKey id must not be null");
        this.userId = Objects.requireNonNull(userId, "ApiKey userId must not be null");
        this.label = normalizeLabel(label);
        this.prefix = Objects.requireNonNull(prefix, "ApiKey prefix must not be null");
        this.keyHash = Objects.requireNonNull(keyHash, "ApiKey keyHash must not be null");
        this.status = Objects.requireNonNull(status, "ApiKey status must not be null");
        this.createdAt = Objects.requireNonNull(createdAt, "ApiKey createdAt must not be null");
        this.expiresAt = Objects.requireNonNull(expiresAt, "ApiKey expiresAt must not be null");
        this.lastUsedAt = lastUsedAt;
        if (!expiresAt.isAfter(createdAt)) {
            throw new IllegalArgumentException("ApiKey expiresAt must be after createdAt");
        }
    }

    /**
     * Factory for a new ACTIVE key; validates expiresAt > createdAt.
     */
    public static ApiKey create(ApiKeyId id,
                                UserId userId,
                                String label,
                                ApiKeyPrefix prefix,
                                ApiKeyHash keyHash,
                                Instant createdAt,
                                Instant expiresAt) {
        return new ApiKey(id, userId, label, prefix, keyHash,
                ApiKeyStatus.ACTIVE, createdAt, expiresAt, null);
    }

    /**
     * Factory for loading persisted keys; validates expiresAt > createdAt.
     */
    public static ApiKey reconstitute(ApiKeyId id,
                                      UserId userId,
                                      String label,
                                      ApiKeyPrefix prefix,
                                      ApiKeyHash keyHash,
                                      ApiKeyStatus status,
                                      Instant createdAt,
                                      Instant expiresAt,
                                      Instant lastUsedAt) {
        return new ApiKey(id, userId, label, prefix, keyHash, status, createdAt, expiresAt, lastUsedAt);
    }

    /**
     * ACTIVE -> REVOKED; immediate and irreversible. Idempotent: a no-op when
     * the key is already in a terminal state so a second revoke still succeeds.
     */
    public void revoke() {
        if (status.isTerminal()) {
            return;
        }
        this.status = ApiKeyStatus.REVOKED;
    }

    /**
     * True only when status is ACTIVE and at is before expiresAt.
     */
    public boolean isUsableAt(Instant at) {
        Objects.requireNonNull(at, "Instant at must not be null");
        return status == ApiKeyStatus.ACTIVE && at.isBefore(expiresAt);
    }

    /**
     * Prefix match plus constant-time hash verification; a revoked or expired key
     * fails exactly like an unknown key.
     */
    public boolean matches(String rawSecret) {
        if (rawSecret == null || rawSecret.isEmpty()) {
            return false;
        }
        if (!prefix.matches(rawSecret)) {
            return false;
        }
        return keyHash.verify(rawSecret);
    }

    /**
     * Updates lastUsedAt; reserved for the API-key authentication ticket.
     */
    public void recordUsed(Instant at) {
        Objects.requireNonNull(at, "Instant at must not be null");
        this.lastUsedAt = at;
    }

    private static String normalizeLabel(String label) {
        if (label == null) {
            return null;
        }
        String trimmed = label.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        if (trimmed.length() > MAX_LABEL_LENGTH) {
            throw new IllegalArgumentException("ApiKey label must not exceed 100 characters");
        }
        return trimmed;
    }

    public ApiKeyId id() {
        return id;
    }

    public UserId userId() {
        return userId;
    }

    public String label() {
        return label;
    }

    public ApiKeyPrefix prefix() {
        return prefix;
    }

    public ApiKeyHash keyHash() {
        return keyHash;
    }

    public ApiKeyStatus status() {
        return status;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    public Instant lastUsedAt() {
        return lastUsedAt;
    }
}
