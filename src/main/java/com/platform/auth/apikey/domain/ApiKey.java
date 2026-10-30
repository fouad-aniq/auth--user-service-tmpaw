package com.platform.auth.apikey.domain;

import com.platform.auth.user.domain.UserId;

import java.time.Instant;
import java.util.Objects;

/**
 * Machine-client credential aggregate.
 *
 * <p>The plaintext secret is shown exactly once at creation; only a hash is
 * persisted. REVOKED and EXPIRED are terminal and irreversible.
 */
public class ApiKey {

    private final ApiKeyId id;
    private final UserId userId;
    private final ApiKeyPrefix prefix;
    private final ApiKeyHash keyHash;
    private ApiKeyStatus status;
    private final Instant createdAt;
    private final Instant expiresAt;

    private ApiKey(ApiKeyId id,
                   UserId userId,
                   ApiKeyPrefix prefix,
                   ApiKeyHash keyHash,
                   ApiKeyStatus status,
                   Instant createdAt,
                   Instant expiresAt) {
        this.id = Objects.requireNonNull(id, "ApiKey id must not be null");
        this.userId = Objects.requireNonNull(userId, "ApiKey userId must not be null");
        this.prefix = Objects.requireNonNull(prefix, "ApiKey prefix must not be null");
        this.keyHash = Objects.requireNonNull(keyHash, "ApiKey keyHash must not be null");
        this.status = Objects.requireNonNull(status, "ApiKey status must not be null");
        this.createdAt = Objects.requireNonNull(createdAt, "ApiKey createdAt must not be null");
        this.expiresAt = Objects.requireNonNull(expiresAt, "ApiKey expiresAt must not be null");
        if (!expiresAt.isAfter(createdAt)) {
            throw new IllegalArgumentException("ApiKey expiresAt must be after createdAt");
        }
    }

    /**
 * Factory for loading persisted keys; validates expiresAt > createdAt.
 * Creation with secret generation arrives with the future API key generation
 * ticket.
 */
 public static ApiKey reconstitute(ApiKeyId id,
                                      UserId userId,
                                      ApiKeyPrefix prefix,
                                      ApiKeyHash keyHash,
                                      ApiKeyStatus status,
                                      Instant createdAt,
                                      Instant expiresAt) {
        return new ApiKey(id, userId, prefix, keyHash, status, createdAt, expiresAt);
    }

    /**
 * ACTIVE -> REVOKED; immediate and irreversible; rejected once a terminal
 * state is reached.
 */
 public void revoke() {
        if (status.isTerminal()) {
            throw new IllegalStateException(
                    "Cannot revoke an API key in terminal status " + status);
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

    public ApiKeyId id() {
        return id;
    }

    public UserId userId() {
        return userId;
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
}
