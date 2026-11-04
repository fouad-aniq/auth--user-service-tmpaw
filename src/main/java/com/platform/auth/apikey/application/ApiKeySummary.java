package com.platform.auth.apikey.application;

import com.platform.auth.apikey.domain.ApiKey;

import java.time.Instant;
import java.util.Objects;

/**
 * Safe projection of the {@link ApiKey} aggregate for the listing surface.
 *
 * <p>Carries identity, prefix, label, status, and lifecycle timestamps only.
 * It never exposes the key hash or the plaintext secret.</p>
 */
public final class ApiKeySummary {

    private final String apiKeyId;
    private final String prefix;
    private final String label;
    private final String status;
    private final Instant createdAt;
    private final Instant expiresAt;
    private final Instant lastUsedAt;

    private ApiKeySummary(String apiKeyId, String prefix, String label, String status,
                          Instant createdAt, Instant expiresAt, Instant lastUsedAt) {
        this.apiKeyId = apiKeyId;
        this.prefix = prefix;
        this.label = label;
        this.status = status;
        this.createdAt = createdAt;
        this.expiresAt = expiresAt;
        this.lastUsedAt = lastUsedAt;
    }

    public static ApiKeySummary of(String apiKeyId, String prefix, String label, String status,
                                   Instant createdAt, Instant expiresAt, Instant lastUsedAt) {
        return new ApiKeySummary(apiKeyId, prefix, label, status, createdAt, expiresAt, lastUsedAt);
    }

    /**
     * Safe projection of the aggregate; never exposes keyHash or plaintext.
     */
    public static ApiKeySummary from(ApiKey apiKey) {
        Objects.requireNonNull(apiKey, "apiKey must not be null");
        return new ApiKeySummary(
                apiKey.id().value().toString(),
                apiKey.prefix().value(),
                apiKey.label(),
                apiKey.status().name(),
                apiKey.createdAt(),
                apiKey.expiresAt(),
                apiKey.lastUsedAt());
    }

    public String apiKeyId() {
        return apiKeyId;
    }

    public String prefix() {
        return prefix;
    }

    public String label() {
        return label;
    }

    public String status() {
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
