package com.platform.auth.apikey.application;

import java.time.Instant;
import java.util.Objects;

/**
 * Output of the {@link CreateApiKey} use case.
 *
 * <p>The {@code plaintextSecret} exists only in memory between generation and
 * the HTTP 201 response; it is never persisted, logged, or returned again.</p>
 */
public final class CreatedApiKeyResult {

    private final String apiKeyId;
    private final String prefix;
    private final String plaintextSecret;
    private final String label;
    private final String status;
    private final Instant createdAt;
    private final Instant expiresAt;

    private CreatedApiKeyResult(String apiKeyId, String prefix, String plaintextSecret, String label,
                                String status, Instant createdAt, Instant expiresAt) {
        this.apiKeyId = Objects.requireNonNull(apiKeyId, "apiKeyId must not be null");
        this.prefix = Objects.requireNonNull(prefix, "prefix must not be null");
        this.plaintextSecret = Objects.requireNonNull(plaintextSecret, "plaintextSecret must not be null");
        this.label = label;
        this.status = Objects.requireNonNull(status, "status must not be null");
        this.createdAt = Objects.requireNonNull(createdAt, "createdAt must not be null");
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    }

    public static CreatedApiKeyResult of(String apiKeyId, String prefix, String plaintextSecret, String label,
                                         String status, Instant createdAt, Instant expiresAt) {
        return new CreatedApiKeyResult(apiKeyId, prefix, plaintextSecret, label, status, createdAt, expiresAt);
    }

    public String apiKeyId() {
        return apiKeyId;
    }

    public String prefix() {
        return prefix;
    }

    public String plaintextSecret() {
        return plaintextSecret;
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

    /**
     * Redacted; never includes the plaintext secret.
     */
    @Override
    public String toString() {
        return "CreatedApiKeyResult{apiKeyId=" + apiKeyId + ", prefix=" + prefix
                + ", plaintextSecret=[REDACTED], status=" + status + "}";
    }
}
