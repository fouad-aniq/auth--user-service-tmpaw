package com.platform.auth.apikey.api;

import com.platform.auth.apikey.application.ApiKeySummary;

import java.time.Instant;

/**
 * Safe listing projection for {@code GET /api/v1/api-keys}.
 *
 * <p>Never contains the secret, the key hash, or internal bookkeeping.</p>
 */
public record ApiKeyResponse(
        String apiKeyId,
        String prefix,
        String label,
        String status,
        Instant createdAt,
        Instant expiresAt,
        Instant lastUsedAt) {

    public static ApiKeyResponse from(ApiKeySummary summary) {
        return new ApiKeyResponse(
                summary.apiKeyId(),
                summary.prefix(),
                summary.label(),
                summary.status(),
                summary.createdAt(),
                summary.expiresAt(),
                summary.lastUsedAt());
    }
}
