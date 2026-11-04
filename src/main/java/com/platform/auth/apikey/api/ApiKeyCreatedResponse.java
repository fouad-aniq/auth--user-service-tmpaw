package com.platform.auth.apikey.api;

import com.platform.auth.apikey.application.CreatedApiKeyResult;

import java.time.Instant;

/**
 * HTTP contract for the 201 Created response of {@code POST /api/v1/api-keys}.
 *
 * <p>The {@code secret} field carries the full plaintext secret and is present
 * ONLY in this response; it is never persisted, logged, or returned again.</p>
 */
public record ApiKeyCreatedResponse(
        String apiKeyId,
        String prefix,
        String secret,
        String label,
        String status,
        Instant createdAt,
        Instant expiresAt) {

    public static ApiKeyCreatedResponse from(CreatedApiKeyResult result) {
        return new ApiKeyCreatedResponse(
                result.apiKeyId(),
                result.prefix(),
                result.plaintextSecret(),
                result.label(),
                result.status(),
                result.createdAt(),
                result.expiresAt());
    }
}
