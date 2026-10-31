package com.platform.auth.internal.api;

import com.platform.auth.internal.application.TokenValidationResult;

import java.time.Instant;
import java.util.Set;

/**
 * Compact internal HTTP contract returned by {@code GET /internal/auth/validate}.
 * Contains only the verified identity data — no raw token, key material, or
 * PII beyond sub.
 */
public record TokenValidationResponse(
        String userId,
        Set<String> roles,
        String tier,
        Instant expiresAt) {

    public static TokenValidationResponse from(TokenValidationResult result) {
        return new TokenValidationResponse(
                result.userId(),
                result.roles(),
                result.tier(),
                result.expiresAt());
    }
}
