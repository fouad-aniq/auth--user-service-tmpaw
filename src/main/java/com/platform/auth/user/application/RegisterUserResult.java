package com.platform.auth.user.application;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Safe registration output produced by the {@link RegisterUser} use case and
 * consumed by the API layer. Contains no secrets.
 */
public record RegisterUserResult(
        UUID userId,
        String email,
        String displayName,
        String status,
        String tier,
        Set<String> roles,
        Instant createdAt) {
}
