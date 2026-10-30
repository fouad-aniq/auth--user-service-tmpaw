package com.platform.auth.user.api;

import com.platform.auth.user.application.RegisterUserResult;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Safe account representation returned by the registration endpoint.
 * Contains no secrets.
 */
public record RegisterUserResponse(
        UUID userId,
        String email,
        String displayName,
        String status,
        String tier,
        Set<String> roles,
        Instant createdAt) {

    /**
     * Maps the application-layer result to the HTTP contract.
     */
    public static RegisterUserResponse from(RegisterUserResult result) {
        return new RegisterUserResponse(
                result.userId(),
                result.email(),
                result.displayName(),
                result.status(),
                result.tier(),
                result.roles(),
                result.createdAt());
    }
}
