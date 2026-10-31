package com.platform.auth.authentication.api;

import com.platform.auth.authentication.application.AuthenticationResult;

import java.util.Set;

/**
 * Safe account representation embedded in the login and refresh responses.
 * Contains no secrets and never discloses account state beyond the principal
 * summary.
 */
public record AuthenticatedUserResponse(String userId, Set<String> roles, String tier) {

    public static AuthenticatedUserResponse from(AuthenticationResult result) {
        return new AuthenticatedUserResponse(result.userId(), result.roles(), result.tier());
    }

    public static AuthenticatedUserResponse of(String userId, Set<String> roles, String tier) {
        return new AuthenticatedUserResponse(userId, roles, tier);
    }
}
