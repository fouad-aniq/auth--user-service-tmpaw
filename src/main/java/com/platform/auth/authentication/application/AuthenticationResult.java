package com.platform.auth.authentication.application;

import java.time.Instant;
import java.util.Collections;
import java.util.Objects;
import java.util.Set;

/**
 * Application-layer result of a successful authentication: the issued token
 * pair plus the safe principal summary consumed by the API layer. The refresh
 * token plaintext exists only in memory between issuance and the HTTP response.
 */
public final class AuthenticationResult {

    private final String userId;
    private final Set<String> roles;
    private final String tier;
    private final String accessToken;
    private final String refreshToken;
    private final Instant accessExpiresAt;
    private final Instant refreshExpiresAt;

    public AuthenticationResult(String userId,
                                Set<String> roles,
                                String tier,
                                String accessToken,
                                String refreshToken,
                                Instant accessExpiresAt,
                                Instant refreshExpiresAt) {
        this.userId = Objects.requireNonNull(userId, "userId must not be null");
        this.roles = Collections.unmodifiableSet(roles);
        this.tier = Objects.requireNonNull(tier, "tier must not be null");
        this.accessToken = Objects.requireNonNull(accessToken, "accessToken must not be null");
        this.refreshToken = Objects.requireNonNull(refreshToken, "refreshToken must not be null");
        this.accessExpiresAt = Objects.requireNonNull(accessExpiresAt, "accessExpiresAt must not be null");
        this.refreshExpiresAt = Objects.requireNonNull(refreshExpiresAt, "refreshExpiresAt must not be null");
    }

    public String userId() {
        return userId;
    }

    public Set<String> roles() {
        return roles;
    }

    public String tier() {
        return tier;
    }

    public String accessToken() {
        return accessToken;
    }

    public String refreshToken() {
        return refreshToken;
    }

    public Instant accessExpiresAt() {
        return accessExpiresAt;
    }

    public Instant refreshExpiresAt() {
        return refreshExpiresAt;
    }
}
