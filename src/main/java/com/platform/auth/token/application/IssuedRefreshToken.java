package com.platform.auth.token.application;

import java.time.Instant;
import java.util.Objects;

/**
 * Result of issuing a refresh token: the opaque plaintext (returned exactly
 * once to the client) and its expiry. The plaintext is never persisted.
 */
public final class IssuedRefreshToken {

    private final String plaintext;
    private final Instant expiresAt;

    public IssuedRefreshToken(String plaintext, Instant expiresAt) {
        this.plaintext = Objects.requireNonNull(plaintext, "plaintext must not be null");
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    }

    public String plaintext() {
        return plaintext;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    @Override
    public String toString() {
        return "IssuedRefreshToken{[REDACTED], expiresAt=" + expiresAt + "}";
    }
}
