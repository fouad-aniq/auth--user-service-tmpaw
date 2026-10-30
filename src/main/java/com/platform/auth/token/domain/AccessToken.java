package com.platform.auth.token.domain;

import java.time.Instant;
import java.util.Objects;

/**
 * Compact RS256-signed JWS value object with a 15-minute lifetime. The raw
 * token is redacted in {@link #toString()} so it is never logged.
 */
public final class AccessToken {

    private final String value;
    private final Instant expiresAt;

    private AccessToken(String value, Instant expiresAt) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("AccessToken value must not be blank");
        }
        this.value = value;
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt must not be null");
    }

    public static AccessToken of(String compactJws, Instant expiresAt) {
        return new AccessToken(compactJws, expiresAt);
    }

    public String value() {
        return value;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof AccessToken other)) {
            return false;
        }
        return value.equals(other.value) && expiresAt.equals(other.expiresAt);
    }

    @Override
    public int hashCode() {
        return Objects.hash(value, expiresAt);
    }

    @Override
    public String toString() {
        return "AccessToken{[REDACTED], expiresAt=" + expiresAt + "}";
    }
}
