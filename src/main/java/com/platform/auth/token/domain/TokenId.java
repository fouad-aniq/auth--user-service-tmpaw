package com.platform.auth.token.domain;

import java.util.Objects;
import java.util.UUID;

/**
 * The {@code jti} claim value object: unique per issued access token and the
 * future blacklist key. Equality is value-based.
 */
public final class TokenId {

    private static final String BLACKLIST_PREFIX = "jwt:blacklist:";

    private final UUID value;

    private TokenId(UUID value) {
        this.value = Objects.requireNonNull(value, "TokenId value must not be null");
    }

    public static TokenId generate() {
        return new TokenId(UUID.randomUUID());
    }

    public static TokenId fromString(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("TokenId raw must not be blank");
        }
        return new TokenId(UUID.fromString(raw.trim()));
    }

    public static TokenId of(UUID value) {
        return new TokenId(value);
    }

    public UUID value() {
        return value;
    }

    /**
     * @return the Redis blacklist key for this token id, used by the deferred
     *         revocation ticket
     */
    public String blacklistKey() {
        return BLACKLIST_PREFIX + value;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof TokenId other)) {
            return false;
        }
        return value.equals(other.value);
    }

    @Override
    public int hashCode() {
        return value.hashCode();
    }

    @Override
    public String toString() {
        return value.toString();
    }
}
