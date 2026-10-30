package com.platform.auth.authentication.domain;

import java.util.Objects;
import java.util.UUID;

/**
 * Surrogate identity value object for the {@link RefreshToken} aggregate.
 * Equality is value-based.
 */
public final class RefreshTokenId {

    private final UUID value;

    private RefreshTokenId(UUID value) {
        this.value = Objects.requireNonNull(value, "RefreshTokenId value must not be null");
    }

    public static RefreshTokenId generate() {
        return new RefreshTokenId(UUID.randomUUID());
    }

    public static RefreshTokenId fromString(String raw) {
        Objects.requireNonNull(raw, "RefreshTokenId raw must not be null");
        if (raw.isBlank()) {
            throw new IllegalArgumentException("RefreshTokenId raw must not be blank");
        }
        return new RefreshTokenId(UUID.fromString(raw.trim()));
    }

    public static RefreshTokenId of(UUID value) {
        return new RefreshTokenId(value);
    }

    public UUID value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof RefreshTokenId other)) {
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
