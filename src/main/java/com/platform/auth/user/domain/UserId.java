package com.platform.auth.user.domain;

import com.platform.auth.common.util.UuidV7;

import java.util.Objects;
import java.util.UUID;

/**
 * Aggregate identity value object for the User aggregate.
 *
 * <p>Uses UUIDv7 (time-ordered) for index locality. Equality is value-based.
 */
public final class UserId {

    private final UUID value;

    private UserId(UUID value) {
        this.value = Objects.requireNonNull(value, "UserId value must not be null");
    }

    /**
     * Generates a new time-ordered UUIDv7 identifier.
     */
    public static UserId generate() {
        return new UserId(UuidV7.generate());
    }

    /**
     * Reconstructs a UserId from its canonical string form.
     */
    public static UserId fromString(String raw) {
        Objects.requireNonNull(raw, "UserId raw must not be null");
        if (raw.isBlank()) {
            throw new IllegalArgumentException("UserId raw must not be blank");
        }
        return new UserId(UUID.fromString(raw.trim()));
    }

    /**
     * Wraps an existing UUID into a UserId.
     */
    public static UserId of(UUID value) {
        return new UserId(value);
    }

    public UUID value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof UserId other)) {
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
