package com.platform.auth.authentication.domain;

import java.util.Objects;
import java.util.UUID;

/**
 * Surrogate identity value object for the {@link PasswordResetToken} aggregate.
 *
 * <p>Equality is value-based. The identifier is a random UUID; the reset token
 * itself is opaque and never derived from this identifier.</p>
 */
public final class ResetTokenId {

    private final UUID value;

    private ResetTokenId(UUID value) {
        this.value = Objects.requireNonNull(value, "ResetTokenId value must not be null");
    }

    /**
     * Generates a new random identifier.
     */
    public static ResetTokenId generate() {
        return new ResetTokenId(UUID.randomUUID());
    }

    /**
     * Reconstructs a ResetTokenId from its canonical string form.
     */
    public static ResetTokenId fromString(String raw) {
        Objects.requireNonNull(raw, "ResetTokenId raw must not be null");
        if (raw.isBlank()) {
            throw new IllegalArgumentException("ResetTokenId raw must not be blank");
        }
        return new ResetTokenId(UUID.fromString(raw.trim()));
    }

    /**
     * Wraps an existing UUID into a ResetTokenId.
     */
    public static ResetTokenId of(UUID value) {
        return new ResetTokenId(value);
    }

    public UUID value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof ResetTokenId other)) {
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
