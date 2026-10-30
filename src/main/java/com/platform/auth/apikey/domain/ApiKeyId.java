package com.platform.auth.apikey.domain;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Surrogate identity value object for the ApiKey aggregate.
 *
 * <p>Uses UUIDv7 (time-ordered) for index locality. Equality is value-based.
 */
public final class ApiKeyId {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final UUID value;

    private ApiKeyId(UUID value) {
        this.value = Objects.requireNonNull(value, "ApiKeyId value must not be null");
    }

    /**
 * Generates a new time-ordered UUIDv7 identifier.
 */
 public static ApiKeyId generate() {
        long timestampMs = Instant.now().toEpochMilli();
        long mostSigBits = timestampMs << 16;
        long randA = RANDOM.nextInt(0x1000) & 0xFFFL;
        mostSigBits |= 0x7000L | randA;
        long leastSigBits = RANDOM.nextLong();
        leastSigBits = (leastSigBits & 0x3FFFFFFFFFFFFFFFL) | 0x8000000000000000L;
        return new ApiKeyId(new UUID(mostSigBits, leastSigBits));
    }

    /**
 * Reconstructs an ApiKeyId from its canonical string form.
 */
 public static ApiKeyId fromString(String raw) {
        Objects.requireNonNull(raw, "ApiKeyId raw must not be null");
        if (raw.isBlank()) {
            throw new IllegalArgumentException("ApiKeyId raw must not be blank");
        }
        return new ApiKeyId(UUID.fromString(raw.trim()));
    }

    /**
 * Wraps an existing UUID into an ApiKeyId.
 */
 public static ApiKeyId of(UUID value) {
        return new ApiKeyId(value);
    }

    public UUID value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof ApiKeyId other)) {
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
