package com.platform.auth.authentication.domain;

import java.util.Objects;
import java.util.UUID;

/**
 * Groups a refresh-token rotation chain. All tokens descended from one login
 * share a single family so that reuse of a rotated token can revoke the whole
 * family (replay detection, deferred to the token-lifecycle ticket).
 */
public final class TokenFamilyId {

    private final UUID value;

    private TokenFamilyId(UUID value) {
        this.value = Objects.requireNonNull(value, "TokenFamilyId value must not be null");
    }

    /**
     * Starts a new token family per login.
     */
    public static TokenFamilyId generate() {
        return new TokenFamilyId(UUID.randomUUID());
    }

    public static TokenFamilyId fromString(String raw) {
        Objects.requireNonNull(raw, "TokenFamilyId raw must not be null");
        if (raw.isBlank()) {
            throw new IllegalArgumentException("TokenFamilyId raw must not be blank");
        }
        return new TokenFamilyId(UUID.fromString(raw.trim()));
    }

    public UUID value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof TokenFamilyId other)) {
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
