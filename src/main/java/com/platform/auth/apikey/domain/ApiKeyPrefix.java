package com.platform.auth.apikey.domain;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Public, non-secret lookup prefix of an API key.
 *
 * <p>Fixed format: ak_{env}_{8 chars} (e.g. ak_live_ab12cd34). The prefix is
 * unique, indexed and safe to display. Equality is value-based.
 */
public final class ApiKeyPrefix {

    private static final Pattern FORMAT = Pattern.compile("^ak_[a-z0-9]+_[A-Za-z0-9]{8}$");

    private final String value;

    private ApiKeyPrefix(String value) {
        this.value = Objects.requireNonNull(value, "ApiKeyPrefix value must not be null");
    }

    /**
 * Validates the ak_{env}_{8 chars} shape and rejects malformed prefixes.
 */
 public static ApiKeyPrefix fromString(String raw) {
        Objects.requireNonNull(raw, "ApiKeyPrefix raw must not be null");
        String trimmed = raw.trim();
        if (!FORMAT.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    "ApiKeyPrefix must match the format ak_{env}_{8 chars}");
        }
        return new ApiKeyPrefix(trimmed);
    }

    /**
 * True when the raw secret begins with this prefix; used for lookup before
 * hash verification.
 */
 public boolean matches(String rawSecret) {
        if (rawSecret == null) {
            return false;
        }
        return rawSecret.startsWith(value);
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof ApiKeyPrefix other)) {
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
        return value;
    }
}
