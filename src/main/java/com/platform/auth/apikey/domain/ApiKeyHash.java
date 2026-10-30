package com.platform.auth.apikey.domain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * SHA-256 hex digest of a full API key secret.
 *
 * <p>Never reversible, never logged. Verification is constant-time.
 * Equality is value-based.
 */
public final class ApiKeyHash {

    private static final String HEX_PATTERN = "^[0-9a-f]{64}$";

    private final String value;

    private ApiKeyHash(String value) {
        this.value = Objects.requireNonNull(value, "ApiKeyHash value must not be null");
    }

    /**
 * Reconstitutes an ApiKeyHash from persistence; never accepts a raw secret.
 */
 public static ApiKeyHash fromEncoded(String sha256Hex) {
        Objects.requireNonNull(sha256Hex, "ApiKeyHash sha256Hex must not be null");
        String normalized = sha256Hex.trim().toLowerCase();
        if (!normalized.matches(HEX_PATTERN)) {
            throw new IllegalArgumentException(
                    "ApiKeyHash must be a 64-character lowercase hex SHA-256 digest");
        }
        return new ApiKeyHash(normalized);
    }

    /**
 * Computes the SHA-256 digest of a raw secret and compares it in constant
 * time against the stored digest.
 */
 public boolean verify(String rawSecret) {
        if (rawSecret == null || rawSecret.isEmpty()) {
            return false;
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] computed = digest.digest(rawSecret.getBytes(StandardCharsets.UTF_8));
            byte[] stored = hexToBytes(value);
            return MessageDigest.isEqual(computed, stored);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return out;
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof ApiKeyHash other)) {
            return false;
        }
        return value.equals(other.value);
    }

    @Override
    public int hashCode() {
        return value.hashCode();
    }

    /**
 * The hash is never logged.
 */
 @Override
    public String toString() {
        return "[REDACTED]";
    }
}
