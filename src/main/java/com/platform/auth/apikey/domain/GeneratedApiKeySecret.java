package com.platform.auth.apikey.domain;

import java.util.Objects;

/**
 * Result of generating a new API key secret.
 *
 * <p>Carries the transient plaintext secret (Base64Url-encoded 32-byte body
 * prefixed with the public prefix), the public prefix, and the SHA-256 hash of
 * the full secret. The plaintext exists only in this value and is never
 * persisted or logged.</p>
 */
public final class GeneratedApiKeySecret {

    private final String plaintext;
    private final ApiKeyPrefix prefix;
    private final ApiKeyHash keyHash;

    private GeneratedApiKeySecret(String plaintext, ApiKeyPrefix prefix, ApiKeyHash keyHash) {
        this.plaintext = Objects.requireNonNull(plaintext, "plaintext must not be null");
        this.prefix = Objects.requireNonNull(prefix, "prefix must not be null");
        this.keyHash = Objects.requireNonNull(keyHash, "keyHash must not be null");
    }

    public static GeneratedApiKeySecret of(String plaintext, ApiKeyPrefix prefix, ApiKeyHash keyHash) {
        return new GeneratedApiKeySecret(plaintext, prefix, keyHash);
    }

    public String plaintext() {
        return plaintext;
    }

    public ApiKeyPrefix prefix() {
        return prefix;
    }

    public ApiKeyHash keyHash() {
        return keyHash;
    }

    /**
     * Redacted; never includes the plaintext secret.
     */
    @Override
    public String toString() {
        return "GeneratedApiKeySecret[prefix=" + prefix.value() + ", plaintext=[REDACTED]]";
    }
}
