package com.platform.auth.apikey.domain;

/**
 * Domain port for generating high-entropy API key secrets.
 *
 * <p>Implementations produce a plaintext secret that exists only in the
 * returned value, derive the public prefix, and compute the SHA-256 hash of
 * the full secret. The plaintext is never logged.</p>
 */
public interface ApiKeySecretGenerator {

    /**
     * Generates a new API key secret.
     *
     * @return the generated secret carrying the transient plaintext, the
     *         public prefix, and the SHA-256 hash
     */
    GeneratedApiKeySecret generate();
}
