package com.platform.auth.authentication.domain;

/**
 * Domain port for one-way hashing of opaque refresh-token material.
 * The digest is deterministic so a stored hash can be matched against a
 * presented plaintext token, but the hash never equals the plaintext.
 */
public interface RefreshTokenHasher {

    /**
     * @param plaintextToken the opaque token material
     * @return the deterministic one-way digest of the token
     */
    String hash(String plaintextToken);
}
