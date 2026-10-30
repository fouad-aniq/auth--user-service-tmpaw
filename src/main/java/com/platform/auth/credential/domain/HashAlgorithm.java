package com.platform.auth.credential.domain;

/**
 * Identifier of the algorithm used to produce a stored password hash.
 * ARGON2ID is the current algorithm; BCRYPT is legacy and verification-only.
 */
public enum HashAlgorithm {

    ARGON2ID,
    BCRYPT;

    /**
     * @return true when the algorithm is deprecated and the hash should be
     *         transparently rehashed on the next successful login.
     */
    public boolean isDeprecated() {
        return this == BCRYPT;
    }
}
