package com.platform.auth.credential.domain;

import com.platform.auth.user.domain.UserId;

import java.time.Instant;
import java.util.Objects;

/**
 * Holds the password hash for a user. Separated from the User aggregate so that
 * credential reads are never incidental to profile reads and so the hashing
 * algorithm can be rotated independently.
 *
 * <p>The raw password is never stored or logged; only the encoded hash is
 * persisted. Verification is delegated to the {@link PasswordHasher} port so
 * the entity remains framework-free.
 */
public final class Credential {

    private final CredentialId id;
    private final UserId userId;
    private PasswordHash passwordHash;
    private HashAlgorithm algorithm;
    private Instant updatedAt;

    private Credential(CredentialId id, UserId userId, PasswordHash passwordHash,
                      HashAlgorithm algorithm, Instant updatedAt) {
        this.id = Objects.requireNonNull(id, "Credential id must not be null");
        this.userId = Objects.requireNonNull(userId, "Credential userId must not be null");
        this.passwordHash = Objects.requireNonNull(passwordHash, "Credential passwordHash must not be null");
        this.algorithm = Objects.requireNonNull(algorithm, "Credential algorithm must not be null");
        this.updatedAt = Objects.requireNonNull(updatedAt, "Credential updatedAt must not be null");
    }

    /**
     * Factory used at registration. The algorithm is derived from the encoded
     * hash prefix so the stored algorithm always matches the hash.
     *
     * @param userId       the owner user
     * @param passwordHash the encoded Argon2id hash produced by the hashing port
     * @param createdAt    the creation timestamp
     * @return a new Credential
     */
    public static Credential forUser(UserId userId, PasswordHash passwordHash, Instant createdAt) {
        return new Credential(CredentialId.generate(), userId, passwordHash,
                passwordHash.algorithm(), createdAt);
    }

    /**
     * Reconstitutes a Credential from persistence. Used by the mapper only.
     */
    public static Credential reconstitute(CredentialId id, UserId userId, PasswordHash passwordHash,
                                          HashAlgorithm algorithm, Instant updatedAt) {
        return new Credential(id, userId, passwordHash, algorithm, updatedAt);
    }

    /**
     * Constant-time verification delegated to the hashing port. The raw password
     * is never stored or logged.
     *
     * @param rawPassword the submitted raw password
     * @param hasher      the hashing port
     * @return true when the raw password matches the stored hash
     */
    public boolean verify(RawPassword rawPassword, PasswordHasher hasher) {
        return hasher.verify(rawPassword, passwordHash);
    }

    /**
     * Swaps the hash and algorithm, stamps updatedAt.
     *
     * @param newHash   the new encoded hash
     * @param changedAt the change timestamp
     */
    public void replaceWith(PasswordHash newHash, Instant changedAt) {
        this.passwordHash = Objects.requireNonNull(newHash, "newHash must not be null");
        this.algorithm = newHash.algorithm();
        this.updatedAt = Objects.requireNonNull(changedAt, "changedAt must not be null");
    }

    /**
     * @return true when the stored hash uses a deprecated algorithm (BCRYPT) or
     *         weaker parameters, enabling transparent rehash-on-login.
     */
    public boolean requiresRehash() {
        return algorithm.isDeprecated();
    }

    public CredentialId id() {
        return id;
    }

    public UserId userId() {
        return userId;
    }

    public PasswordHash passwordHash() {
        return passwordHash;
    }

    public HashAlgorithm algorithm() {
        return algorithm;
    }

    public Instant updatedAt() {
        return updatedAt;
    }
}
