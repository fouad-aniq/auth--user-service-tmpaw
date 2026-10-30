package com.platform.auth.credential.domain;

import com.platform.auth.user.domain.UserId;

import java.util.Optional;

/**
 * Domain repository port for {@link Credential} persistence.
 *
 * <p>Implementations participate in the caller's application-layer transaction
 * so that the User aggregate and its Credential persist atomically.
 */
public interface CredentialRepository {

    /**
     * Persists the credential, participating in the caller's transaction.
     *
     * @param credential the credential to persist
     * @return the persisted credential
     */
    Credential save(Credential credential);

    /**
     * Finds the credential owned by the given user.
     *
     * @param userId the owner user id
     * @return the credential, if present
     */
    Optional<Credential> findByUserId(UserId userId);
}
