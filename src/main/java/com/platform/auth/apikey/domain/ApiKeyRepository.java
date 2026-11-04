package com.platform.auth.apikey.domain;

import com.platform.auth.user.domain.UserId;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Repository port for the ApiKey aggregate.
 *
 * <p>Declared in the domain layer; implemented by the infrastructure adapter.
 */
public interface ApiKeyRepository {

    /**
     * Public-prefix lookup used for verification.
     */
    Optional<ApiKey> findByPrefix(ApiKeyPrefix prefix);

    /**
     * Lookup by surrogate identity; used by the revocation use case.
     */
    Optional<ApiKey> findById(ApiKeyId id);

    /**
     * The owner's keys, full list; reserved for the future API-key
     * authentication ticket.
     */
    List<ApiKey> findByUserId(UserId userId);

    /**
     * Paginated listing scoped to the owner, ordered deterministically.
     */
    ApiKeyPageResult findByUserId(UserId userId, int page, int size);

    /**
     * Counts keys with status ACTIVE whose expiresAt is after the given
     * instant; enforces the 10-active-key cap.
     */
    long countActiveByUserId(UserId userId, Instant at);

    /**
     * Persists the aggregate.
     */
    ApiKey save(ApiKey apiKey);
}
