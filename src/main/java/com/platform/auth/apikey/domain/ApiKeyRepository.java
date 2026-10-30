package com.platform.auth.apikey.domain;

import com.platform.auth.user.domain.UserId;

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
 * The owner's keys, supporting the at-most-10-active-keys rule in a later
 * ticket.
 */
 List<ApiKey> findByUserId(UserId userId);

    /**
 * Persists the aggregate.
 */
 ApiKey save(ApiKey apiKey);
}
