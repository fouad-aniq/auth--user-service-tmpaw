package com.platform.auth.apikey.infrastructure;

import com.platform.auth.apikey.domain.ApiKeyStatus;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository over auth_schema.api_keys.
 */
public interface JpaApiKeyRepository extends JpaRepository<ApiKeyJpaEntity, UUID> {

    Optional<ApiKeyJpaEntity> findByPrefix(String prefix);

    List<ApiKeyJpaEntity> findByUserId(UUID userId);

    /**
     * Paginated owner-scoped listing.
     */
    Page<ApiKeyJpaEntity> findByUserId(UUID userId, Pageable pageable);

    /**
     * Backs the 10-active-key cap.
     */
    long countByUserIdAndStatusAndExpiresAtAfter(UUID userId, ApiKeyStatus status, Instant at);
}
