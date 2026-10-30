package com.platform.auth.apikey.infrastructure;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository over auth_schema.api_keys.
 */
public interface JpaApiKeyRepository extends JpaRepository<ApiKeyJpaEntity, UUID> {

    Optional<ApiKeyJpaEntity> findByPrefix(String prefix);

    List<ApiKeyJpaEntity> findByUserId(UUID userId);
}
