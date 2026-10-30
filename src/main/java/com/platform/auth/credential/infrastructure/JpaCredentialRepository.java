package com.platform.auth.credential.infrastructure;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository over {@code auth_schema.credentials}.
 */
public interface JpaCredentialRepository extends JpaRepository<CredentialJpaEntity, UUID> {

    /**
     * Finds the credential owned by the given user id.
     *
     * @param userId the owner user id
     * @return the credential entity, if present
     */
    Optional<CredentialJpaEntity> findByUserId(UUID userId);
}
