package com.platform.auth.user.infrastructure;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository over {@link UserJpaEntity}.
 *
 * <p>Delegated to by {@link UserRepositoryImpl}; never used directly by the
 * application or domain layers.</p>
 */
public interface JpaUserRepository extends JpaRepository<UserJpaEntity, UUID> {

    Optional<UserJpaEntity> findByEmail(String email);
}
