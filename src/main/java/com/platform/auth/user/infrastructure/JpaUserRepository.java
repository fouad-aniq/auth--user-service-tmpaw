package com.platform.auth.user.infrastructure;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.util.Optional;
import java.util.UUID;

/**
 * Spring Data JPA repository over {@link UserJpaEntity}.
 *
 * <p>Delegated to by {@link UserRepositoryImpl}; never used directly by the
 * application or domain layers. Extends {@link JpaSpecificationExecutor} so the
 * admin listing can build a dynamic {@code Specification} from the domain
 * search query (status, tier, role membership, case-insensitive email
 * contains).</p>
 */
public interface JpaUserRepository extends JpaRepository<UserJpaEntity, UUID>,
        JpaSpecificationExecutor<UserJpaEntity> {

    Optional<UserJpaEntity> findByEmail(String email);
}
