package com.platform.auth.role.infrastructure;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

/**
 * Spring Data JPA repository over the {@code auth_schema.roles} table.
 *
 * <p>Keyed by the role's natural identity (the {@code name} column). Used only
 * by {@link RoleRepositoryImpl}; the rest of the application depends on the
 * domain {@code RoleRepository} port instead.
 */
@Repository
public interface JpaRoleRepository extends JpaRepository<RoleJpaEntity, String> {
}
