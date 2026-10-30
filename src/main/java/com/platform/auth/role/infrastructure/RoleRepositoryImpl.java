package com.platform.auth.role.infrastructure;

import com.platform.auth.role.domain.Role;
import com.platform.auth.role.domain.RoleName;
import com.platform.auth.role.domain.RoleRepository;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Infrastructure adapter realizing the domain {@link RoleRepository} port.
 *
 * <p>Delegates persistence to Spring Data JPA over the
 * {@code auth_schema.roles} table and uses {@link RoleEntityMapper} to translate
 * between the domain entity and the JPA entity. The role name is the natural
 * identity, so lookups by {@link RoleName} resolve through the primary key.
 */
@Repository
public class RoleRepositoryImpl implements RoleRepository {

    private final JpaRoleRepository jpaRoleRepository;
    private final RoleEntityMapper roleEntityMapper;

    public RoleRepositoryImpl(JpaRoleRepository jpaRoleRepository, RoleEntityMapper roleEntityMapper) {
        this.jpaRoleRepository = Objects.requireNonNull(jpaRoleRepository, "jpaRoleRepository must not be null");
        this.roleEntityMapper = Objects.requireNonNull(roleEntityMapper, "roleEntityMapper must not be null");
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<Role> findByRoleName(RoleName name) {
        Objects.requireNonNull(name, "name must not be null");
        return jpaRoleRepository.findById(name.name())
                .map(roleEntityMapper::toDomain);
    }

    @Override
    @Transactional(readOnly = true)
    public List<Role> findAll() {
        return jpaRoleRepository.findAll().stream()
                .map(roleEntityMapper::toDomain)
                .toList();
    }

    @Override
    @Transactional
    public Role save(Role role) {
        Objects.requireNonNull(role, "role must not be null");
        RoleJpaEntity entity = roleEntityMapper.toEntity(role);
        RoleJpaEntity persisted = jpaRoleRepository.save(entity);
        return roleEntityMapper.toDomain(persisted);
    }
}
