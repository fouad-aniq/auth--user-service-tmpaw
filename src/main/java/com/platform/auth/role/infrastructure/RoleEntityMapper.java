package com.platform.auth.role.infrastructure;

import com.platform.auth.role.domain.Permission;
import com.platform.auth.role.domain.Role;
import com.platform.auth.role.domain.RoleName;
import org.mapstruct.Mapper;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Compile-time mapper between the domain {@link Role} entity and the
 * {@link RoleJpaEntity} persistence model.
 *
 * <p>Registered as a Spring bean via MapStruct's {@code spring} component model.
 * The domain entity is reconstructed through its {@code reconstitute} factory so
 * that invariants (non-empty permission set) are preserved on load. The
 * PostgreSQL {@code text[]} permissions column is converted to and from
 * {@link Permission} value objects.
 */
@Mapper(componentModel = "spring")
public interface RoleEntityMapper {

    /**
     * Maps a domain role to its JPA entity representation.
     *
     * @param role the domain role
     * @return the JPA entity
     */
    default RoleJpaEntity toEntity(Role role) {
        if (role == null) {
            return null;
        }
        return new RoleJpaEntity(
                role.name().name(),
                toPermissionValues(role.permissions()),
                role.description());
    }

    /**
     * Maps a JPA entity back to the domain role.
     *
     * @param entity the JPA entity
     * @return the domain role
     */
    default Role toDomain(RoleJpaEntity entity) {
        if (entity == null) {
            return null;
        }
        return Role.reconstitute(
                RoleName.fromString(entity.getName()),
                toPermissions(entity.getPermissions()),
                entity.getDescription());
    }

    /**
     * Maps the {@code text[]} permissions column to {@link Permission} value objects.
     *
     * @param values the raw permission strings
     * @return the permission value objects, or an empty set when the input is null
     */
    default Set<Permission> toPermissions(String[] values) {
        Set<Permission> permissions = new LinkedHashSet<>();
        if (values == null) {
            return permissions;
        }
        for (String value : values) {
            permissions.add(Permission.fromString(value));
        }
        return permissions;
    }

    /**
     * Maps {@link Permission} value objects back to the {@code text[]} column.
     *
     * @param permissions the permission value objects
     * @return the raw permission strings
     */
    default String[] toPermissionValues(Set<Permission> permissions) {
        if (permissions == null) {
            return new String[0];
        }
        return permissions.stream()
                .map(Permission::value)
                .toArray(String[]::new);
    }
}
