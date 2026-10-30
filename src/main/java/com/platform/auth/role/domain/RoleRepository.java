package com.platform.auth.role.domain;

import java.util.List;
import java.util.Optional;

/**
 * Domain repository port for the RBAC role catalogue.
 *
 * <p>Implemented by the infrastructure layer; the domain declares only the
 * surface required by use cases. Roles are seeded by migration and read-mostly
 * in this ticket; write access is reserved for later ADMIN-only role
 * administration tickets.
 */
public interface RoleRepository {

    /**
     * Loads a seeded role (for example {@code USER}) by its natural identity.
     *
     * @param name the role's natural identity
     * @return the role, or empty if no such role exists
     */
    Optional<Role> findByRoleName(RoleName name);

    /**
     * Loads the full seeded catalogue.
     *
     * @return all roles, in an unspecified order
     */
    List<Role> findAll();

    /**
     * Persists a role.
     *
     * <p>Write access reserved for later ADMIN-only role administration tickets.
     *
     * @param role the role to persist
     * @return the persisted role
     */
    Role save(Role role);
}
