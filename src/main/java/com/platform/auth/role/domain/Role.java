package com.platform.auth.role.domain;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Reference entity defining the RBAC catalogue.
 *
 * <p>Roles are seeded by migration and are not user-editable at runtime except
 * through future ADMIN-only endpoints. A role grants a non-empty set of
 * fine-grained {@link Permission} capabilities and is identified by its
 * natural identity {@link RoleName}.
 */
public final class Role {

    private final RoleName name;
    private final Set<Permission> permissions;
    private final String description;

    private Role(RoleName name, Set<Permission> permissions, String description) {
        this.name = Objects.requireNonNull(name, "Role name must not be null");
        Objects.requireNonNull(permissions, "Role permissions must not be null");
        if (permissions.isEmpty()) {
            throw new IllegalArgumentException("Role must grant at least one permission");
        }
        this.permissions = new LinkedHashSet<>(permissions);
        this.description = Objects.requireNonNull(description, "Role description must not be null");
    }

    /**
     * Factory used when loading migration-seeded roles from persistence.
     *
     * @param name        natural identity of the role
     * @param permissions non-empty set of capabilities granted by the role
     * @param description human-readable purpose (max 255 chars enforced at the API boundary)
     * @return the reconstituted role entity
     */
    public static Role reconstitute(RoleName name, Set<Permission> permissions, String description) {
        return new Role(name, permissions, description);
    }

    /**
     * Indicates whether this role grants the given permission.
     *
     * @param permission the capability to test
     * @return true when the role's permission set contains the permission
     */
    public boolean grants(Permission permission) {
        return permissions.contains(permission);
    }

    /**
     * Adds a permission to the role.
     *
     * <p>Only reachable through future ADMIN-only endpoints.
     *
     * @param permission the capability to grant
     */
    public void addPermission(Permission permission) {
        Objects.requireNonNull(permission, "Permission must not be null");
        permissions.add(permission);
    }

    /**
     * Removes a permission from the role.
     *
     * <p>Only reachable through future ADMIN-only endpoints. Removing the last
     * permission is rejected to preserve the non-empty invariant.
     *
     * @param permission the capability to revoke
     */
    public void removePermission(Permission permission) {
        Objects.requireNonNull(permission, "Permission must not be null");
        if (permissions.size() == 1 && permissions.contains(permission)) {
            throw new IllegalStateException("Role must grant at least one permission");
        }
        permissions.remove(permission);
    }

    public RoleName name() {
        return name;
    }

    public Set<Permission> permissions() {
        return Collections.unmodifiableSet(permissions);
    }

    public String description() {
        return description;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof Role other)) {
            return false;
        }
        return name == other.name;
    }

    @Override
    public int hashCode() {
        return Objects.hash(name);
    }

    @Override
    public String toString() {
        return "Role{name=" + name + ", permissions=" + permissions + ", description='" + description + "'}";
    }
}
