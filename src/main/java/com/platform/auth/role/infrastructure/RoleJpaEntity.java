package com.platform.auth.role.infrastructure;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.util.Objects;

/**
 * JPA mapping for the {@code auth_schema.roles} table.
 *
 * <p>The role name is the natural identity and primary key. Permissions are
 * stored as a PostgreSQL {@code text[]} column of namespaced
 * {@code resource:action} values. This entity is a persistence concern only;
 * business behaviour lives in the domain {@code Role} entity.
 */
@Entity
@Table(name = "roles", schema = "auth_schema")
public class RoleJpaEntity {

    @Id
    @Column(name = "name", nullable = false, length = 32)
    private String name;

    @JdbcTypeCode(SqlTypes.ARRAY)
    @Column(name = "permissions", nullable = false, columnDefinition = "text[]")
    private String[] permissions;

    @Column(name = "description", nullable = false, length = 255)
    private String description;

    protected RoleJpaEntity() {
        // Required by JPA.
    }

    public RoleJpaEntity(String name, String[] permissions, String description) {
        this.name = name;
        this.permissions = permissions;
        this.description = description;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String[] getPermissions() {
        return permissions;
    }

    public void setPermissions(String[] permissions) {
        this.permissions = permissions;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof RoleJpaEntity other)) {
            return false;
        }
        return Objects.equals(name, other.name);
    }

    @Override
    public int hashCode() {
        return Objects.hash(name);
    }
}
